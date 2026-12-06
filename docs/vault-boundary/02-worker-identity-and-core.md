# 02 — Worker 身份校验与静态核心

> 本文件对应 ADR-01 与 ADR-02。目标：让 worker 成为“只有受信宿主才能启动的唯一持钥进程”，并彻底移除 DLL 解密入口
> Last updated: 2026-12-06 · 维护人：K1Super

---

## 1. 目标与不变量

实施后必须成立：

1. release 构建的 worker 只能在父进程为安装目录内、签名者等于固定 pin 的 `Verthys.exe` 时启动
2. worker 不再加载任何外部 `verthys.dll`
3. 仓库交付物中不存在 `Verthys_V4Unlock`、`Verthys_Export` 等导出符号
4. 父进程校验、自签名校验与完整性校验失败时不产生任何协议输出
5. release 构建的 worker 校验自身 Authenticode 签名；失败退出 `0xE07`
6. 静态链接后 `.vsec` 非零、`.rhat` 存在且覆盖 core 清单；全零 `.vsec` 视为构建失败，不得发布

## 2. 启动状态机

### 2.1 目标顺序

```
S0 进程入口
  ├─ 父进程身份校验失败 → Exit(0xE02)，只写 stderr 一行
  ├─ 自身 Authenticode 校验失败（release） → Exit(0xE07)
  ├─ bootstrap 读取失败 → Exit(0xE04)
  ├─ early DLL policy 失败 → Exit(0xE03)
  ├─ Tier-1 mitigation 失败 → Exit(0xE05)
  ├─ 核心初始化失败 → Exit(0xE06)
  ├─ Verthys_VerifyIntegrity 失败 → KILL 或 Exit(0xE07)
  └─ 全部通过 → ready 单行 → 主循环
```

自身签名校验只证明“当前文件是发布者签名”，不能阻止攻击者 patch 校验逻辑；`.vsec/.rhat` 负责检出文件与函数被改写。两者叠加是提高门槛，不是不可绕过。

### 2.2 与现状差异

现状顺序（`verthys-worker/src/main.rs`）：

```
init_from_stdin → apply_early_dll_policy → hide_current_thread_from_debugger
→ panic hook → 参数解析 → runtime::run
```

目标顺序把父进程校验插到最前，bootstrap 读取后移。原因：父进程校验失败时不得读取攻击者提供的 bootstrap，避免通过行为差异推断校验结果

### 2.3 退出码表

| 退出码 | 含义 | 输出 |
| --- | --- | --- |
| 0xE02 | 父进程身份校验失败 | stderr 一行，含原因码，不含路径明文 |
| 0xE03 | early DLL policy 失败 | stderr 一行 |
| 0xE04 | bootstrap 缺失或非法 | stderr 一行 |
| 0xE05 | Tier-1 mitigation 失败 | stderr 一行 |
| 0xE06 | 核心初始化失败 | stderr 一行 |
| 0xE07 | 自身签名或核心完整性校验失败 | 事件日志 + stderr 一行，不输出协议数据 |

## 3. 父进程校验

### 3.1 实现位置

新增 `verthys-worker/src/runtime/parent_check.rs`，由 `main.rs` 在任何其他模块初始化之前调用

### 3.2 校验算法

```
fn verify_parent() -> Result<(), ParentCheckError> {
    let ppid = query_parent_pid()?;                 // Toolhelp32 快照查找当前 PID
    let parent = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ppid)?;
    let parent_path = query_image_path(parent)?;    // QueryFullProcessImageNameW
    let self_path = current_image_path()?;          // GetModuleFileNameW(NULL)
    let parent_dir = normalize_dir(parent_path)?;
    let self_dir = normalize_dir(self_path)?;

    if parent_dir != self_dir { return Err(DirMismatch); }
    if parent_session_id != self_session_id { return Err(SessionMismatch); }
    if parent_create_time > self_create_time { return Err(TimeAnomaly); }

    #[cfg(not(debug_assertions))]
    {
        let signer = verify_authenticode_signer(parent_path)?; // WinVerifyTrust
        if signer != PUBLISHER_SHA256 { return Err(SignerMismatch); }
        if PUBLISHER_SHA256.is_empty() { return Err(PinMissing); }
    }
    Ok(())
}
```

### 3.3 校验项定义

| 项 | 规则 | 失败原因码 |
| --- | --- | --- |
| 父进程 PID | 非 0，非当前 PID，非系统 PID（4/0） | `PPID_INVALID` |
| 映像目录 | 规范化（小写、去尾分隔符、解析 `\\?\` 前缀）后与 worker 目录完全相等 | `DIR_MISMATCH` |
| 会话 | `ProcessIdToSessionId(ppid) == ProcessIdToSessionId(self)` | `SESSION_MISMATCH` |
| 创建时间 | 父进程创建时间不晚于 worker | `TIME_ANOMALY` |
| 签名者 | WinVerifyTrust 成功，签名者证书 SHA-256 等于 pin | `SIGNER_MISMATCH` |
| pin 存在 | release 构建 pin 非空 | `PIN_MISSING` |

### 3.4 签名者哈希提取

与 `security-service/src/client_auth.c` 的 `extract_signer_hash` 语义一致：

1. `WinVerifyTrust` 使用 `WTD_UI_NONE | WTD_REVOKE_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL`
2. 从 `WTHelperProvDataFromStateData` 取 signer chain 第 0 项证书
3. 对证书 DER 做 SHA-256
4. 与 pin 做常量时间比较（`subtle::ConstantTimeEq`）
5. 结束时 `WTD_STATEACTION_CLOSE`

### 3.5 pin 的编译期来源

- `verthys-worker/build.rs` 读取环境变量 `VERTHYS_PUBLISHER_SHA256`
- 校验为 64 位小写十六进制；release 构建为空直接 `panic!` 中断构建
- debug 构建允许为空，校验函数跳过签名项，但保留目录、会话、时间校验
- 与 `security-service/CMakeLists.txt` 的 `VERTHYS_SERVICE_PUBLISHER_SHA256` 使用同一环境变量源

### 3.6 测试通道

```rust
#[cfg(debug_assertions)]
if std::env::args().any(|a| a == "--allow-untrusted-parent") {
    return Ok(());
}
```

- 该分支只存在于 debug 构建
- release 构建通过构建门禁检查二进制中不存在该字符串
- e2e 测试使用 debug worker

### 3.7 残余与测试边界

父进程校验不是不可绕过的边界，测试必须覆盖以下反例：

| 反例 | 期望 | 说明 |
| --- | --- | --- |
| 父进程提前退出，PID 被复用 | 目录/签名/时间校验至少一项失败，退出 0xE02 | Toolhelp 快照与创建时间只能降低概率，不能证明血缘 |
| 攻击者复制 worker 并 patch 校验 | 自签名或 `.vsec/.rhat` 失败，退出 0xE07 | 若同时 patch 校验逻辑，仍可绕过；属于 A1 残余 |
| 攻击者注入合法 host 后启动 worker | 校验通过 | 由 ADR-05/16 与审计承担；不承诺阻止 |
| debug worker 被替换为 release worker | 测试夹具校验构建类型与签名 | 防止测试通道污染发布 |

结论：父进程校验关闭“未修改的独立客户端”，不关闭“patch 副本/注入合法父进程”。验收与文案不得写成“同用户不可启动 worker”。

## 4. 静态核心

### 4.1 构建产物

| 产物 | 说明 |
| --- | --- |
| `verthys_core_static.lib` | C 核心静态库，仅供 worker 链接 |
| `verthys-worker.exe` | 静态链接核心的 worker（唯一交付物） |
| `verthys.dll` | 仅为调用方认证门禁与核心测试保留的构建产物；不进入发布包（P1-7） |

### 4.2 CMake 契约

新增目标，保留现有 DLL 目标直到迁移完成：

```cmake
add_library(verthys_core_static STATIC
    $<TARGET_OBJECTS:verthys_core_shared_obj>
    $<TARGET_OBJECTS:verthys_core_obj>)
target_include_directories(verthys_core_static PUBLIC include)
set_target_properties(verthys_core_static PROPERTIES
    OUTPUT_NAME verthys_core_static
    MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
target_link_libraries(verthys_core_static PUBLIC flatccrt libsodium)
```

要点：

- 静态库复用 DLL 同源对象库，避免重复编译与行为漂移；`/MD` 与 Rust worker 默认 CRT 一致
- `verthys.h` 的 `VERTHYS_API` 恒为空，导出面唯一由 `.def` 白名单控制；静态链接不需要额外的 `VERTHYS_STATIC_BUILD` 宏
- 不链接 `verthys.def`；DLL 目标在迁移完成后删除
- 核心实际链接的系统库为 `user32`、`wintrust`、`crypt32`、`shlwapi`、`psapi`、`bcrypt`、`ncrypt`、`tbs`；`advapi32` 由 libsodium 的 `RtlGenRandom` 引入，Rust 侧显式链接
- third_party（`flatccrt`、`libsodium`）以 `STATIC` 方式由 Rust 侧单独链接；构建脚本将三个 `.lib` 统一暂存到 `VERTHYS_CORE_LIB_DIR`，保持单一链接目录契约

### 4.3 Rust 链接契约

`verthys-worker/build.rs`：

```rust
// 显式目录优先；未设置时按构建根探测（release → build，debug → build_test），
// 相对路径统一按仓库根解析。
let lib_dir = env::var("VERTHYS_CORE_LIB_DIR").ok();
println!("cargo:rustc-link-search=native={lib_dir}");
println!("cargo:rustc-link-lib=static=verthys_core_static");
println!("cargo:rustc-link-lib=static=flatccrt");
println!("cargo:rustc-link-lib=static=libsodium");
for lib in ["bcrypt", "crypt32", "wintrust", "shlwapi", "psapi", "ncrypt", "tbs", "advapi32", "user32"] {
    println!("cargo:rustc-link-lib={lib}");
}
```

- `VERTHYS_CORE_LIB_DIR` 由构建脚本在编译 worker 前设置，目录中必须同时包含 `verthys_core_static.lib`、`flatccrt.lib`、`libsodium.lib`；缺失即 release 构建失败。未设置时按构建根探测（release → `build`，debug → `build_test`），第三方库目录可用 `VERTHYS_THIRD_PARTY_LIB_DIR` 单独覆盖
- 删除 worker 的 `libloading` 依赖与 `runtime/worker/dll.rs` 中的动态加载路径
- 核心初始化改为直接调用 `Verthys_Init`，符号在编译期解析
- `flatccrt`/`libsodium` 必须在核心静态库之后链接，顺序与 DLL 构建一致

### 4.4 删除清单

| 文件/配置 | 动作 |
| --- | --- |
| `core/verthys.def` | 从链接输入移除；文件可保留为历史但不再参与构建 |
| `verthys-tauri/src-tauri/tauri.conf.json` 的 `resources` 中 `verthys.dll` | 已删除（P1-7） |
| worker `runtime/worker/dll.rs` | 已删除动态加载与 DLL 哈希校验；初始化改为 `runtime/worker/init.rs`（静态符号表 `core_api.rs`） |
| worker `build.rs` 的 `DLL_HASH` 生成 | 已删除（P1-5） |
| 构建脚本 `build_dev.ps1` / `build_production.ps1` 的 DLL 部署步骤 | 已改为只部署 worker + 静态库暂存（P1-7） |
| `worker_init` 命令的 `dllPath` 参数 | 已移除（P1-9）：命令无参数、前端 `src/lib/ipc/worker.ts` 不再传参；host 预检只针对 worker 自身（架构/依赖），spawn 不再附加模块路径 |
| `ci/export_baseline.txt` | DLL 构建目标仍保留（调用方认证门禁/核心测试），导出基线暂不置空；删除 DLL 目标时再置空 |
| `worker.artifacts.json`（构建目录）与 worker/DLL 配对校验 | 已改为 worker/core 静态库配对（P1-10）：schema 2 记录 `core_static_sha256`、`flatccrt_sha256`、`libsodium_sha256` 与 worker 哈希；`-SkipWorker` 对源库、暂存副本与记录做三方比对，删除 DLL 全文件摘要绑定 |
| `build_production.ps1` 阶段 1.1 的 DLL `.vsec` 注入与校验 | 保留用于调用方认证门禁；worker 自身注入与校验在阶段 2（P1-6） |
| `scripts/lib/vsec.ps1` | 参数化目标 PE，支持 `verthys-worker.exe`；DLL 专用断言改为目标无关 |
| `rhash_gen` 的 map/pdata 输入 | 生成 worker 链接 map，`--xlist core` 覆盖静态链接后的 C 函数 |
| `core/tests` 中依赖 `verthys.dll` 的端到端用例 | 改为静态库/worker 两条路径；不得删除完整性用例 |

### 4.5 迁移期双轨

为降低一次性切换风险，允许一个短期双轨阶段：

1. 先产出 `verthys_core_static.lib`，worker 改为静态链接，DLL 仍保留但不打包
2. 验证 worker 功能、性能与完整性
3. 删除 DLL 目标与所有加载代码
4. 双轨阶段只允许存在于开发分支；发布包不得包含 DLL；不得把双轨带入 Batch 2

### 4.6 完整性连续性（P1 前置）

静态链接后，核心的自身模块从 `verthys.dll` 变为 `verthys-worker.exe`。必须证明以下链路成立后再迁移：

| 步骤 | 内容 | 失败动作 |
| --- | --- | --- |
| S-1 | 生成 worker 链接 map，确认 C 核心函数边界与 `.pdata` 可被 `rhash_gen` 解析 | 停止 P1，重新裁决 ADR-01 |
| S-2 | `rhash_gen --patch worker.exe --xlist core` 生成 `.rhat` | 停止 P1，不得跳过 |
| S-3 | 注入 `.vsec`（`.text/.rdata/.rhat` 三槽） | 停止 P1，不得发布全零 `.vsec` |
| S-4 | Authenticode 签名在 `.vsec` 注入之后；签名后不再改写被哈希节 | 构建失败 |
| S-5 | `Verthys_VerifyIntegrity` 在干净 worker 上返回 OK；改写 `.text` 后返回 KILL | 停止 P1 |
| S-6 | worker 启动自签名校验通过；patch 副本被拒 | 停止 P1 |

补充约束：

- `integrity.c` 用 `GetModuleHandleExW(FROM_ADDRESS)` 定位自身模块，静态链接后自然指向 worker；不要改成硬编码 DLL 路径
- `.vsec` 全零是开发构建语义；生产构建必须由 GATE-09 拒绝
- `.rhat` 的函数清单以 core X-macro 为准；删改符号即构建失败，不允许静默降级
- 若 S-1 证明 Rust 链接产物无法生成可用 `.rhat`，只能在“签名 DLL + 加固加载器”与“保留动态加载”之间重新裁决，不能带着关闭完整性校验的 worker 发布

## 5. 失败模式

| 场景 | 行为 |
| --- | --- |
| 父进程是调试器 | 目录/签名不匹配，退出 0xE02 |
| 父进程是 explorer.exe | 目录/签名不匹配，退出 0xE02 |
| 攻击者复制 host 到用户目录并篡改 | 目录等于 worker 目录但签名不匹配；pin 校验失败 |
| 攻击者用合法 host 启动 worker 后注入 | 校验通过；由 mitigation 与模块巡检承担 |
| 静态库缺失 | release 构建失败，不产生 worker |
| CRT 不匹配 | 链接失败；构建脚本必须显式固定 `/MD` |
| `.vsec` 全零或 `.rhat` 缺失 | GATE-09 构建失败；不得发布 |
| `.rhat` 未覆盖静态链接后的 core 函数 | S-1 失败，停止 P1 |
| 签名后再次改写 `.text/.rdata/.rhat` | 构建脚本拒绝；完整性校验失败 |
| worker 被 patch 后运行 | 自签名或 `.vsec/.rhat` 检出，退出 0xE07 |

## 6. 验收

| 编号 | 用例 | 期望 |
| --- | --- | --- |
| W-01 | 用 `cmd.exe` 直接启动 release worker | 退出 0xE02，无 stdout |
| W-02 | 用自建未签名程序启动 release worker | 退出 0xE02 |
| W-03 | 正常 `Verthys.exe` 启动 worker | ready 单行，功能正常 |
| W-04 | `dumpbin /exports verthys-worker.exe` | 无 `Verthys_*` |
| W-05 | `dumpbin /imports verthys-worker.exe` | 无 `verthys.dll` |
| W-06 | 删除 `verthys_core_static.lib` 后 release 构建 | 构建失败 |
| W-07 | release 二进制字符串扫描 `--allow-untrusted-parent` | 不存在 |
| W-08 | debug 构建带测试参数启动 | 可通过父进程校验 |
| W-09 | worker `.vsec` 读取 | 非零，三槽齐全 |
| W-10 | worker `.rhat` 读取 | 存在且覆盖 core 清单 |
| W-11 | 修改 worker `.text` 后启动 | `Verthys_VerifyIntegrity` KILL 或退出 0xE07 |
| W-12 | 用未签名副本替换 release worker | 自签名校验失败，退出 0xE07 |
| W-13 | 父进程提前退出/PID 复用 | 退出 0xE02 |
| W-14 | 正常安装包启动 worker | 功能、性能、完整性全部通过 |

## 7. 风险与缓解

| 风险 | 缓解 |
| --- | --- |
| C 与 Rust CRT 不一致导致堆跨边界释放崩溃 | 统一 `/MD`；核心不跨边界释放 Rust 分配的内存；验收增加长时间运行用例 |
| 静态链接后 worker 体积增大 | 可接受；不引入运行时解压或额外依赖 |
| 核心符号与 third_party 冲突 | 静态库内部符号默认隐藏；仅 `Verthys_*` 为全局符号，冲突时改名 |
| 双轨期忘记删除 DLL | 构建门禁检查发布包与 worker 导入表 |
| debug 测试通道泄漏到 release | 构建门禁扫描字符串 + `#[cfg(debug_assertions)]` 双重保证 |
| Rust 链接 map 无法提供 C 函数边界，`rhash_gen` 失败 | P1 spike S-1 前置；失败即停止 P1，不得跳过 `.rhat` |
| `.vsec` 注入与签名顺序错误，签名后改写被哈希节 | 构建脚本固定顺序；签名后只读校验；GATE-09 拦截 |
| worker 自签名与父进程签名使用不同 pin | GATE-06 校验 worker/service pin 一致；构建期单一环境变量来源 |
| 静态链接后核心完整性校验被跳过 | W-09/W-11 + GATE-09 双重保证；全零 `.vsec` 视为失败 |
