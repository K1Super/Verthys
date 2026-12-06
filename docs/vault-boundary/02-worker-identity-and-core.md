# 02 — Worker 身份校验与静态核心

> 本文件对应 ADR-01 与 ADR-02。目标：让 worker 成为“只有受信宿主才能启动的唯一持钥进程”，并彻底移除 DLL 解密入口

---

## 1. 目标与不变量

实施后必须成立：

1. release 构建的 worker 只能在父进程为安装目录内、签名者等于固定 pin 的 `Verthys.exe` 时启动
2. worker 不再加载任何外部 `verthys.dll`
3. 仓库交付物中不存在 `Verthys_V4Unlock`、`Verthys_Export` 等导出符号
4. 父进程校验失败时不产生任何协议输出

## 2. 启动状态机

### 2.1 目标顺序

```
S0 进程入口
  ├─ 父进程身份校验失败 → Exit(0xE02)，只写 stderr 一行
  ├─ bootstrap 读取失败 → Exit(0xE04)
  ├─ early DLL policy 失败 → Exit(0xE03)
  ├─ Tier-1 mitigation 失败 → Exit(0xE05)
  └─ 全部通过 → ready 单行 → 主循环
```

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

## 4. 静态核心

### 4.1 构建产物

| 产物 | 说明 |
| --- | --- |
| `verthys_core_static.lib` | C 核心静态库，仅供 worker 链接 |
| `verthys-worker.exe` | 静态链接核心的 worker |
| 删除 `verthys.dll` | 不再构建为交付物 |

### 4.2 CMake 契约

新增目标，保留现有 DLL 目标直到迁移完成：

```cmake
add_library(verthys_core_static STATIC ${VERTHYS_CORE_SOURCES})
target_include_directories(verthys_core_static PUBLIC include)
target_compile_definitions(verthys_core_static PRIVATE
    VERTHYS_STATIC_BUILD=1
    _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN NOMINMAX)
set_target_properties(verthys_core_static PROPERTIES
    MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
```

要点：

- 静态库使用 `/MD`，与 Rust worker 默认 CRT 一致
- `VERTHYS_STATIC_BUILD=1` 使 `verthys.h` 中 `VERTHYS_API` 展开为空
- 不链接 `verthys.def`；DLL 目标在迁移完成后删除
- 核心依赖的系统库（`bcrypt`、`crypt32`、`wintrust`、`advapi32`、`user32` 等）由静态库以 `target_link_libraries(... INTERFACE ...)` 传递给 worker
- third_party（flatcc 等）以 `OBJECT` 或 `STATIC` 方式并入，避免重复符号

### 4.3 Rust 链接契约

`verthys-worker/build.rs`：

```rust
let lib_dir = env::var("VERTHYS_CORE_LIB_DIR")
    .expect("VERTHYS_CORE_LIB_DIR 未设置");
println!("cargo:rustc-link-search=native={lib_dir}");
println!("cargo:rustc-link-lib=static=verthys_core_static");
for lib in ["bcrypt", "crypt32", "wintrust", "advapi32", "user32", "ole32", "shell32"] {
    println!("cargo:rustc-link-lib={lib}");
}
```

- `VERTHYS_CORE_LIB_DIR` 由构建脚本在编译 worker 前设置
- release 构建必须存在该目录与 `.lib`，否则构建失败
- 删除 worker 的 `libloading` 依赖与 `runtime/worker/dll.rs` 中的动态加载路径
- 核心初始化改为直接调用 `Verthys_Init`，符号在编译期解析

### 4.4 删除清单

| 文件/配置 | 动作 |
| --- | --- |
| `core/verthys.def` | 从链接输入移除；文件可保留为历史但不再参与构建 |
| `verthys-tauri/src-tauri/tauri.conf.json` 的 `resources` 中 `verthys.dll` | 删除 |
| worker `runtime/worker/dll.rs` | 删除动态加载与 DLL 哈希校验；改为静态初始化 |
| worker `build.rs` 的 `DLL_HASH` 生成 | 删除 |
| 构建脚本 `build_dev.ps1` / `build_production.ps1` 的 DLL 部署步骤 | 改为部署静态库并设置 `VERTHYS_CORE_LIB_DIR` |
| `worker_init` 命令的 `dllPath` 参数 | 删除参数；前端 `src/lib/ipc/worker.ts` 同步移除传参 |
| `ci/export_baseline.txt` | 改为空导出基线 |

### 4.5 迁移期双轨

为降低一次性切换风险，允许一个短期双轨阶段：

1. 先产出 `verthys_core_static.lib`，worker 改为静态链接，DLL 仍保留但不打包
2. 验证 worker 功能与性能
3. 删除 DLL 目标与所有加载代码
4. 双轨阶段不得超过一个发布周期，且发布包不得包含 DLL

## 5. 失败模式

| 场景 | 行为 |
| --- | --- |
| 父进程是调试器 | 目录/签名不匹配，退出 0xE02 |
| 父进程是 explorer.exe | 目录/签名不匹配，退出 0xE02 |
| 攻击者复制 host 到用户目录并篡改 | 目录等于 worker 目录但签名不匹配；pin 校验失败 |
| 攻击者用合法 host 启动 worker 后注入 | 校验通过；由 mitigation 与模块巡检承担 |
| 静态库缺失 | release 构建失败，不产生 worker |
| CRT 不匹配 | 链接失败；构建脚本必须显式固定 `/MD` |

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

## 7. 风险与缓解

| 风险 | 缓解 |
| --- | --- |
| C 与 Rust CRT 不一致导致堆跨边界释放崩溃 | 统一 `/MD`；核心不跨边界释放 Rust 分配的内存；验收增加长时间运行用例 |
| 静态链接后 worker 体积增大 | 可接受；不引入运行时解压或额外依赖 |
| 核心符号与 third_party 冲突 | 静态库内部符号默认隐藏；仅 `Verthys_*` 为全局符号，冲突时改名 |
| 双轨期忘记删除 DLL | 构建门禁检查发布包与 worker 导入表 |
| debug 测试通道泄漏到 release | 构建门禁扫描字符串 + `#[cfg(debug_assertions)]` 双重保证 |
