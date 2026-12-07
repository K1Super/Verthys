# 07 — 构建门禁

> 本文件对应 ADR-09 与 ADR-18。目标：把架构边界变成构建期硬约束，任何回退都会让构建失败，而不是靠评审记忆
> Last updated: 2026-12-07 · 维护人：K1Super

---

## 1. 门禁清单

| 编号 | 门禁 | 失败后果 |
| --- | --- | --- |
| GATE-01 | worker 导出表为空 | 构建失败 |
| GATE-02 | worker 导入表不含 `verthys.dll` | 构建失败 |
| GATE-03 | 常驻服务导入表白名单 | 构建失败 |
| GATE-04 | capability 覆盖率 | 构建失败 |
| GATE-05 | 策略表覆盖率 | 构建失败 |
| GATE-06 | 发布签名 pin 一致且非空 | 构建失败 |
| GATE-07 | 发布包不含 `verthys.dll` | 构建失败 |
| GATE-08 | release 二进制不含测试后门字符串 | 构建失败 |
| GATE-09 | worker `.vsec` 基准与当前节字节匹配、`.rhat` 覆盖 core X 清单 | 构建失败 |
| GATE-10 | release 不含网关/完整性/父校验绕过字符串 | 构建失败 |
| GATE-11 | 分类台账与策略一致：降级命令必须 S/I + confirm | 构建失败 |
| GATE-12 | capability 生成机制可重复且源树一致 | 构建失败 |
| GATE-13 | host/worker/service 的 Tier-1 集合与策略矩阵一致 | 构建失败 |

## 2. GATE-01 导出表为空

### 规则

- `verthys-worker.exe` 的导出表不得包含任何 `Verthys_*` 符号
- 发布包中不得存在 `verthys.dll`
- `ci/export_baseline.txt` 暂保留（DLL 目标仍用于调用方认证门禁/核心测试）；删除 DLL 目标时再置空

### 实现

```powershell
dumpbin /nologo /exports build\release\verthys-worker.exe |
  Select-String 'Verthys_' | ForEach-Object { $fail = $true }
if ($fail) { Write-Error '[GATE-01] worker 导出表包含 Verthys_* 符号' }
```

### 修复指引

若出现导出，说明静态核心被错误地以 DLL 方式链接，或 worker 又引入了 `libloading`

## 3. GATE-02 worker 导入表

### 规则

`dumpbin /imports verthys-worker.exe` 输出中不得出现 `verthys.dll`

### 实现

`dumpbin /imports` 只检查 worker 导入表；发布包/license 资源不含 `verthys.dll` 由 GATE-07 与 staging 脚本保证

## 4. GATE-03 服务导入表白名单

### 规则

常驻服务不得导入以下符号（见 `05-service-boundary.md` 3.2）：

```
OpenSCManagerW, CreateServiceW, ChangeServiceConfigW, ChangeServiceConfig2W,
DeleteService, StartServiceW, ControlService, AdjustTokenPrivileges,
SetupDiCreateDeviceInfoList, SetupDiCallClassInstaller,
SHCreateDirectoryExW, CopyFileW, MoveFileExW
```

允许 `DeviceIoControl`、`OpenProcess`、`OpenProcessToken`、`LookupPrivilegeValueW`

### 实现

```powershell
$imports = dumpbin /nologo /imports VerthysSecuritySvc.exe
foreach ($symbol in $forbidden) {
  if ($imports -match "\b$symbol\b") {
    Write-Error "[GATE-03] 常驻服务导入了禁止符号: $symbol"
  }
}
```

### 演进

- 新增允许符号必须提交 ADR 修订
- 白名单以符号为粒度，不以 DLL 为粒度
- 可在门禁前增加一个周期的审计模式，只告警不失败；正式门禁必须失败

## 5. GATE-04 capability 覆盖率

### 唯一真相

`src-tauri/src/security/gateway/policy.toml`

结构：

```toml
[[command]]
name = "verthys_unlock"
class = "sensitive"
grant = "dialog"
confirm = false
reduces_protection = false

[[command]]
name = "verthys_get_record"
class = "read"
grant = "none"
confirm = false
quota = { kind = "session_read_records", unit = "records", amount = 50000, scope = "session" }
```

### 生成

预构建生成器（在 `tauri_build::build()` 之前运行）：

1. 读取 `policy.toml`
2. 校验每条命令的 `class`、`grant`、`confirm` 在枚举内
3. 生成 `tauri_build::AppManifest` 命令列表
4. 生成 `src-tauri/capabilities/app.json` 到源树，包含每个命令的 `allow-<command>` 权限
5. 生成器输出纳入版本控制，不依赖 `OUT_DIR` 临时文件

### 校验

GATE-04 只比对：

- `policy.toml` 中的命令集合
- `permissions/app.toml` 的 `commands.allow` 命令集合

Tauri 权限标识把命令下划线转成连字符：`verthys_preflight` → `allow-verthys-preflight`；比对时统一转回下划线，避免误报。

每个策略命令必须有 allow，每个 allow 必须有策略；缺少任一方向即失败。`generate_handler!` 与策略的比对由 GATE-05 负责。`capabilities/default.json` 必须引用 `allow-app-commands`，由 GATE-12 校验。

## 6. GATE-05 策略表覆盖率

### 实现

扩展 `ci/ast_analyze`（已有 `syn` 依赖）：

1. 解析 `src-tauri/src/lib.rs`
2. 定位 `.invoke_handler(tauri::generate_handler![...])`
3. 提取全部命令标识符，去除模块前缀
4. 与 `policy.toml` 双向比对：注册未登记、登记未注册都失败

### 失败信息

```
[GATE-05] 以下命令未在 policy.toml 登记：
  - verthys_new_feature
修复：在 policy.toml 增加条目并选择 class
```

## 7. GATE-06 签名 pin

### 规则

- release 构建 `VERTHYS_PUBLISHER_SHA256` 非空且为 64 位小写十六进制
- worker `build.rs` 读取 `VERTHYS_PUBLISHER_SHA256`
- service CMake 读取 `VERTHYS_SERVICE_PUBLISHER_SHA256`
- 构建脚本必须把两者设为同一值；CI 校验两者相等
- 发布清单记录 pin 与 worker/service/Setup 的哈希
- `verthys-worker.exe` 中的 pin、worker 自签名校验 pin、`VerthysSecuritySvc.exe` 的 pin 三者相等
- 签名顺序必须在 `.vsec` 注入之后；签名后只读验证，不再改写被哈希节
- Batch 2 的 `VerthysSetup.exe` 使用同一发布者 pin；安装器校验 Setup 与载荷签名

### 实现

- worker `build.rs`：release 为空直接 `panic!`
- service CMake：`VERTHYS_REQUIRE_SERVICE_SIG=ON` 时为空直接 `FATAL_ERROR`
- CI：从 worker/service/Setup 中提取 pin 与签名者，任一不一致即失败
- GATE-09 校验最终字节的 `.vsec/.rhat` 有效性（签名顺序由 `build_production.ps1` 固定：链接 → `.rhat` → `.vsec` → 签名 → 只读复核）

## 8. GATE-07 发布包

### 规则

发布目录与安装包中不得包含：

- `verthys.dll`
- `*.pdb`
- 测试二进制（`verthys_service_probe.exe`、`verthys_fake_service.exe`）

### 实现

`ci/gates/run_gates.ps1` 扫描 `verthys-tauri/src-tauri/target/release`、`src-tauri/binaries`、`verthys-tauri/target/release`、`build/release` 中的 `.exe/.dll`，拒绝 `verthys.dll` 与测试二进制；PDB 只在会进入安装包的 `src-tauri/binaries` 与 `src-tauri/target/release/bundle` 检查，避免把 Rust 构建中间目录的正常 PDB 判红。文本读取统一显式 UTF-8，PS5.1 与 PS7 结果一致。

## 9. GATE-08 测试后门

### 规则

release 二进制不得包含：

- `--allow-untrusted-parent`
- `VERTHYS_TEST_MACHINE_LIMITER_BYPASS`
- `test_ignore_client_auth`
- `test_ignore_user_quota`
- `test_allow_unsigned`

### 实现

```powershell
$bytes = [IO.File]::ReadAllBytes($exe)
$text = [Text.Encoding]::ASCII.GetString($bytes)
foreach ($needle in $forbidden) {
  if ($text.Contains($needle)) { Write-Error "[GATE-08] 发现测试后门: $needle" }
}
```

说明：`VERTHYS_TEST_MACHINE_LIMITER_BYPASS` 当前由开发脚本设置，生产构建不得包含读取逻辑

## 10. GATE-09 worker 完整性

### 规则

- `verthys-worker.exe` 必须存在 `.vsec` 节，且基准与当前 `.text/.rdata/.rhat` 字节匹配（使用与构建期相同的 HMAC 实现，不接受“非零即通过”）
- `.rhat` 节必须存在，magic=`VRHT`、version=1、count 等于 X-macro 清单条数，且每条 `rva/size` 有效
- 签名顺序必须是：链接 → `rhash_gen` → `.vsec` 注入 → Authenticode → 只读验证
- 签名后不得再次改写 `.text/.rdata/.rhat/.vsec`
- 只接受打包路径（`verthys-tauri/binaries/`）上的最终交付字节，不回退到开发/测试构建目录；staged worker 缺失即 FAIL
- staged worker 的 SHA-256 必须与 `bundle-assets.json` 的 `worker.sha256` 一致，防止校验过期副本

### 实现

```powershell
# .vsec：调用构建期同一实现（vsec.ps1），逐槽重算 HMAC
$vsecOk = Test-VsecBaseline -DllPath $WorkerExe
# .rhat：解析节头并核对 X-macro 条数
$count = [BitConverter]::ToUInt16($bytes, $rhatRawPtr + 6)
if ($magic -ne 'VRHT' -or $version -ne 1 -or $count -ne (Get-ExpectedRhashCount)) {
  Write-Error '[GATE-09] worker .rhat 未覆盖 core X 清单'
}
```

### 修复指引

若 `.vsec` 全零，说明仍在用 DLL 的完整性流程；检查 `build_production.ps1` 是否对 worker 调用了 `.vsec` 注入

## 11. GATE-10 绕过字符串

### 规则

release 二进制不得包含：

- `VERTHYS_GATEWAY_BYPASS`
- `VERTHYS_SKIP_INTEGRITY`
- `VERTHYS_SKIP_PARENT_CHECK`
- `gateway_disabled`
- 任何运行时关闭网关、跳过完整性或父进程校验的配置键

### 实现

复用 GATE-08 的字节扫描，单独报告 GATE-10，便于定位

## 12. GATE-11 分类台账

### 规则

- `policy.toml` 中 `reduces_protection=true` 的命令必须是 S 或 I
- 这类命令必须 `confirm=true`，除非台账给出逐参数反证
- 台账必须覆盖全部 S/W 命令；缺一条即失败

### 实现

扩展 `ci/ast_analyze` 读取 `policy.toml` 与分类台账（`docs` 或 `policy` 同目录的 `classification.md`），比对命令集合与字段

## 13. GATE-12 capability 生成一致性

### 规则

GATE-12 校验生成机制，不重复 GATE-04/05 的集合比对：

- `permissions/app.toml` 必须存在，`commands.allow` 非空，并由 `capabilities/default.json` 引用 `allow-app-commands`
- P0 使用单个应用权限集；P2 若生成逐命令 `capabilities/app.json`，必须与同一命令清单一致
- `ci/tools/generate_app_permission.ps1` 从 `policy.toml` 生成 `permissions/app.toml`；同一输入连续运行两次输出字节一致
- 不得只写 `OUT_DIR` 后假设会被打包；不得手写 160+ 条 `allow-*`
- 集合相等由 GATE-04（policy ↔ app 权限集）与 GATE-05（generate_handler ↔ policy）负责

## 14. GATE-13 跨进程 Tier-1 集合

### 规则

三处加固实现各自维护 Tier-1 集合，必须与策略矩阵完全一致，且同一语义的策略不得在不同进程落入不同级别：

- host：`dep_permanent`、`extension_point_disable`、`image_load`、`redirection_trust`、`strict_handle`（5 项）
- worker：host 五项 + `child_process`、`dynamic_code`（7 项）
- service：`dep`、`dynamic_code`、`extension_point`、`image_load`（4 项）

固定边界：

- host 不得设置 ACG 与 ChildProcess：WebView2 的 V8 需要 JIT（`04 §2.1`）
- service 不得设置 StrictHandle 与 ChildProcess（`04 §2.2`）
- RedirectionTrust 在 host/worker 为 Tier-1，在 service 为 Tier-2
- CFG 在任何进程都不得计入 Tier-1；host/worker/service 都必须保留 Tier-2 读回或记录
- host 必须保留 Tier-2 `signature_audit`，worker 必须保留 Tier-2 `control_flow_guard`

### 实现

`ci/gates/gate_tier1_sets.ps1` 直接解析源文件，不维护第二份策略表：

- host：提取 `apply_and_verify` 调用中的策略名与 Tier-1 位；位为 0 视为 Tier-2
- worker：解析 `TIER1_POLICIES`/`TIER2_POLICIES` 的策略名与声明数量
- service：解析 `g_mitigations` 的名称、级别、可设置标志与条目数量

service 的 `dep`/`extension_point` 在比较前映射为 `dep_permanent`/`extension_point_disable`，只做命名归一，不改变级别判定。文件缺失、调用点或条目解析不到、集合为空、条目重复、声明数量不符均判 FAIL，不提供跳过开关。

`run_gates.ps1` 以 GATE-13 输出结果；脚本独立执行时以退出码 0/1 表示 PASS/FAIL。

### 负控

从临时副本的 `TIER1_POLICIES` 删除 `redirection_trust` 后运行 GATE-13，必须 FAIL 并报告 worker 缺少该策略；未修改副本必须 PASS。

## 15. CI 集成

`ci/run_ci.ps1` 增加阶段：

```
Phase A：编译 core 静态库
Phase B：编译 worker（release）
Phase C：编译 service 与 setup（release）
Phase D：GATE-01 / GATE-02 / GATE-03
Phase E：GATE-04 / GATE-05 / GATE-11 / GATE-12 / GATE-13（需要生成物或源文件）
Phase F：GATE-06 / GATE-07 / GATE-08 / GATE-09 / GATE-10
Phase G：篡改 worker 的完整性负向测试
Phase H：Batch 2 安装、升级、卸载、回退 E2E
```

任一阶段失败立即停止，输出门禁编号、失败对象、修复指引

## 16. 门禁豁免

- 不提供命令行开关
- 唯一豁免方式是修订 ADR 并更新本文件与对应门禁
- 豁免记录写入 `09-review-record.md`

## 17. 验收

| 编号 | 用例 | 期望 |
| --- | --- | --- |
| B-01 | 人为在 worker 导出 `Verthys_Test` | GATE-01 失败 |
| B-02 | 人为还原 worker 的 `LoadLibrary` | GATE-02 失败 |
| B-03 | 人为在服务调用 `CreateServiceW` | GATE-03 失败 |
| B-04 | 新增命令不登记策略 | GATE-05 失败 |
| B-05 | 策略表登记但未注册 | GATE-05 失败 |
| B-06 | 清空 pin 构建 release | GATE-06 失败 |
| B-07 | 发布目录放入 `verthys.dll` | GATE-07 失败 |
| B-08 | 在 worker 保留测试参数分支 | GATE-08 失败 |
| B-09 | 人为把 worker `.vsec` 清零 | GATE-09 失败 |
| B-10 | 保留 `VERTHYS_GATEWAY_BYPASS` 字符串 | GATE-10 失败 |
| B-11 | 把 `security_session_stop` 标为 W 且无确认 | GATE-11 失败 |
| B-12 | capability 缺少策略中的命令 | GATE-04 失败 |
| B-13 | 签名后再次改写 worker `.text` | GATE-09 或完整性负向测试失败 |
| B-14 | 生成器输出与源树 capability 不一致 | GATE-12 失败 |
| B-15 | 从 worker `TIER1_POLICIES` 删除 `redirection_trust` | GATE-13 失败 |
