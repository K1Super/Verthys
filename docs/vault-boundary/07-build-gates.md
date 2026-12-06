# 07 — 构建门禁

> 本文件对应 ADR-09。目标：把架构边界变成构建期硬约束，任何回退都会让构建失败，而不是靠评审记忆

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

## 2. GATE-01 导出表为空

### 规则

- `verthys-worker.exe` 的导出表不得包含任何 `Verthys_*` 符号
- 发布包中不得存在 `verthys.dll`
- `ci/export_baseline.txt` 更新为空基线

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

同时检查发布目录不存在 `verthys.dll`，且 `tauri.conf.json` 的 `bundle.resources` 不包含该文件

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
grant = true
confirm = false

[[command]]
name = "verthys_get_record"
class = "read"
quota = "session_read"
```

### 生成

`build.rs`：

1. 读取 `policy.toml`
2. 校验每条命令的 `class` 在枚举内
3. 生成 `tauri_build::AppManifest` 命令列表
4. 生成 `capabilities/default.json` 到 `OUT_DIR`，包含每个命令的 `allow-<command>` 权限

### 校验

CI 比对：

- `policy.toml` 中的命令集合
- `generate_handler!` 注册的命令集合
- 生成的 capability 权限集合

三者必须完全相等；缺少任一方向即失败

## 6. GATE-05 策略表覆盖率

### 实现

扩展 `ci/ast_analyze`（已有 `syn` 依赖）：

1. 解析 `src-tauri/src/lib.rs`
2. 定位 `.invoke_handler(tauri::generate_handler![...])`
3. 提取全部命令标识符，去除模块前缀
4. 与 `policy.toml` 的命令名比对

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
- 发布清单记录 pin 与两个二进制哈希
- `verthys-worker.exe` 中的 pin 与 `VerthysSecuritySvc.exe` 中的 pin 相等

### 实现

- worker `build.rs`：release 为空直接 `panic!`
- service CMake：`VERTHYS_REQUIRE_SERVICE_SIG=ON` 时为空直接 `FATAL_ERROR`
- CI：从两个二进制中提取 pin 字符串并比较

## 8. GATE-07 发布包

### 规则

发布目录与安装包中不得包含：

- `verthys.dll`
- `*.pdb`
- 测试二进制（`verthys_service_probe.exe`、`verthys_fake_service.exe`）

### 实现

在 `ci/release_preflight.ps1` 增加文件清单检查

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

## 10. CI 集成

`ci/run_ci.ps1` 增加阶段：

```
Phase A：编译 core 静态库
Phase B：编译 worker（release）
Phase C：编译 service 与 setup（release）
Phase D：GATE-01 / GATE-02 / GATE-03
Phase E：GATE-04 / GATE-05（需要生成物）
Phase F：GATE-06 / GATE-07 / GATE-08
```

任一阶段失败立即停止，输出门禁编号、失败对象、修复指引

## 11. 门禁豁免

- 不提供命令行开关
- 唯一豁免方式是修订 ADR 并更新本文件与对应门禁
- 豁免记录写入 `09-review-record.md`

## 12. 验收

| 编号 | 用例 | 期望 |
| --- | --- | --- |
| B-01 | 人为在 worker 导出 `Verthys_Test` | GATE-01 失败 |
| B-02 | 人为还原 worker 的 `LoadLibrary` | GATE-02 失败 |
| B-03 | 人为在服务调用 `CreateServiceW` | GATE-03 失败 |
| B-04 | 新增命令不登记策略 | GATE-05 失败 |
| B-05 | 策略表登记但未注册 | GATE-04 失败 |
| B-06 | 清空 pin 构建 release | GATE-06 失败 |
| B-07 | 发布目录放入 `verthys.dll` | GATE-07 失败 |
| B-08 | 在 worker 保留测试参数分支 | GATE-08 失败 |
