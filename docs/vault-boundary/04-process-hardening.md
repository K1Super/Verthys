# 04 — 进程加固

> 本文件对应 ADR-05。目标：所有安全进程在启动早期应用分层 mitigation，关键策略失败即拒绝启动，且不破坏 WebView2

---

## 1. 分层原则

- Tier-1：安全关键且与进程能力兼容的策略；任一失败导致进程退出
- Tier-2：有兼容风险或依赖构建期配合的策略；失败记录并上报，不阻断启动
- 不允许把 Tier-1 静默降级为 Tier-2；需要降级必须修订 ADR-05 并记录原因

## 2. 策略矩阵

| 策略 | host | worker | service | 级别 |
| --- | --- | --- | --- | --- |
| DEP（Permanent） | 是 | 是 | 是 | Tier-1 |
| ASLR（强制） | 链接器默认 | 链接器默认 | 链接器默认 | 构建期 |
| CFG | 是（构建期） | 是（构建期） | 是（构建期） | Tier-2 运行时验证 |
| DynamicCode（ACG） | 否 | 是 | 是 | worker/service Tier-1 |
| ExtensionPointDisable | 是 | 是 | 是 | Tier-1 |
| ImageLoad（NoRemote / NoLowLabel / PreferSystem32） | 是 | 是 | 是 | Tier-1 |
| StrictHandle | 是 | 是 | 否 | host/worker Tier-1 |
| ChildProcess（禁止创建子进程） | 否 | 是 | 否 | worker Tier-1 |
| SignaturePolicy | Audit → 生产阻断 | 不设 | 不设 | host Tier-2 |
| RedirectionTrust | 是 | 是 | 是 | host/worker Tier-1，service Tier-2 |
| Win32k 系统调用禁用 | 否 | 否 | 否 | 不启用（与 shell32 冲突） |

### 2.1 host 不设 ACG

WebView2 的 V8 需要 JIT，启用 `ProcessDynamicCodePolicy` 会导致渲染进程无法工作。host 的加固集合以上表为准；worker 不加载 WebView2，必须启用 ACG

### 2.2 service 不设 StrictHandle

服务需要处理驱动与 SCM 句柄，严格句柄校验的兼容收益低于风险，列为不启用；若后续验证无影响可升级

## 3. 实现位置

| 进程 | 文件 | 入口 |
| --- | --- | --- |
| host | `src-tauri/src/security/hardening/process.rs` | `run_ui()` 创建窗口前 |
| worker | `verthys-worker/src/defense.rs` | `apply_process_sandbox()`，加载核心前 |
| service | `security-service/src/service_main.c` | `apply_process_mitigations()`，服务初始化前 |

三处共用同一份策略常量语义，但各自实现；构建门禁校验三处的 Tier-1 集合与本文档一致

## 4. host 实现

### 4.1 应用顺序

```
DEP(Permanent)
→ ExtensionPointDisable
→ ImageLoad
→ RedirectionTrust
→ StrictHandle
→ SignaturePolicy(Audit)
→ CFG 运行时验证
```

必须在创建任何窗口、加载 WebView2、加载业务 DLL 之前完成。`main.rs` 在 `harden_process_environment()` 之后立即调用

### 4.2 失败动作

| 策略 | 失败动作 |
| --- | --- |
| Tier-1 | `TaskDialogIndirect` 显示“安全策略初始化失败（代码 X）”，退出码 `0xE10` |
| Tier-2 | 写审计 `HardeningDegraded`，继续启动 |

### 4.3 结构体与标志

```rust
PROCESS_MITIGATION_DEP_POLICY { Enable: 1, Permanent: 1 }
PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY { DisableExtensionPoints: 1 }
PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
    NoRemoteImages: 1, NoLowMandatoryLabelImages: 1, PreferSystem32Images: 1
}
PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY { EnforceRedirectionTrust: 1 }
PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY {
    RaiseExceptionOnInvalidHandleReference: 1, HandleExceptionsPermanentlyEnabled: 0
}
PROCESS_MITIGATION_SIGNATURE_POLICY { AuditMicrosoftSignedOnly: 1 }  // 第一阶段
```

### 4.4 SignaturePolicy 分阶段

- 第一阶段：`AuditMicrosoftSignedOnly`，只记录
- 第二阶段：完成白名单验证后切换 `MicrosoftSignedOnly`
- 切换条件：连续两个发布周期审计日志无阻断项；自有组件全部微软或自有证书签名；WebView2 组件通过验证
- 未满足条件不得切换，切换失败回退到 Audit 必须记录并告警

## 5. worker 实现

现状已启用：ChildProcess、ImageLoad、ACG、StrictHandle、ExtensionPointDisable。需要补齐：

1. 在 `apply_process_sandbox()` 中增加 RedirectionTrust（Tier-1）
2. 校验 ImageLoad 的 `NoLowMandatoryLabelImages` 与 `PreferSystem32Images` 位与本文档一致
3. 增加 Tier 分类表，失败时返回具体策略名与错误码
4. 启动后读回 `GetProcessMitigationPolicy`，与期望值比对；不一致按 Tier-1 处理

worker 的 mitigation 必须在静态核心初始化之前完成；静态链接不改变这一要求

## 6. service 实现

现状已启用：DEP、CFG、DynamicCode、ExtensionPoint、ImageLoad。需要：

1. 增加 RedirectionTrust（Tier-2，记录失败）
2. 读回验证并写事件日志
3. 保持 `apply_process_mitigations()` 失败即停止服务（已是 fail-closed）

## 7. CFG 构建开关

### 7.1 CMake

```cmake
# 核心静态库、服务、Setup
target_compile_options(<target> PRIVATE /guard:cf)
target_link_options(<target> PRIVATE /guard:cf)
```

### 7.2 Rust

在 `.cargo/config.toml` 或构建脚本中：

```toml
[target.x86_64-pc-windows-msvc]
rustflags = ["-C", "control-flow-guard"]
```

### 7.3 验证

- `dumpbin /headers` 检查 `Guard CF` 标志
- 运行时 `GetProcessMitigationPolicy(ProcessControlFlowGuardPolicy)` 读回
- CI 增加两项检查

## 8. 失败模式

| 场景 | 行为 |
| --- | --- |
| 旧系统不支持某策略 | Tier-1 失败 → 退出；兼容性由支持矩阵定义 |
| 安全软件注入 AppInit | ExtensionPointDisable 阻断；失败则退出 |
| WebView2 从非标准路径加载 | ImageLoad 允许 Program Files 路径；runtime 校验另行处理 |
| 输入法依赖全局钩子 | ExtensionPointDisable 可能影响；验收覆盖中文输入法 |
| CFG 未编译 | 运行时策略设置成功但不生效；构建门禁保证编译开关 |
| 策略被父进程继承后冲突 | 采用“只增不减”并集写入，避免放宽既有策略 |

## 9. 支持矩阵

- Windows 10 1809 及以上：RedirectionTrust 可用
- Windows 10 1903 及以上：全部策略可用
- Windows 11：全部策略可用
- 低于 1809：安装器拒绝安装并提示升级

## 10. 验收

| 编号 | 用例 | 期望 |
| --- | --- | --- |
| H-01 | host 启动后读回 Tier-1 全部位 | 全为 1 |
| H-02 | worker 启动后读回 Tier-1 全部位 | 全为 1 |
| H-03 | service 启动后读回 Tier-1 全部位 | 全为 1 |
| H-04 | 人为使 ExtensionPointDisable 失败 | host 显示错误并退出 0xE10 |
| H-05 | 中文输入法输入 | 正常 |
| H-06 | WebView2 正常加载页面 | 正常 |
| H-07 | `dumpbin /headers` 检查 CFG | Guard CF 存在 |
| H-08 | 审计日志检查 Tier-2 降级 | 有 `HardeningDegraded` 记录 |

## 11. 风险

| 风险 | 缓解 |
| --- | --- |
| ExtensionPointDisable 影响输入法 | 验收覆盖；必要时修订 ADR 并降级 |
| RedirectionTrust 影响 WebView2 缓存重定向 | 验收覆盖首次启动与更新场景 |
| Tier-1 失败导致无法启动 | 提供错误码与支持文档；不提供静默绕过 |
| CFG 与第三方库冲突 | 只对自有目标开启；系统库不受影响 |
