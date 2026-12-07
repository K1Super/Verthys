# 06 — 密钥生命周期、审计与配额

> 本文件对应 ADR-07（Batch 3 延期）与 ADR-08（Batch 2 缩减范围）。目标：Batch 2 只做本地审计链、服务请求日志与 unlock/export 会签；宿主零口令与全量服务持久配额不在本轮实施
> Last updated: 2026-12-06 · 维护人：K1Super

---

## 0. 批次裁决

| 事项 | 批次 | 裁决 |
| --- | --- | --- |
| 本地审计链扩展（网关拒绝、配额、grant、降级） | Batch 1 | 实施 |
| 服务请求日志 + unlock/export 会签 | Batch 2 | 实施 |
| 服务持久配额（仅 export/unlock） | Batch 2 | 实施 |
| 宿主零口令（ADR-07） | Batch 3 | 延期 |
| 全量服务持久配额（所有类别） | Batch 3 | 延期 |

延期的理由：同用户解封 DPAPI 后仍可重实现或读内存，宿主零口令不改变 A1 主路径；六个密钥调用点改造成本高。除非后续增加进程 DACL/防读，否则不把它当作安全边界。

## 1. 宿主零口令（Batch 3）

### 1.1 现状调用点

以下命令当前由 host 读取 DPAPI 口令后转发：

| 文件 | 用途 |
| --- | --- |
| `src-tauri/src/controller/vault/verthys_controller/create.rs` | 创建容器，`load_or_create_container_password` |
| `src-tauri/src/controller/vault/verthys_controller/unlock.rs` | 普通解锁，`load_existing_container_password` |
| `src-tauri/src/controller/vault/verthys_controller/recovery.rs` | 恢复会话重绑 |
| `src-tauri/src/controller/keys/keyfile_controller.rs` | keyfile 启用/关闭/重封 |
| `src-tauri/src/controller/vault/module_controller.rs` | 模块操作 |
| `src-tauri/src/security_commands/vault_rotate_bridge.rs` | 全库轮换 |

### 1.2 目标（Batch 3）

- host 不再调用 `load_existing_container_password` / `load_or_create_container_password`
- 口令材料只由 worker 读取与持有
- 前端 API 形状不变；错误码 `E_KEY_MATERIAL_MISSING` 仍由 host 透传

Batch 1/2 不实施以上改造。Batch 1 的 host 仍在 create/unlock 路径中短暂持有容器口令，验收不得声称“host 零口令”；K-01 只在 Batch 3 通过。

重新立项的前置条件：

1. 先证明 host 增加进程 DACL/防读后，A1 的 `PROCESS_VM_READ` 路径确实被阻断；否则本改造只减少拷贝，不改变边界
2. 六个调用点的 session op 协议一次设计完成，不保留 host 读取兜底
3. 失败关闭：worker 读不到口令必须返回 `E_KEY_MATERIAL_MISSING`，不得生成新口令

### 1.3 共享模块

新建 `crates/verthys-secret`：

```
verthys-secret/
  src/lib.rs
  src/dpapi.rs          // CryptProtectData / CryptUnprotectData
  src/container_secret.rs // load_or_create / load_existing / migrate / restore
```

- host 与 worker 均依赖该 crate
- host 仅保留“口令材料不存在”的错误映射，不再保留读取函数
- worker 在 create/unlock 时读取口令材料；缺失返回 `E_KEY_MATERIAL_MISSING`

### 1.4 worker 会话密钥

worker 在解锁成功后维护：

```rust
struct SessionSecret {
    password: Zeroizing<Vec<u8>>,   // 来自 verthys-secret
    unlocked_at: Instant,
    container_path_hash: [u8; 32],
}
```

- 仅内存驻留，不落盘、不进日志、不返回 host
- `verthys_lock`、`verthys_prepare_lock` 成功、worker 退出、巡检熔断、panic 钩子统一清零
- 生命周期与 `VtyVault` 会话绑定：`VtyVault` 释放前先清零 `SessionSecret`

### 1.5 worker 协议新增

| op | 参数 | 行为 |
| --- | --- | --- |
| `v4_create_session` | 路径、preset、keyfile_path | worker 读取/生成本机口令，创建容器，建立会话 |
| `v4_unlock_session` | 路径、keyfile_path、recovery_code | worker 读取本机口令并解锁 |
| `v4_session_keyfile_enable` | keyfile_path | 使用会话口令调用 C API |
| `v4_session_keyfile_disable` | 无 | 同上 |
| `v4_session_reseal_device` | keyfile_path | 同上 |
| `v4_session_recovery_rotate` | 新恢复码参数 | 同上 |
| `v4_session_module_op` | 模块 op 与参数 | 使用会话口令执行模块操作 |
| `v4_session_rotate_*` | 轮换参数 | 使用会话口令执行轮换 |

约束：

- 上述 op 只能在 `Unlocked` 会话状态调用
- 参数中不得出现口令；worker 拒绝任何携带 `password` 字段的请求
- 响应不得包含口令或口令派生结果

### 1.6 host 改造

- 删除 `load_existing_container_password`、`load_or_create_container_password` 的调用
- 删除 `existing_password()` 辅助函数
- `verthys_create`、`verthys_unlock`、keyfile、module、rotate 控制器改为发送 session op
- 保留 `KEY_MATERIAL_MISSING_CODE` 映射，错误来源改为 worker 响应

## 2. 审计链

### 2.1 现状

`src-tauri/src/util/security/audit_log.rs` 已实现 HMAC 链式追加：

- 只追加
- 每条记录包含前一条 HMAC
- 路径与名称哈希化
- 不含敏感数据

### 2.2 目标结构

双层审计：

| 层 | 位置 | 写入者 | 作用 |
| --- | --- | --- | --- |
| 本地链 | 应用数据目录，现有路径 | host | 业务审计，覆盖全部网关事件 |
| 服务请求日志 | `%ProgramData%\Verthys\Audit\request.log` | service | Batch 2 只对 unlock/export 的请求与响应会签 |

事件范围：

- 本地链：unlock、lock、create、export、import、rotate、网关拒绝、配额超限、grant 签发/消费、mitigation 降级、父进程/完整性失败
- 服务请求日志：仅 unlock 与数据导出（`verthys_export`、`photo_export_start`）；诊断/更新日志导出不在此列；Batch 2 不做全量会签
- 服务日志证明“host 提交过请求并收到响应”，不证明“动作真实发生”；文案不得写“权威动作日志”

### 2.3 服务请求日志协议

新增命令 `AUDIT_APPEND`。它使用独立长度前缀消息，不复用 64B 固定请求；请求 96B、响应 192B（前 128B 字段参与签名，后 64B 为 ECDSA P-256 签名）。字段布局以 `security-service/include/vty_svc_protocol.h` 为准：

请求：

```
request_id: [u8;16]
kind: u16
result: u16
object_hash: [u8;32]
object_count: u32
session_id: [u8;16]
timestamp: u64
```

响应（192B，前 128B 为签名覆盖字段）：

```
status: u16
request_id: [u8;16]
sequence: u64
server_time: u64
prev_hash: [u8;32]
hmac: [u8;32]
signature: [u8;64]
```

规则：

- 服务首次启动生成 HMAC 密钥，存入 `%ProgramData%\Verthys\Security\audit_hmac.key`，ACL 仅 `SYSTEM:F`；不使用 DPAPI machine scope
- 密钥不出服务进程；host 不持有
- 服务按 `prev_hash` 链式写入，序号单调递增
- 写入失败返回错误，host 不得静默丢弃；unlock/export 的日志失败按敏感操作失败处理
- 请求不包含路径明文、口令、密钥
- `QUOTA_TAKE` 在执行前扣减并持久化到服务配额状态，host 本地链记录配额结论；`AUDIT_APPEND` 在执行后写服务请求日志；两者使用同一 `request_id`，在 host 侧关联
- Batch 2 的 `request.log` 只承载 `AUDIT_APPEND` 的请求/响应记录，不新增 quota scope；若后续需要服务侧独立关联配额决定，另立协议版本
- 协议版本 +1；旧客户端未知命令返回 `UNSUPPORTED`；host 与服务必须同版本发布

### 2.4 服务请求日志存储

- 路径：`%ProgramData%\Verthys\Audit\request.log`
- 目录 ACL 由 Setup 设置：`SYSTEM:F, Administrators:F, Users:R`
- 格式：长度前缀 + JSON 行 + HMAC
- 滚动：单文件 16MB，保留最近 8 个
- 启动校验：服务读取末条记录与本地链对应序号，若不一致写事件日志 `3010`

### 2.5 本地链改造

- 新增 `AuditEventType`：`GatewayDenied`、`QuotaExceeded`、`UnlockGrantIssued`、`UnlockGrantConsumed`、`PathGrantIssued`、`PathGrantConsumed`、`StreamGrantIssued`、`StreamGrantConsumed`、`HardeningDegraded`、`ParentCheckFailed`、`IntegrityCheckFailed`
- 本地链继续使用 host 管理的 HMAC 密钥；服务请求日志使用独立的 SYSTEM-only 密钥，两者不共享
- 本地链与服务请求日志通过 `(session_id, request_id)` 关联

### 2.6 防篡改边界

- 服务请求日志目录同用户不可写，只能读；删除需要管理员权限
- 本地链同用户可读写，不作为权威
- 服务日志只证明请求/响应，不证明动作；取证价值有限
- 服务启动校验失败时：写事件日志、要求管理员介入、不阻断服务启动（避免 DoS），但安全面板显示异常
- 管理员删除日志属于 A3 范围，不在本方案防御承诺内

## 3. 配额

### 3.1 语义来源

配额类型、单位与消费者见 `03-command-gateway.md` 第 7 节；本文件只定义实现与持久化范围。

### 3.2 实现与批次

| 配额 | 计数位置 | 持久化 | 批次 |
| --- | --- | --- | --- |
| `session_read_records` | host 内存 | 否 | Batch 1 |
| `file_write_ops` | host 内存 | 否 | Batch 1 |
| `export_starts` | 服务 | 是 | Batch 2 |
| `unlock_failures` | 服务 | 是 | Batch 2 |
| `import_starts` | host 内存 | 否 | Batch 1；Batch 3 再评估服务持久化 |
| `stream_bytes` | host 内存 | 否 | Batch 1 只记账，不阻断 |

Batch 1 不实现服务持久配额；重启 host 会清空会话读与文件写入计数，这是已声明边界。Batch 2 只把导出与 unlock 失败写入服务，防止重启绕过。

### 3.3 服务配额协议

新增命令 `QUOTA_TAKE`：

```
request_id: [u8;16]
kind: u16
amount: u32
timestamp: u64
```

响应：

```
status: u16          // OK / DENIED
remaining: u32
retry_after_sec: u32
```

规则：

- 服务按用户 SID 哈希分桶
- 计数写入现有 `machine_state` 持久化文件，键为 `quota:<kind>:<sid_hash>`
- 窗口滑动：记录时间戳环形缓冲，最多 256 条/桶
- 超过桶容量时淘汰最旧
- 服务重启后计数保留
- host 在调用敏感命令前 `QUOTA_TAKE`，拒绝则不执行
- `QUOTA_TAKE` 本身不计入配额，防止自增死循环
- `QUOTA_TAKE` 与 `AUDIT_APPEND` 使用同一 `request_id`；配额扣减由服务持久状态记录，服务请求日志只证明 `AUDIT_APPEND` 的请求/响应，不证明动作

### 3.4 超限行为

- 返回 `E_GATEWAY_QUOTA` 与 `retry_after_sec`
- 写本地链；Batch 2 的 export/unlock 同时写服务请求日志
- 不锁定账户，避免 DoS
- 安全中心显示“近期操作受限”，由现有状态面板承载，不新增文案载体

## 4. 失败模式

| 场景 | 行为 |
| --- | --- |
| worker 读取 DPAPI 失败（Batch 3） | 返回 `E_KEY_MATERIAL_MISSING`，不生成新口令 |
| 审计本地链写失败 | 返回错误，不静默丢弃；敏感操作必须失败。网关放行审计失败即拒绝执行；unlock/export 的成功记录写入失败时，解锁销毁会话、导出结果降级为未确认 |
| 服务请求日志写失败（Batch 2） | unlock/export 失败；普通读取只写本地链并继续 |
| 配额服务不可用（Batch 2） | export/unlock 失败关闭；普通读取继续并记录 |
| 服务请求日志被删除 | 启动校验失败，事件日志 3010，安全面板显示异常 |
| worker 崩溃 | `SessionSecret` 随进程销毁；host 清理网关状态与配额计数 |
| Batch 1 host 口令驻留 | 已声明残余；不得在 K-01 中宣称通过 |
| 服务日志与本地链序号不一致 | 写 3010 + 本地链异常事件；不阻断普通读取 |

## 5. 验收

| 编号 | 用例 | 批次 | 期望 |
| --- | --- | --- | --- |
| K-01 | host 进程内存扫描口令字符串 | Batch 3 | 不存在；Batch 1/2 不得声称通过 |
| K-02 | keyfile 启用流程 | Batch 3 | 正常，host 未读取口令 |
| K-03 | 恢复会话重绑 | Batch 3 | 正常 |
| K-04 | 全库轮换 | Batch 3 | 正常 |
| K-05 | 锁库后 worker 内存扫描 | Batch 1 | 无 K_c、无 MDEK；Batch 1 口令可能在 host 路径中短暂存在 |
| K-06 | 删除服务请求日志后启动服务 | Batch 2 | 事件日志 3010，安全面板异常 |
| K-07 | 篡改服务请求日志一条 | Batch 2 | 校验失败并告警 |
| K-08 | 导出第 4 次（1 小时内） | Batch 1/2 | `E_GATEWAY_QUOTA`；Batch 1 计数在 host，重启可清空 |
| K-09 | 服务重启后继续导出 | Batch 2 | 配额计数保留 |
| K-10 | 审计写入失败时执行敏感操作 | Batch 1 | 操作失败 |
| K-11 | 网关拒绝写入本地链 | Batch 1 | 本地链有记录 |
| K-12 | unlock/export 产生服务请求日志 | Batch 2 | 服务日志有 request_id 与响应 |
| K-13 | 配额超限不新增独立弹窗 | Batch 1 | 仅在现有状态面板呈现 |
| K-14 | 服务 HMAC 密钥文件 ACL | Batch 2 | 仅 SYSTEM:F，host 不可读 |
| K-15 | 服务日志请求语义 | Batch 2 | 只记录请求/响应，不声称动作发生 |
| K-16 | 服务不可用时 unlock/export | Batch 2 | 失败关闭；普通读取继续并写本地链 |
| K-17 | Batch 1 验收声明 | Batch 1 | 不出现“host 零口令”结论 |

## 6. 风险

| 风险 | 缓解 |
| --- | --- |
| 共享 crate 引入循环依赖 | `verthys-secret` 只依赖 Windows API 与 zeroize，不依赖 host/worker |
| 服务请求日志成为性能瓶颈 | 只对 unlock/export 同步写；其余事件只写本地链；批量落盘 |
| 配额误伤正常用户 | 初始阈值宽松；可配置；验收覆盖批量导入与浏览 |
| 服务不可用导致无法 unlock/export | 既有 P2 已使服务成为强制依赖；Batch 2 扩大敏感路径，需在安装/修复流程提供明确诊断 |
| 审计双写不一致 | 通过 `(session_id, request_id)` 关联；不一致写事件日志 |
| 宿主零口令延期被误解为已实现 | 01/08/09 明确标注 Batch 3；K-17 校验声明 |
| 服务日志被当作不可否认证据 | 文档与 UI 统一称“请求日志”；ADR-17 约束 |
