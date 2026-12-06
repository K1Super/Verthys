# 06 — 密钥生命周期、审计与配额

> 本文件对应 ADR-07 与 ADR-08。目标：宿主不再持有容器口令，网关事件进入可校验的审计链，配额由服务持久化防止重启绕过

---

## 1. 宿主零口令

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

### 1.2 目标

- host 不再调用 `load_existing_container_password` / `load_or_create_container_password`
- 口令材料只由 worker 读取与持有
- 前端 API 形状不变；错误码 `E_KEY_MATERIAL_MISSING` 仍由 host 透传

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
| 本地链 | 应用数据目录，现有路径 | host | 业务审计，保持现有消费方兼容 |
| 服务链 | `%ProgramData%\Verthys\Audit\audit.log` | service | 关键事件会签，权威副本 |

关键事件同时写两层：

- unlock、lock、create
- export、import、rotate 开始与完成
- 网关拒绝（`E_GATEWAY_*`）
- 配额超限
- mitigation 降级
- 审计链启动校验结果

### 2.3 服务链协议

新增命令 `AUDIT_APPEND`：

请求（64B 固定结构扩展或独立消息）：

```
kind: u16
result: u16
object_hash: [u8;32]
object_count: u32
session_id: [u8;16]
timestamp: u64
```

响应（128B）：

```
status: u16
sequence: u64
prev_hash: [u8;32]
hmac: [u8;32]
```

规则：

- 服务持有 HMAC 密钥，首次启动生成并存入 DPAPI machine scope
- 密钥不出服务进程
- 服务按 `prev_hash` 链式写入，序号单调递增
- 写入失败返回错误，host 不得静默丢弃
- 请求不包含路径明文、口令、密钥

### 2.4 服务链存储

- 路径：`%ProgramData%\Verthys\Audit\audit.log`
- 目录 ACL 由 Setup 设置：`SYSTEM:F, Administrators:F, Users:R`
- 格式：长度前缀 + JSON 行 + HMAC
- 滚动：单文件 16MB，保留最近 8 个
- 启动校验：服务读取末条记录与本地链对应序号，若不一致写事件日志 `3010`

### 2.5 本地链改造

- 新增 `AuditEventType`：`GatewayDenied`、`QuotaExceeded`、`UnlockGrantIssued`、`UnlockGrantConsumed`、`HardeningDegraded`、`ParentCheckFailed`
- 网关审计与业务审计共用同一把 HMAC 密钥
- 本地链与服务链通过 `(session_id, sequence)` 关联

### 2.6 防篡改边界

- 服务链目录同用户不可写，只能读
- 本地链同用户可读写，不作为权威
- 同用户删除服务链需要管理员权限；若被管理员删除，属于 A3 范围
- 服务启动校验失败时：写事件日志、要求管理员介入、不阻断服务启动（避免 DoS），但安全面板显示异常

## 3. 配额

### 3.1 语义来源

配额类型与阈值见 `03-command-gateway.md` 第 7 节；本文件定义实现与持久化

### 3.2 实现

| 配额 | 计数位置 | 持久化 | 窗口 |
| --- | --- | --- | --- |
| 会话读条数 | host 内存 | 否 | 解锁会话 |
| 文件面写入次数 | host 内存 | 否 | 会话 |
| 导出次数 | 服务 | 是 | 滑动 1 小时 |
| 导入次数 | 服务 | 是 | 滑动 1 小时 |
| unlock 次数 | 服务 | 是 | 滑动 1 分钟 |

### 3.3 服务配额协议

新增命令 `QUOTA_TAKE`：

```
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

### 3.4 超限行为

- 返回 `E_GATEWAY_QUOTA` 与 `retry_after_sec`
- 写本地链与服务链
- 不锁定账户，避免 DoS
- 安全中心显示“近期操作受限”，由现有状态面板承载，不新增文案载体

## 4. 失败模式

| 场景 | 行为 |
| --- | --- |
| worker 读取 DPAPI 失败 | 返回 `E_KEY_MATERIAL_MISSING`，不生成新口令 |
| 审计本地链写失败 | 返回错误，不静默丢弃；业务操作是否继续由调用方决定，敏感操作必须失败 |
| 服务链写失败 | 敏感操作失败；普通读取记录错误并继续 |
| 配额服务不可用 | 敏感操作失败关闭；普通读取继续并记录 |
| 服务链被删除 | 启动校验失败，事件日志 3010，安全面板显示异常 |
| worker 崩溃 | `SessionSecret` 随进程销毁；host 清理网关状态与配额计数 |

## 5. 验收

| 编号 | 用例 | 期望 |
| --- | --- | --- |
| K-01 | host 进程内存扫描口令字符串 | 不存在 |
| K-02 | keyfile 启用流程 | 正常，host 未读取口令 |
| K-03 | 恢复会话重绑 | 正常 |
| K-04 | 全库轮换 | 正常 |
| K-05 | 锁库后 worker 内存扫描 | 无口令、无 K_c |
| K-06 | 删除服务链后启动服务 | 事件日志 3010，安全面板异常 |
| K-07 | 篡改服务链一条 | 校验失败并告警 |
| K-08 | 导出第 4 次（1 小时内） | `E_GATEWAY_QUOTA` |
| K-09 | 服务重启后继续导出 | 配额计数保留 |
| K-10 | 审计写入失败时执行敏感操作 | 操作失败 |
| K-11 | 网关拒绝产生两条链记录 | 本地链与服务链均有 |
| K-12 | 配额超限不在安全中心新增独立弹窗 | 仅在现有状态面板呈现 |

## 6. 风险

| 风险 | 缓解 |
| --- | --- |
| 共享 crate 引入循环依赖 | `verthys-secret` 只依赖 Windows API 与 zeroize，不依赖 host/worker |
| 服务链成为性能瓶颈 | 批量写、异步落盘；关键事件同步 |
| 配额误伤正常用户 | 初始阈值宽松；可配置；验收覆盖批量导入与浏览 |
| DPAPI 口令迁移 | 项目无旧用户；`container.secret` 位置不变，worker 读取同一路径 |
| 审计双写不一致 | 通过 `(session_id, sequence)` 关联；不一致写事件日志 |
