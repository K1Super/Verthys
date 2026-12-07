# 03 — 命令网关

> 本文件对应 ADR-03 与 ADR-04。目标：所有 Tauri 命令只有一个授权入口，unlock 与敏感操作必须满足在场条件，未登记命令不可调用
> Last updated: 2026-12-06 · 维护人：K1Super

---

## 1. 网关定位

- 位置：`verthys-tauri/src-tauri/src/security/gateway/`
- 形态：命令包装层，不是新进程、不是新服务
- 职责：分类、前置条件、配额、审计、原生确认；不改写业务逻辑
- 唯一真相：`policy.rs` 中的声明式策略表

数据流：

```
WebView invoke
  → Tauri command（仅做参数反序列化）
  → gateway::authorize(command, args)
      ├─ 策略查找失败 → deny + audit
      ├─ 参数 schema 不匹配 → deny + audit
      ├─ grant 缺失/过期/路径或 stream 不匹配 → deny + audit
      ├─ 前置条件不满足 → deny + audit
      ├─ 配额超限 → deny + audit + 提示
      └─ 通过 → 业务 handler → QuotaCharge → 结果返回
```

约束：

- 业务 handler 不得自行决定“是否允许调用”，只能做业务参数校验与返回 `QuotaCharge`
- 网关拒绝返回统一错误码 `E_GATEWAY_*`
- 网关不记录参数明文，只记录命令名、路径哈希、stream id 哈希、结果、会话 ID
- 授权对象是“命令 + 参数 + 凭证”，不是“命令名”；命令登记只解决默认拒绝，不解决越权

## 2. 命令分类

| 类别 | 代号 | 前置条件 | 凭证 | 审计 |
| --- | --- | --- | --- | --- |
| 元数据 | M | 窗口会话存在 | 无 | 仅失败 |
| 会话读 | R | 已解锁 + 读取配额 | 无 | 拒绝、超限、批量 |
| 会话写 | W | 已解锁 + 对象校验 | 无 | 全部 |
| 敏感 | S | 已解锁或显式未解锁场景 + dialog_grant/原生确认 | dialog_grant 或 native_confirm，按命令声明 | 全部 |
| 文件面 | F | 路径授权 + 敏感确认 | path_grant；写入/删除额外 native_confirm | 全部 |
| 更新 | U | 窗口会话 + 原生确认（安装/准备） | native_confirm | 全部 |
| 内部 | I | 仅宿主内部调用，前端不可见 | 无 | 失败 |
| 开发 | X | 发布构建直接拒绝 | 无 | 失败 |

未登记命令：拒绝，并按 `E_GATEWAY_UNREGISTERED` 审计。

`S` 不等于“全部要确认”：每条命令在 `policy.toml` 声明 `confirm`。保护性操作（lock、module_seal）可以 `confirm=false`；安全降级操作（session_stop、set_hardening）必须 `confirm=true`。

## 3. 全量策略表基线

以下清单来自 `src-tauri/src/lib.rs` 的 `generate_handler!` 注册顺序，是实施起点。构建期扫描以实际注册为准，表与注册不一致即构建失败

### 3.1 元数据（M）

```
log_fatal
verthys_preflight
verthys_init_status
worker_init
worker_destroy
verthys_preheat
verthys_audit_kernel_degraded
check_disk_space
user_file_stat
verthys_pcr_status
verthys_keyfile_status
verthys_module_status
verthys_verify_disk_persist
verthys_storage_stats
verthys_security_status
verthys_rollback_anchor_list
verthys_system_snapshot
verthys_boot_epoch
verthys_verify_global_key
security_brute_check
security_brute_status
security_service_status
security_module_patrol
security_get_preset_config
security_load_preset_state
security_usb_read_serial
security_usb_volume_status
security_usb_shadow_status
get_privacy_status
get_device_fingerprint
check_device_binding
updater_check
updater_startup_state
updater_run_health
updater_repair_state
```

规则：`worker_init` 与 `worker_destroy` 无论成功失败都写审计；其余命令仅失败时写审计

### 3.2 会话读（R）

```
verthys_get_record
verthys_enumerate_records
verthys_enumerate_records_stream
verthys_scan_open
verthys_scan_next
verthys_scan_close
verthys_scan_summary_open
verthys_scan_summary_next
verthys_scan_summary_close
verthys_list_ids_by_type
verthys_get_summary_count
verthys_has_record_by_type
photo_preview_get
photo_full_begin
photo_full_next
photo_full_cancel
video_stream_open
video_stream_close
photo_meta_get
photo_meta_probe
photo_parse_start
```

配额：累计返回记录条数 50,000 / 解锁会话；超限要求原生确认后重置

### 3.3 会话写（W）

```
verthys_add_record
verthys_delete_record
verthys_delete_records
verthys_import_begin
verthys_add_records_batch
verthys_add_chunk_batch
verthys_import_end
verthys_import_checkpoint
verthys_forget_import_keys
photo_import_start
photo_import_cancel
file_import_start
file_import_cancel
photo_restore_start
photo_restore_cancel
set_privacy_mode
adopt_privacy_session
reconcile_privacy
clear_clipboard
security_session_start
security_cleanup_crash_residue
verthys_lock_persist
verthys_flush
```

### 3.4 敏感（S）

```
verthys_unlock
verthys_create
verthys_recovery_rotate
verthys_pcr_enable
verthys_pcr_disable
verthys_pcr_reseal
verthys_keyfile_enable
verthys_keyfile_disable
verthys_reseal_device
verthys_module_enable
verthys_module_rotate_password
verthys_module_disable
verthys_module_bind_recovery
verthys_module_reseal_device
verthys_module_delete
verthys_module_seal
verthys_module_open
security_session_stop
security_session_set_hardening
verthys_rotate_begin
verthys_rotate_attach_keyfile
verthys_rotate_unlock_module
verthys_rotate_run
verthys_rotate_cancel
verthys_rotate_commit
verthys_rotate_abort
verthys_prepare_lock
verthys_lock
verthys_force_close_import_session
verthys_wal_recover
verthys_gc_orphan_chunks
verthys_compact_storage
verthys_export
photo_export_start
photo_export_cancel
verthys_import
verthys_derive_and_store_global_key
verthys_change_global_key
verthys_clear_global_key
verthys_module_key_unlock
verthys_module_key_lock
verthys_module_probe_outer
verthys_reconcile_key_presence
verthys_reset_global_key_state
verthys_rollback_anchor_release_batch
verthys_rollback_anchor_scan
verthys_rollback_anchor_scan_cancel
verthys_rollback_anchor_scan_forget_root
set_device_binding
security_add_trusted_path
security_clear_trusted_paths
security_cleanup_recent
security_secure_delete
security_harden_private_dir
security_usb_register_device
security_usb_check_clone
security_usb_register_current
security_usb_rebind_device
security_usb_shadow_sleep
security_usb_try_recover
security_usb_purge
security_apply_preset
```

### 3.5 文件面（F）

```
read_file_bytes
write_file_bytes
read_user_file
write_user_file
write_user_file_stream
append_user_file_chunk
finalize_user_file_stream
abort_user_file_stream
diagnostics_export_logs
updater_export_logs
```

规则：

- 路径必须匹配 host 签发的 `path_grant`；`path_grant` 只由原生打开/保存对话框回调签发
- 写、删除、覆盖类操作要求 `path_grant` + 原生确认
- 流式写入必须匹配 `stream_grant` 的同一个 stream id 与目标路径，禁止中途换路径

### 3.6 更新（U）

```
updater_prepare
updater_begin_lock
updater_confirm_lock
updater_abort_lock
updater_install
updater_cancel
updater_set_critical
updater_run_repair
```

规则：`updater_prepare` 与 `updater_install` 要求原生确认；其余沿用现有锁闸门

### 3.7 内部（I）

当前无命令。该类别保留给未来仅由宿主内部调用、不暴露给 WebView 的能力；若从 IPC 到达，直接拒绝

### 3.8 开发（X）

```
diagnostics_tail_logs
devfixture_status
devfixture_profile_get
devfixture_profile_save
devfixture_profile_clear
```

规则：发布构建已必败，网关额外拒绝并审计

### 3.9 策略 schema 与分类台账

`policy.toml` 是唯一真相。每条命令至少包含：

```toml
[[command]]
name = "verthys_export"
class = "sensitive"
grant = "none"          # none | dialog | path | stream
confirm = true
quota = { kind = "export_starts", unit = "count", amount = 3, scope = "user_hour" }
reduces_protection = false
args = { path = "optional", stream_id = "optional" }
```

字段语义：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `class` | 是 | M/R/W/S/F/U/I/X |
| `grant` | 是 | `dialog`、`path`、`stream` 或 `none` |
| `confirm` | 是 | 是否要求宿主原生确认 |
| `confirm_when` | 否 | 参数条件触发确认；当前用于 `unlock` 的 `recovery_or_rebind` 与 `create` 的 `overwrite` |
| `quota` | 否 | kind/unit/amount/scope；没有配额就不填 |
| `reduces_protection` | 是 | 是否能降低保护；用于 GATE-11 |
| `allowed_when_locked` | 否 | 锁定态可调用的恢复类命令；默认 false（仅显式声明才绕过解锁前置） |
| `args` | 否 | 需要绑定 grant 的参数名与类型 |

分类规则：

1. 任何能降低保护、解锁模块/密钥、导出数据、改变设备绑定、在用户未选择路径写入的命令，必须是 S 或 F
2. S 类中，安全降级、不可逆、密钥变更、设备重绑、导出/导入必须 `confirm=true`
3. 保护性操作（lock、module_seal）可以 `confirm=false`，但仍归 S
4. F 类写入、追加、删除、覆盖必须 `path_grant + native_confirm`；只读文件面命令可以只要求 `path_grant`
5. 流式命令必须 `stream_grant`；关闭/取消必须使 grant 失效
6. 不允许用“命令名在 S 列表”代替逐参数论证；P2a 必须产出分类台账

强制 `confirm=true` 的命令（首批）：

- `verthys_unlock` 的恢复码/重绑场景
- `verthys_export`、`photo_export_start`、`verthys_import`、`photo_import_start`、`file_import_start`、`photo_restore_start`
- `verthys_keyfile_enable/disable`、`verthys_reseal_device`
- `verthys_derive_and_store_global_key`、`verthys_change_global_key`、`verthys_clear_global_key`、`verthys_reset_global_key_state`
- `verthys_rotate_*` 的开始与提交
- `verthys_pcr_*` 的启用/关闭/重封
- `verthys_module_enable/disable/delete/reseal_device/bind_recovery`
- `verthys_module_open`
- `security_session_stop`、`security_session_set_hardening`
- `security_secure_delete`、`security_usb_purge`、`security_apply_preset`
- `verthys_force_close_import_session`、`verthys_wal_recover`、`verthys_gc_orphan_chunks`、`verthys_compact_storage`
- `updater_prepare`、`updater_install`

`verthys_create` 使用保存对话框 `dialog_grant`；目标已存在时必须额外原生确认覆盖。`verthys_lock`、`verthys_prepare_lock`、`verthys_module_seal` 为 S 但 `confirm=false`。

## 4. dialog_grant

### 4.1 目的

证明 unlock 之前用户确实通过原生文件对话框选择了一个容器，而不是由脚本静默调用

### 4.2 生命周期

```
用户点击“打开/保存” → host 命令 verthys_dialog_open / verthys_dialog_save 调起原生对话框
→ 选择文件 → host 回调记录
→ gateway::issue_dialog_grant(normalized_path, operation) → grant_id + 30s
   （同一路径同时登记 10 分钟选择记录，仅供失败重试续期）
→ 前端携带 grant_id 调用 verthys_unlock / verthys_create
→ gateway 校验：grant 存在、未使用、未过期、路径一致、operation 一致
→ 消费 grant，执行 unlock / create
→ 重试/重绑：verthys_dialog_renew 在 10 分钟选择记录匹配时签发新 grant，不重开对话框
```

### 4.3 规则

| 项 | 规则 |
| --- | --- |
| 签发点 | 仅 `verthys_dialog_open` / `verthys_dialog_save` 的原生对话框返回后由 host 签发，不接受前端直接签发 |
| 路径绑定 | 规范化（大小写、分隔符、`\\?\` 前缀、尾分隔符）后哈希绑定 |
| 操作绑定 | `operation` 必须为 `unlock` 或 `create`；路径与操作同时匹配才消费 |
| 一次性 | 消费即失效，无论 unlock/create 成功与否 |
| 过期 | 30 秒 |
| 续期 | `verthys_dialog_renew` 仅当同一路径存在 10 分钟选择记录时签发新 30 秒 grant；选择记录按 `select_unlock` / `select_create` 分域，不可跨用途续期 |
| create 命中已存在 | 保存选择只登记 `select_create`；回退打开必须重新走打开对话框取得 unlock grant，不得复用 create grant |
| 存储 | host 内存 `Mutex<HashMap<GrantId, Grant>>`，不落盘、不写日志 |
| 上限 | 同时最多 8 个未消费 grant，超出淘汰最旧 |
| 审计 | 签发与消费各记一条，含路径哈希与 grant id 前缀 |

### 4.4 unlock 授权矩阵

| 场景 | dialog_grant | 原生确认 | 备注 |
| --- | --- | --- | --- |
| 普通解锁 | 必须 | 否 | 用户刚选择文件 |
| 恢复码解锁 | 必须 | 是 | 额外确认逃生通道 |
| 启动自动解锁 | 必须 | 否 | 启动后一次显式点击触发文件选择或“继续” |
| 设备重绑后首次 | 必须 | 是 | 与恢复码同级的敏感场景 |
| 已解锁会话内重开 | 不适用 | 否 | 沿用现有锁/解锁状态机 |
| 新建容器 | 必须（保存对话框） | 目标存在时是 | 覆盖既有文件必须确认 |
| 启动自动解锁 | 必须 | 否 | 启动后一次显式点击触发原生对话框，不用 DOM “继续”按钮 |

### 4.5 path_grant 与 stream_grant

文件面与流式命令不能只靠 unlock 状态：

| 凭证 | 签发点 | 绑定 | 生命周期 |
| --- | --- | --- | --- |
| `path_grant` | host 原生打开/保存对话框 | 规范化路径哈希、允许的 op 集合（read/write/append/delete/overwrite/select_*）、会话 ID | 会话级；10 分钟；解锁成功或锁定时清除 |
| `stream_grant` | `path_grant` 派生，或导入/导出开始命令 | `(session_id, stream_id, direction, path_hash)` | 12 小时或到 close/cancel 吊销；禁止换路径、换方向、换 stream id |

规则：

- `path_grant` 不由前端直接签发；前端只能传路径，由 host 在原生对话框回调里登记
- unlock 选择记录只含 `read|select_unlock`；create 选择记录含 `read|write|append|overwrite|select_create`；`select_*` 仅用于续期校验，普通 open/save 不签发
- `read_user_file`、`write_user_file`、`read_file_bytes`、`write_file_bytes` 必须匹配 `path_grant` 的 op 集合
- `write_user_file_stream`、`append_user_file_chunk`、`finalize_user_file_stream`、`abort_user_file_stream` 必须匹配同一 `stream_grant` 的 stream id 与目标路径
- `photo_full_next`、`photo_export_cancel`、`photo_restore_cancel`、`video_stream_close` 是 stream_grant 消费端，必须匹配既有 grant；`photo_export_start`、`photo_restore_start`、`video_stream_open` 是 stream_grant 签发点，不要求既有 grant；关闭/取消后 grant 失效
- 路径规范化失败、相对路径、重解析点、UNC、设备路径一律拒绝；不允许用 `..` 逃逸
- 授权凭证不写日志，只记录路径哈希前 8 字节与 stream id 哈希

## 5. 原生确认

### 5.1 适用范围

- `verthys_export`、`photo_export_start`、`verthys_import`、`photo_import_start`、`file_import_start`、`photo_restore_start`
- `verthys_keyfile_enable/disable`、`verthys_reseal_device`
- `verthys_derive_and_store_global_key`、`verthys_change_global_key`、`verthys_clear_global_key`、`verthys_reset_global_key_state`
- `verthys_rotate_*` 的开始与提交
- `verthys_pcr_*` 的启用/关闭/重封
- 模块启用/删除/禁用/重封/恢复绑定；`verthys_module_open`
- `security_session_stop`、`security_session_set_hardening`
- `security_secure_delete`、`security_usb_purge`、`security_apply_preset`
- `verthys_force_close_import_session`、`verthys_wal_recover`、`verthys_gc_orphan_chunks`、`verthys_compact_storage`
- `updater_prepare`、`updater_install`

### 5.2 实现

- 使用 Win32 `TaskDialogIndirect`（优先）或 `MessageBoxW`
- 由 host 在命令执行线程同步调用，阻塞等待用户点击
- 对话框文本固定，不含用户可控内容（避免诱导）
- 返回 `IDOK` 才继续，其余一律拒绝并审计
- 禁止使用 WebView DOM 对话框替代原生对话框
- 前端不得缓存“已确认”状态；每次敏感操作独立确认

### 5.3 与 plugin-dialog 的边界

`tauri-plugin-dialog` 的 `message/ask` 由 WebView 调用，JS 可以自动调用并伪造按钮文本，因此不能用于敏感确认。敏感确认只允许通过 host 内部调用的 Win32 对话框

## 6. 会话状态机

```
Uninitialized
  ├─ verthys_preflight / verthys_init_status → Preflighted
Preflighted
  ├─ dialog grant 签发 → GrantIssued
GrantIssued
  ├─ verthys_unlock 成功 → Unlocked
  └─ 30s 过期 / 消费失败 → Preflighted
Unlocked
  ├─ verthys_lock / verthys_prepare_lock → Locking → Locked
  ├─ worker 崩溃 / 巡检熔断 → Uninitialized
  └─ 会话读配额超限 → QuotaExceeded（要求原生确认）
Locked
  └─ 新 dialog grant → GrantIssued
```

状态由 host `AppState` 持有，网关只读取与推进，不允许业务 handler 直接修改。

`HardeningState` 与会话状态正交：`Full` / `Restricted`。`Restricted` 下网关拒绝 S/F/U 类与 unlock/export/import/keyfile/rotate/PCR/模块操作，只允许诊断、状态与退出；具体见 `04-process-hardening.md` 与 ADR-16。

## 7. 配额

配额按“类型 + 单位 + 消费者 + 计数点”定义，未定义单位的命令不得声称受配额保护。

| kind | 单位 | 窗口 | 初始阈值 | 消费者 | 超限 |
| --- | --- | --- | --- | --- | --- |
| `session_read_records` | 记录条数 | 解锁会话 | 50,000 | `verthys_scan_open/next`、`verthys_scan_summary_open/next`、`verthys_get_record`、`verthys_enumerate_records`、`verthys_enumerate_records_stream`（逐批）、`verthys_list_ids_by_type`，按 `records_returned` 计数 | 原生确认后重置；拒绝则命令失败 + 审计 |
| `export_starts` | 次数 | 用户 / 小时 | 3 | `verthys_export`、`photo_export_start`；诊断/更新日志导出不消耗该配额 | 拒绝 + 审计 |
| `import_starts` | 次数 | 用户 / 小时 | 10 | `verthys_import`、`photo_import_start`、`file_import_start`、`photo_restore_start` | 拒绝 + 审计 |
| `unlock_failures` | 次数 | 用户 / 分钟 | 5 | `verthys_unlock` 仅认证失败计数；尝试前先预检 | 拒绝 + 审计 |
| `file_write_ops` | 次数 | 会话 | 100 | `write_file_bytes`、`write_user_file`、`write_user_file_stream`（流式写入会话只在开始时计一次，append 不重复计数） | 拒绝 + 审计 |
| `stream_bytes` | 字节数 | 会话 | 预留 | 当前无命令标记该配额 | Batch 2 评估 |

计数规则：

- 配额由网关在放行阶段扣减（导出/导入/写入）与会话读取计数函数扣减（记录条数）；handler 不得自行扣减或豁免
- 返回记录的命令必须提供 `records_returned`；启用 `stream_bytes` 后流式命令必须提供 `bytes_returned`
- `verthys_create` 不消耗配额，使用保存对话框 grant + 覆盖确认
- 无法提供计数的命令不得标记 `quota`；P2a 台账必须列出每条命令的计数点
- 写入/导出/导入先预检再确认：必然超限的操作不会先让用户确认再拒绝
- 读取配额超限经用户确认后只重置 `session_read_records`，不清空同会话的写入计数
- 导出/导入与照片开始命令的目标可能是目录或批量多选，当前不绑定 `path_grant`；仍经 class/confirm/quota/审计网关，路径由 host 原生对话框产生
- Batch 1 计数在 host 内存；Batch 2 只把 `export_starts` 与 `unlock_failures` 持久化到服务；Batch 3 才评估全量服务持久配额

阈值是初始值，产品可在配置中调整；调整必须同步 `08-implementation-acceptance.md` 的验收用例

## 8. 错误码

| 错误码 | 含义 |
| --- | --- |
| `E_GATEWAY_DENIED` | 前置条件不满足 |
| `E_GATEWAY_UNREGISTERED` | 命令未登记策略 |
| `E_GATEWAY_ARG` | 参数 schema 不匹配或路径非法 |
| `E_GATEWAY_QUOTA` | 配额超限 |
| `E_GATEWAY_GRANT` | dialog/path/stream grant 缺失、过期、一次性已用、路径或操作不匹配 |
| `E_GATEWAY_CONFIRM` | 原生确认被取消 |
| `E_GATEWAY_STATE` | 会话状态不允许该命令 |
| `E_GATEWAY_RESTRICTED` | host 处于受限模式，敏感命令被拒绝 |

## 9. 前端改造

- `src/lib/ipc/internal.ts` 统一包装 invoke 与错误映射；grant 由调用点显式传入，不做隐式注入
- `src/lib/ipc/dialog.ts` 统一封装 `verthys_dialog_open/save/renew`，由 host 签发 dialog/path grant；`@tauri-apps/plugin-dialog` 不再用于业务文件选择
- 流式调用在 `src/lib/ipc/media.ts`、`modules.ts` 与 `src/composables/file-verthys/useFileExport.ts` 等既有调用点显式携带 `stream_id` 与路径；open/next/close/cancel 共用同一 grant
- 敏感命令的原生确认由网关按策略调起 Win32 对话框，前端不提供跳过参数；仅 host 内部的幂等恢复类调用可使用 `guard_skip_confirm`
- 错误码映射集中在 `src/lib/util/verthys_error.ts`；`E_GATEWAY_RESTRICTED` 映射为受限模式原生提示
- 前端不得缓存 grant、确认状态或路径授权；每次操作重新获取（unlock/create 在重试前调用 `renewDialogGrant`）
- 不新增任何提示文案载体；确认由原生对话框承担

### 9.5 Tauri capability 生成

- 唯一真相是 `policy.toml`；`generate_handler!` 是注册真相；`permissions/app.toml` 是应用命令 ACL 真相
- P0 使用单个应用权限集：`permissions/app.toml` 的 `commands.allow` 逐条列出全部已登记命令，`capabilities/default.json` 引用 `allow-app-commands`
- 这样 AppManifest 非空且全部已登记命令被允许，P0 行为不变；未登记命令由框架默认拒绝
- Tauri 权限标识把命令下划线转成连字符：`verthys_preflight` 生成 `allow-verthys-preflight`；策略表保留 Rust 函数名，GATE-04 比对时归一化
- P2 如需逐命令 capability，可在同一命令清单上生成 `capabilities/app.json`，不改变权限集语义；不得只写 `OUT_DIR` 后假设会被打包
- GATE-04/05 比对策略、应用权限集、注册三者集合；GATE-12 校验权限集与 capability 引用一致
- 不手写 160+ 条 `allow-*`；权限集与策略表保持同一源

### 9.6 回滚开关

- 网关回滚开关只允许 `#[cfg(debug_assertions)]` 存在，release 构建不编入
- 禁止运行时配置、注册表或环境变量开关
- `VERTHYS_GATEWAY_BYPASS` 加入 GATE-10 禁止字符串
- 开关开启期间只允许内部测试，不对外发布；关闭后删除开关代码，不保留兼容分支

## 10. 验收

| 编号 | 用例 | 期望 |
| --- | --- | --- |
| G-01 | 不携带 grant 调用 unlock | `E_GATEWAY_GRANT` + 审计 |
| G-02 | 正常选择文件后 unlock | 成功 |
| G-03 | 同一 grant 二次使用 | `E_GATEWAY_GRANT` |
| G-04 | grant 过期后使用 | `E_GATEWAY_GRANT` |
| G-05 | XSS 模拟点击导出 | 原生确认阻塞，取消后拒绝 |
| G-06 | 会话读超过 50,000 条 | `E_GATEWAY_QUOTA` + 审计 |
| G-07 | 新增命令未登记 | 构建失败 |
| G-08 | 发布构建调用 devfixture | 拒绝 + 审计 |
| G-09 | capability 未 allow 的命令 | 框架层拒绝 |
| G-10 | 文件面写入未经授权的路径 | `E_GATEWAY_GRANT` + 审计 |
| G-11 | path_grant 绑定路径 A，调用路径 B | `E_GATEWAY_GRANT` |
| G-12 | stream_grant 绑定 stream A，调用换 stream B | `E_GATEWAY_GRANT` |
| G-13 | 不带原生确认调用 `security_session_stop` | `E_GATEWAY_CONFIRM` + 审计 |
| G-14 | 不带保存 grant 调用 `verthys_create` | `E_GATEWAY_GRANT` |
| G-15 | 照片/视频流超过 stream grant 生命周期 | 拒绝继续读取 |
| G-16 | 发布二进制包含网关绕过字符串 | GATE-10 构建失败 |
| G-17 | 策略表未登记但 capability 允许 | GATE-04 构建失败 |
| G-18 | 安全降级命令被标为 W 且无确认 | GATE-11 构建失败 |
| G-19 | host 受限模式调用 unlock/export | `E_GATEWAY_RESTRICTED` |

## 11. 风险

| 风险 | 缓解 |
| --- | --- |
| 网关成为性能瓶颈 | 只做常量时间检查与内存计数；审计异步批量写 |
| 策略表与命令漂移 | 构建期扫描，不一致即失败 |
| 前端遗漏 grant 注入 | 统一 IPC 封装 + 集成测试 |
| grant 重放或路径规范化差异 | 一次性/过期/路径哈希/操作绑定；规范化单测覆盖 `\\?\`、相对路径、重解析点 |
| stream id 被猜测或复用 | stream grant 绑定 session + direction + path hash；关闭即失效 |
| 原生确认打扰用户 | 只覆盖敏感/降级操作；普通浏览零打扰 |
| 配额阈值不合理 | 初始值可配置；验收覆盖正常使用路径 |
| Tauri capability 生成与运行时不符 | P0-4 最小样例验证；GATE-04/05 比对集合，GATE-12 校验生成机制 |
| 回滚 feature 开关变成绕过路径 | 编译期 debug-only；GATE-10 扫描字符串 |
