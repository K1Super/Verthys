# 03 — 命令网关

> 本文件对应 ADR-03 与 ADR-04。目标：所有 Tauri 命令只有一个授权入口，unlock 与敏感操作必须满足在场条件，未登记命令不可调用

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
      ├─ 前置条件不满足 → deny + audit
      ├─ 配额超限 → deny + audit + 提示
      └─ 通过 → 业务 handler → 结果返回
```

约束：

- 业务 handler 不得自行决定“是否允许调用”，只能做业务参数校验
- 网关拒绝返回统一错误码 `E_GATEWAY_DENIED`
- 网关不记录参数明文，只记录命令名、对象哈希、结果、会话 ID

## 2. 命令分类

| 类别 | 代号 | 前置条件 | 审计 |
| --- | --- | --- | --- |
| 元数据 | M | 窗口会话存在 | 仅失败 |
| 会话读 | R | 已解锁 + 读取配额 | 拒绝、超限、批量 |
| 会话写 | W | 已解锁 + 对象校验 | 全部 |
| 敏感 | S | 已解锁或显式未解锁场景 + dialog_grant/原生确认 | 全部 |
| 文件面 | F | 路径授权 + 敏感确认 | 全部 |
| 更新 | U | 窗口会话 + 原生确认（安装/准备） | 全部 |
| 内部 | I | 仅宿主内部调用，前端不可见 | 失败 |
| 开发 | X | 发布构建直接拒绝 | 失败 |

未登记命令：拒绝，并按 `E_GATEWAY_UNREGISTERED` 审计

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
verthys_module_seal
verthys_module_open
set_privacy_mode
adopt_privacy_session
reconcile_privacy
clear_clipboard
security_session_start
security_session_stop
security_session_set_hardening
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

- 路径必须由用户通过原生对话框选择，或在本次操作前经 `authorize_worker_path` 授权
- 写、删除、覆盖类操作要求原生确认
- 流式写入必须绑定同一个 stream id 与目标路径，禁止中途换路径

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

## 4. dialog_grant

### 4.1 目的

证明 unlock 之前用户确实通过原生文件对话框选择了一个容器，而不是由脚本静默调用

### 4.2 生命周期

```
用户点击“打开” → tauri-plugin-dialog 原生对话框
→ 选择文件 → host 回调记录
→ gateway::issue_dialog_grant(normalized_path) → grant_id + 30s
→ 前端携带 grant_id 调用 verthys_unlock
→ gateway 校验：grant 存在、未使用、未过期、路径一致
→ 消费 grant，执行 unlock
```

### 4.3 规则

| 项 | 规则 |
| --- | --- |
| 签发点 | 仅原生对话框返回回调，不接受前端直接签发 |
| 路径绑定 | 规范化（大小写、分隔符、`\\?\` 前缀、尾分隔符）后哈希绑定 |
| 一次性 | 消费即失效，无论 unlock 成功与否 |
| 过期 | 30 秒 |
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

## 5. 原生确认

### 5.1 适用范围

- `verthys_export`、`verthys_import`
- `verthys_keyfile_enable/disable`、`verthys_reseal_device`
- `verthys_derive_and_store_global_key`、`verthys_change_global_key`、`verthys_clear_global_key`
- `verthys_rotate_*` 的开始与提交
- `verthys_pcr_*` 的启用/关闭/重封
- 模块启用/删除/重封
- `security_secure_delete`、`security_usb_purge`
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

状态由 host `AppState` 持有，网关只读取与推进，不允许业务 handler 直接修改

## 7. 配额

| 类别 | 计数 | 阈值 | 窗口 | 超限 |
| --- | --- | --- | --- | --- |
| R | 返回记录条数 | 50,000 | 解锁会话 | 原生确认后重置 |
| S-export | 次数 | 3 | 用户 / 小时 | 拒绝 + 审计 |
| S-import | 次数 | 10 | 用户 / 小时 | 拒绝 + 审计 |
| unlock | 次数 | 5 | 用户 / 分钟 | 拒绝 + 审计 |
| F-write | 次数 | 100 | 会话 | 原生确认后继续 |

阈值是初始值，产品可在配置中调整；调整必须同步 `08-implementation-acceptance.md` 的验收用例

## 8. 错误码

| 错误码 | 含义 |
| --- | --- |
| `E_GATEWAY_DENIED` | 前置条件不满足 |
| `E_GATEWAY_UNREGISTERED` | 命令未登记策略 |
| `E_GATEWAY_QUOTA` | 配额超限 |
| `E_GATEWAY_GRANT` | dialog_grant 缺失、过期或路径不匹配 |
| `E_GATEWAY_CONFIRM` | 原生确认被取消 |
| `E_GATEWAY_STATE` | 会话状态不允许该命令 |

## 9. 前端改造

- `src/lib/ipc/internal.ts` 统一在 invoke 前注入 grant 与命令上下文
- 文件选择统一走 `src/lib/ipc/dialog.ts` 封装，由 host 签发 grant
- 敏感操作统一走 `src/lib/ipc/sensitive.ts` 封装，处理原生确认取消
- 错误码映射集中在 `src/lib/util/verthys_error.ts`
- 不新增任何提示文案载体；确认由原生对话框承担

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
| G-10 | 文件面写入未经授权的路径 | `E_GATEWAY_DENIED` |

## 11. 风险

| 风险 | 缓解 |
| --- | --- |
| 网关成为性能瓶颈 | 只做常量时间检查与内存计数；审计异步批量写 |
| 策略表与命令漂移 | 构建期扫描，不一致即失败 |
| 前端遗漏 grant 注入 | 统一 IPC 封装 + 集成测试 |
| 原生确认打扰用户 | 只覆盖敏感操作；普通浏览零打扰 |
| 配额阈值不合理 | 初始值可配置；验收覆盖正常使用路径 |
