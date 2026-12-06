# Gateway 命令分类台账（P0）

> `policy.toml` 是唯一真相；本台账说明每条 S/W 命令为什么需要该分类。新增命令必须同时更新策略表与本台账，并经 P2a 分类评审。

## 分类规则

1. 能降低保护、解锁模块/密钥、导出数据、改变设备绑定、在用户未选择路径写入的命令，必须是 S 或 F
2. S 类中，安全降级、不可逆、密钥变更、设备重绑、导出/导入必须 `confirm=true`
3. 保护性操作（lock、module_seal）可以 `confirm=false`，但仍归 S
4. F 类写入、追加、删除、覆盖必须 `path_grant + native_confirm`
5. 流式命令必须 `stream_grant`
6. `reduces_protection=true` 的命令必须是 S 且 `confirm=true`（GATE-11）

## S 类命令

| 命令 | grant | confirm | reduces | quota | 理由 |
| --- | --- | --- | --- | --- | --- |
| verthys_unlock | dialog | false | false | unlock_failures | 解锁容器，建立持钥会话 |
| verthys_create | dialog | false | false | - | 创建容器，生成密钥材料 |
| verthys_recovery_rotate | none | true | false | - | 恢复码轮换，改变逃生通道 |
| verthys_pcr_enable | none | true | false | - | 启用 PCR 策略 |
| verthys_pcr_disable | none | true | false | - | 关闭 PCR 策略 |
| verthys_pcr_reseal | none | true | false | - | 重封 PCR 策略 |
| verthys_keyfile_enable | none | true | false | - | 启用 keyfile 因子 |
| verthys_keyfile_disable | none | true | false | - | 移除 keyfile 因子 |
| verthys_reseal_device | none | true | false | - | 重封设备绑定 |
| verthys_module_enable | none | true | false | - | 创建模块密钥与槽位 |
| verthys_module_rotate_password | none | true | false | - | 轮换模块口令 |
| verthys_module_disable | none | true | false | - | 停用模块密钥 |
| verthys_module_bind_recovery | none | true | false | - | 模块绑定恢复通道 |
| verthys_module_reseal_device | none | true | false | - | 模块设备重封 |
| verthys_module_delete | none | true | false | - | 不可逆删除模块 |
| verthys_rotate_begin | none | true | false | - | 开始全库密钥轮换 |
| verthys_rotate_attach_keyfile | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_rotate_unlock_module | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_rotate_run | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_rotate_cancel | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_rotate_commit | none | true | false | - | 提交全库密钥轮换 |
| verthys_rotate_abort | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_prepare_lock | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_lock | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_force_close_import_session | none | true | false | - | 强制关闭导入会话，可能造成半完成状态 |
| verthys_wal_recover | none | true | false | - | WAL 恢复，修改持久化状态 |
| verthys_gc_orphan_chunks | none | true | false | - | 回收孤儿分片，删除数据 |
| verthys_compact_storage | none | true | false | - | 压缩存储，重写数据布局 |
| photo_export_start | none | true | false | export_starts | 批量导出照片数据 |
| photo_export_cancel | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_export | none | true | false | export_starts | 批量导出容器数据 |
| verthys_import | none | true | false | import_starts | 批量导入容器数据 |
| verthys_rollback_anchor_release_batch | none | true | false | - | 批量释放回退锚点 |
| verthys_rollback_anchor_scan | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_rollback_anchor_scan_cancel | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_rollback_anchor_scan_forget_root | none | true | false | - | 移除回退锚点扫描根 |
| verthys_derive_and_store_global_key | none | true | false | - | 派生并存储全局密钥 |
| verthys_change_global_key | none | true | false | - | 变更全局密钥 |
| verthys_clear_global_key | none | true | true | - | 清除全局密钥 |
| verthys_module_key_unlock | none | true | true | - | 解锁模块密钥 |
| verthys_module_key_lock | none | false | false | - | 锁定模块密钥 |
| verthys_module_seal | none | false | false | - | 封闭模块内容 |
| verthys_module_open | none | true | true | - | 打开模块内容，暴露模块数据 |
| verthys_module_probe_outer | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_reconcile_key_presence | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| verthys_reset_global_key_state | none | true | true | - | 重置全局密钥状态 |
| set_device_binding | none | true | false | - | 改变设备绑定 |
| security_session_stop | none | true | true | - | 停止会话守卫，降低自动锁屏保护 |
| security_session_set_hardening | none | true | true | - | 调整会话硬化，可关闭剪贴板监听 |
| security_add_trusted_path | none | true | false | - | 新增信任路径，扩大白名单 |
| security_clear_trusted_paths | none | true | true | - | 清空信任路径，改变安全基线 |
| security_cleanup_recent | none | false | false | - | 清理最近使用痕迹 |
| security_secure_delete | none | true | false | - | 安全删除用户文件，不可逆 |
| security_harden_private_dir | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| security_usb_register_device | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| security_usb_check_clone | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| security_usb_register_current | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| security_usb_rebind_device | none | true | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| security_usb_shadow_sleep | none | true | true | - | 休眠 USB 影子状态，降低监控 |
| security_usb_try_recover | none | false | false | - | 涉及密钥、导出、安全策略或不可逆操作 |
| security_usb_purge | none | true | false | - | 清除 USB 安全状态，不可逆 |
| security_apply_preset | none | true | true | - | 切换安全预设，可能降低保护 |

## W 类命令

| 命令 | grant | confirm | reduces | quota | 理由 |
| --- | --- | --- | --- | --- | --- |
| verthys_lock_persist | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| verthys_flush | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| verthys_add_record | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| verthys_import_begin | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| verthys_add_records_batch | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| verthys_add_chunk_batch | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| verthys_import_end | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| verthys_import_checkpoint | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| verthys_forget_import_keys | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| photo_import_start | none | false | false | import_starts | 会话内写入或状态变更，不涉及密钥材料 |
| photo_import_cancel | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| file_import_start | none | false | false | import_starts | 会话内写入或状态变更，不涉及密钥材料 |
| file_import_cancel | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| photo_restore_start | none | false | false | import_starts | 会话内写入或状态变更，不涉及密钥材料 |
| photo_restore_cancel | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| verthys_delete_record | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| verthys_delete_records | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| set_privacy_mode | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| adopt_privacy_session | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| reconcile_privacy | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| clear_clipboard | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| security_session_start | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |
| security_cleanup_crash_residue | none | false | false | - | 会话内写入或状态变更，不涉及密钥材料 |

## 其他类摘要

| 类 | 数量 | 默认 grant/confirm | 规则 |
| --- | --- | --- | --- |
| M | 35 | none / false | 只读状态/元数据，不修改会话、密钥或用户数据 |
| R | 21 | none / false | 只读会话数据；按记录条数或流式会话计数 |
| F | 10 | path / false | 用户路径文件读写，必须绑定 path/stream grant |
| U | 8 | none / false | 更新安装流程，改变可执行文件 |
| X | 5 | none / false | 开发命令，发布构建拒绝 |

## 待 P2a 复核的分类

- `security_usb_register_device`、`security_usb_register_current`、`security_usb_rebind_device`、`security_usb_check_clone`、`security_usb_try_recover`：USB 安全状态相关，当前为 S，确认标记需按实际行为复核
- `security_cleanup_recent`、`security_cleanup_crash_residue`：清理类命令，当前分别为 S/W，需确认是否可造成半完成状态
- `verthys_rollback_anchor_scan*`：扫描类命令，当前为 S，需确认是否只读
- `photo_export_cancel`、`photo_import_cancel`、`photo_restore_cancel`：取消类命令，当前为 S/W，需确认取消后的清理语义
