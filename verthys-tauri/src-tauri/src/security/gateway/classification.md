# P2a 命令分类台账

> `policy.toml` 是唯一真相；本台账说明每条 S/W 命令为什么需要该分类。新增命令必须同时更新策略表与本台账，并经 P2a 分类评审。

## 分类规则

1. 能降低保护、解锁模块/密钥、导出数据、改变设备绑定、在用户未选择路径写入的命令，必须是 S 或 F
2. S 类中，安全降级、不可逆、密钥变更、设备重绑、导出/导入必须 `confirm=true`
3. 保护性操作（lock、module_seal）可以 `confirm=false`，但仍归 S
4. F 类写入开始（`write_file_bytes`、`write_user_file`、`write_user_file_stream`）必须 `path_grant`/`stream_grant` + native_confirm；同一 stream 的 append/finalize/abort 复用会话凭证，不逐块确认
5. 流式命令必须 `stream_grant`
6. `reduces_protection=true` 的命令必须是 S 且 `confirm=true`（GATE-11）

| 命令 | class | confirm | reduces_protection | 理由 |
| --- | --- | --- | --- | --- |
| verthys_unlock | sensitive | conditional (recovery_or_rebind) | false | 解锁会话，需原生文件选择 grant；恢复码/重绑场景额外确认 |
| verthys_create | sensitive | conditional (overwrite) | false | 新建容器，保存对话框 grant；目标存在时额外覆盖确认 |
| verthys_recovery_rotate | sensitive | true | false | 轮换恢复码，改变逃生通道凭据 |
| verthys_pcr_enable | sensitive | true | false | PCR 策略变更，改变解锁因子 |
| verthys_pcr_disable | sensitive | true | true | PCR 策略变更，改变解锁因子 |
| verthys_pcr_reseal | sensitive | true | false | PCR 策略变更，改变解锁因子 |
| verthys_keyfile_enable | sensitive | true | false | keyfile 因子变更，改变解锁链 |
| verthys_keyfile_disable | sensitive | true | true | keyfile 因子变更，改变解锁链 |
| verthys_reseal_device | sensitive | true | false | 设备重封，改变设备绑定信任 |
| verthys_module_enable | sensitive | true | false | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_rotate_password | sensitive | true | false | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_disable | sensitive | true | true | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_bind_recovery | sensitive | true | false | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_reseal_device | sensitive | true | false | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_delete | sensitive | true | true | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_rotate_begin | sensitive | true | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_rotate_attach_keyfile | sensitive | false | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_rotate_unlock_module | sensitive | false | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_rotate_run | sensitive | false | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_rotate_cancel | sensitive | false | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_rotate_commit | sensitive | true | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_rotate_abort | sensitive | false | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_prepare_lock | sensitive | false | false | 保护性锁定操作，不降低保护 |
| verthys_lock | sensitive | false | false | 保护性锁定操作，不降低保护 |
| verthys_lock_persist | write | false | false | 持久化写盘，改变容器落盘状态 |
| verthys_flush | write | false | false | 持久化写盘，改变容器落盘状态 |
| verthys_force_close_import_session | sensitive | true | false | 强制关闭导入会话，丢弃未提交状态 |
| verthys_add_record | write | false | false | 写入单条记录，直接改变容器内容 |
| verthys_import_begin | write | false | false | 导入批次写入，直接落库 |
| verthys_add_records_batch | write | false | false | 导入批次写入，直接落库 |
| verthys_add_chunk_batch | write | false | false | 导入批次写入，直接落库 |
| verthys_import_end | write | false | false | 导入批次写入，直接落库 |
| verthys_import_checkpoint | write | false | false | 导入批次写入，直接落库 |
| verthys_wal_recover | sensitive | true | false | 存储恢复/回收/压实，改写容器布局 |
| verthys_forget_import_keys | write | false | false | 清理导入密钥缓存，影响导入会话状态 |
| verthys_gc_orphan_chunks | sensitive | true | false | 存储恢复/回收/压实，改写容器布局 |
| verthys_gc_orphan_chunks_auto | write | false | false | 删除/导入后的自动孤儿块回收，仅删除无引用块；手动回收入口仍确认 |
| verthys_compact_storage | sensitive | true | false | 存储恢复/回收/压实，改写容器布局 |
| photo_import_start | write | true | false | 原生导入/还原写入，宿主直接落盘 |
| photo_import_cancel | write | false | false | 原生导入/还原写入，宿主直接落盘 |
| file_import_start | write | true | false | 原生导入/还原写入，宿主直接落盘 |
| file_import_cancel | write | false | false | 原生导入/还原写入，宿主直接落盘 |
| photo_export_start | sensitive | true | false | 导出数据，可能离开受控容器 |
| photo_export_cancel | sensitive | false | false | 导出数据，可能离开受控容器 |
| photo_restore_start | write | true | false | 原生导入/还原写入，宿主直接落盘 |
| photo_restore_cancel | write | false | false | 原生导入/还原写入，宿主直接落盘 |
| verthys_delete_record | write | false | false | 删除记录，提交后不可恢复 |
| verthys_delete_records | write | false | false | 删除记录，提交后不可恢复 |
| verthys_export | sensitive | true | false | 导出数据，可能离开受控容器 |
| verthys_import | sensitive | true | false | 导入数据，写入用户内容 |
| verthys_rollback_anchor_release_batch | sensitive | true | false | 回退锚点维护，可能删除恢复依据 |
| verthys_rollback_anchor_scan | sensitive | false | false | 回退锚点维护，可能删除恢复依据 |
| verthys_rollback_anchor_scan_cancel | sensitive | false | false | 回退锚点维护，可能删除恢复依据 |
| verthys_rollback_anchor_scan_forget_root | sensitive | true | false | 回退锚点维护，可能删除恢复依据 |
| verthys_derive_and_store_global_key | sensitive | true | false | 全局密钥变更/校验，影响跨模块访问 |
| verthys_change_global_key | sensitive | true | false | 全局密钥变更/校验，影响跨模块访问 |
| verthys_clear_global_key | sensitive | true | true | 全局密钥变更/校验，影响跨模块访问 |
| verthys_clear_global_key_auto | sensitive | false | false | 初始化失败补偿的 GMK 清理，保护性锁定、幂等、不删除记录；用户可见入口仍确认 |
| verthys_module_key_unlock | sensitive | true | true | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_key_lock | sensitive | false | false | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_seal | sensitive | false | false | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_open | sensitive | true | true | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_probe_outer | sensitive | false | false | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_reconcile_key_presence | sensitive | false | false | 模块密钥状态操作，影响内容密钥可用性 |
| verthys_reset_global_key_state | sensitive | true | true | 全局密钥变更/校验，影响跨模块访问 |
| verthys_reset_global_key_state_auto | write | false | false | 初始化失败补偿的幂等复位，仅回 NoKey，不删除记录；用户可见入口仍确认 |
| set_privacy_mode | write | false | false | 隐私状态写入，影响明文可见性 |
| adopt_privacy_session | write | false | false | 隐私状态写入，影响明文可见性 |
| reconcile_privacy | write | false | false | 隐私状态写入，影响明文可见性 |
| clear_clipboard | write | false | false | 隐私状态写入，影响明文可见性 |
| set_device_binding | sensitive | true | false | 改变设备绑定，影响容器可移植性 |
| security_session_start | write | false | false | 启动安全会话，写入会话状态 |
| security_session_stop | sensitive | true | true | 安全降级操作，降低当前防护姿态 |
| security_session_set_hardening | sensitive | true | true | 安全降级操作，降低当前防护姿态 |
| security_add_trusted_path | sensitive | true | false | 可信路径策略变更 |
| security_clear_trusted_paths | sensitive | true | true | 可信路径策略变更 |
| security_cleanup_recent | sensitive | false | false | 安全清理/删除，移除敏感痕迹 |
| security_secure_delete | sensitive | true | true | 安全清理/删除，移除敏感痕迹 |
| security_cleanup_crash_residue | write | false | false | 清理崩溃残留，删除磁盘状态 |
| security_harden_private_dir | sensitive | false | false | 加固私有目录，不降低保护 |
| security_usb_register_device | sensitive | true | false | USB 设备绑定/恢复/清除，影响克隆防护 |
| security_usb_check_clone | sensitive | false | false | USB 设备绑定/恢复/清除，影响克隆防护 |
| security_usb_register_current | sensitive | true | false | USB 设备绑定/恢复/清除，影响克隆防护 |
| security_usb_rebind_device | sensitive | true | false | USB 设备绑定/恢复/清除，影响克隆防护 |
| security_usb_shadow_sleep | sensitive | true | true | USB 设备绑定/恢复/清除，影响克隆防护 |
| security_usb_try_recover | sensitive | true | false | USB 设备绑定/恢复/清除，影响克隆防护 |
| security_usb_purge | sensitive | true | true | USB 设备绑定/恢复/清除，影响克隆防护 |
| security_apply_preset | sensitive | true | true | 应用安全预设，改变防护策略 |
