# P2a 命令分类台账

> `policy.toml` 是唯一真相；本台账说明每条 S/W 命令为什么需要该分类。新增命令必须同时更新策略表与本台账，并经 P2a 分类评审。

## 分类规则

1. 能降低保护、解锁模块/密钥、导出数据、改变设备绑定、在用户未选择路径写入的命令，必须是 S 或 F
2. 原生确认只保留给无应用内确认且不可逆的核心操作：安全删除、USB 绑定清除/重绑、回退扫描根移除；其余操作由应用内验证、显式输入与 grant 承担，禁止双重确认
3. 保护性操作（lock、module_seal）可以 `confirm=false`，但仍归 S
4. F 类写入开始（`write_file_bytes`、`write_user_file`、`write_user_file_stream`）必须 `path_grant`/`stream_grant`；原生文件对话框即用户选择，不额外要求原生确认
5. 流式命令必须 `stream_grant`
6. `reduces_protection=true` 的命令必须是 S（GATE-11）；保护降级不强制原生确认，提升保护一律不确认
7. 会弹原生确认的命令必须提供 `confirm_action`（动作主提示）与 `confirm_detail`（后果与可逆性），禁止使用内部命令名

| 命令 | class | confirm | reduces_protection | 理由 |
| --- | --- | --- | --- | --- |
| verthys_unlock | sensitive | false | false | 解锁会话，需原生文件选择 grant；恢复码即授权 |
| verthys_create | sensitive | false | false | 新建容器，保存对话框 grant；覆盖由保存对话框承担 |
| verthys_recovery_rotate | sensitive | false | false | 轮换恢复码，需旧恢复码与界面双击确认 |
| verthys_pcr_enable | sensitive | false | false | PCR 策略变更，提升或恢复保护 |
| verthys_pcr_disable | sensitive | false | true | PCR 策略变更，需恢复码验证 |
| verthys_pcr_reseal | sensitive | false | false | PCR 参数重封，不降低保护 |
| verthys_keyfile_enable | sensitive | false | false | keyfile 因子启用，提升保护 |
| verthys_keyfile_disable | sensitive | false | true | keyfile 因子变更，需原生文件选择 |
| verthys_reseal_device | sensitive | false | false | 设备重封，恢复链自动触发 |
| verthys_module_enable | sensitive | false | false | 模块密钥生命周期操作，启用保护 |
| verthys_module_rotate_password | sensitive | false | false | 模块密钥生命周期操作，需当前口令验证 |
| verthys_module_disable | sensitive | false | true | 模块密钥生命周期操作，需验证弹窗输入原口令 |
| verthys_module_bind_recovery | sensitive | false | false | 模块密钥生命周期操作，需模块口令 |
| verthys_module_reseal_device | sensitive | false | false | 模块密钥生命周期操作，需模块口令 |
| verthys_module_delete | sensitive | false | true | 模块密钥生命周期操作，需输入 DELETE 确认 |
| verthys_rotate_begin | sensitive | false | false | 密钥轮换准备阶段，不切换密钥 |
| verthys_rotate_attach_keyfile | sensitive | false | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_rotate_unlock_module | sensitive | false | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_rotate_run | sensitive | false | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_rotate_cancel | sensitive | false | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_rotate_commit | sensitive | false | false | 全库 DEK 轮换，由轮换对话框提交动作确认 |
| verthys_rotate_abort | sensitive | false | false | 全库 DEK 轮换，改变整库密钥 |
| verthys_prepare_lock | sensitive | false | false | 保护性锁定操作，不降低保护 |
| verthys_lock | sensitive | false | false | 保护性锁定操作，不降低保护 |
| verthys_lock_persist | write | false | false | 持久化写盘，改变容器落盘状态 |
| verthys_flush | write | false | false | 持久化写盘，改变容器落盘状态 |
| verthys_force_close_import_session | sensitive | false | false | 强制关闭导入会话，清理中断状态 |
| verthys_add_record | write | false | false | 写入单条记录，直接改变容器内容 |
| verthys_import_begin | write | false | false | 导入批次写入，直接落库 |
| verthys_add_records_batch | write | false | false | 导入批次写入，直接落库 |
| verthys_add_chunk_batch | write | false | false | 导入批次写入，直接落库 |
| verthys_import_end | write | false | false | 导入批次写入，直接落库 |
| verthys_import_checkpoint | write | false | false | 导入批次写入，直接落库 |
| verthys_wal_recover | sensitive | false | false | 崩溃恢复，仅重建一致状态 |
| verthys_forget_import_keys | write | false | false | 清理导入密钥缓存，影响导入会话状态 |
| verthys_gc_orphan_chunks | sensitive | false | false | 仅回收无引用块，自动回收同语义 |
| verthys_gc_orphan_chunks_auto | write | false | false | 删除/导入后的自动孤儿块回收，仅删除无引用块 |
| verthys_compact_storage | sensitive | false | false | 存储压实，不改变可见数据 |
| photo_import_start | write | false | false | 原生导入/还原写入，用户已通过文件选择器表达意图 |
| photo_import_cancel | write | false | false | 原生导入/还原写入，宿主直接落盘 |
| file_import_start | write | false | false | 原生导入/还原写入，用户已通过文件选择器表达意图 |
| file_import_cancel | write | false | false | 原生导入/还原写入，宿主直接落盘 |
| photo_export_start | sensitive | false | false | 导出到用户选择的路径，保存对话框即授权 |
| photo_export_cancel | sensitive | false | false | 导出数据，可能离开受控容器 |
| photo_restore_start | write | false | false | 原生导入/还原写入，界面对话框即确认 |
| photo_restore_cancel | write | false | false | 原生导入/还原写入，宿主直接落盘 |
| verthys_delete_record | write | false | false | 删除记录，提交后不可恢复 |
| verthys_delete_records | write | false | false | 删除记录，提交后不可恢复 |
| verthys_export | sensitive | false | false | 导出到用户选择的路径，保存对话框即授权 |
| verthys_import | sensitive | false | false | 导入数据，用户已通过文件选择器表达意图 |
| verthys_rollback_anchor_release_batch | sensitive | false | false | 回退锚点维护，由管理面板二次确认 |
| verthys_rollback_anchor_scan | sensitive | false | false | 回退锚点维护，可能删除恢复依据 |
| verthys_rollback_anchor_scan_cancel | sensitive | false | false | 回退锚点维护，可能删除恢复依据 |
| verthys_rollback_anchor_scan_forget_root | sensitive | true | false | 回退锚点维护，可能删除恢复依据 |
| verthys_derive_and_store_global_key | sensitive | false | false | 全局密钥初始化，不降低保护 |
| verthys_change_global_key | sensitive | false | false | 全局密钥变更，需旧钥与新钥多因子输入 |
| verthys_clear_global_key | sensitive | false | true | 全局密钥清理，锁定流程与补偿链自动调用 |
| verthys_clear_global_key_auto | sensitive | false | false | 初始化失败补偿的 GMK 清理，保护性锁定、幂等、不删除记录；用户可见入口仍确认 |
| verthys_module_key_unlock | sensitive | false | false | 用模块口令解锁内容密钥，口令本身即授权 |
| verthys_module_key_lock | sensitive | false | false | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_seal | sensitive | false | false | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_module_open | sensitive | false | false | 解密模块内容，依赖已解锁的模块密钥 |
| verthys_module_probe_outer | sensitive | false | false | 模块密钥生命周期操作，影响模块内容访问 |
| verthys_reconcile_key_presence | sensitive | false | false | 模块密钥状态操作，影响内容密钥可用性 |
| verthys_reset_global_key_state | sensitive | false | true | 全局密钥状态补偿复位，自动调用 |
| verthys_reset_global_key_state_auto | write | false | false | 初始化失败补偿的幂等复位，仅回 NoKey，不删除记录；用户可见入口仍确认 |
| set_privacy_mode | write | false | false | 隐私状态写入，影响明文可见性 |
| adopt_privacy_session | write | false | false | 隐私状态写入，影响明文可见性 |
| reconcile_privacy | write | false | false | 隐私状态写入，影响明文可见性 |
| clear_clipboard | write | false | false | 隐私状态写入，影响明文可见性 |
| set_device_binding | sensitive | false | false | 设备绑定写入，解锁流程自动调用 |
| security_session_start | write | false | false | 启动安全会话，写入会话状态 |
| security_session_stop | sensitive | false | true | 会话保护停止，锁定流程自动调用 |
| security_session_set_hardening | sensitive | false | true | 会话硬化同步，预设应用自动调用 |
| security_add_trusted_path | sensitive | false | false | 受信任路径设置，低风险配置 |
| security_clear_trusted_paths | sensitive | false | true | 可信路径策略重置，低风险配置 |
| security_cleanup_recent | sensitive | false | false | 安全清理/删除，移除敏感痕迹 |
| security_secure_delete | sensitive | true | true | 安全清理/删除，移除敏感痕迹 |
| security_cleanup_crash_residue | write | false | false | 清理崩溃残留，删除磁盘状态 |
| security_harden_private_dir | sensitive | false | false | 加固私有目录，不降低保护 |
| security_usb_register_device | sensitive | false | false | USB 设备登记，新增绑定而非替换 |
| security_usb_check_clone | sensitive | false | false | USB 设备绑定/恢复/清除，影响克隆防护 |
| security_usb_register_current | sensitive | false | false | USB 设备登记，新增绑定而非替换 |
| security_usb_rebind_device | sensitive | true | false | USB 设备绑定/恢复/清除，影响克隆防护 |
| security_usb_shadow_sleep | sensitive | false | true | 影子保护临时休眠，可自动恢复 |
| security_usb_try_recover | sensitive | false | false | 影子索引恢复尝试，可重试 |
| security_usb_purge | sensitive | true | true | USB 设备绑定/恢复/清除，影响克隆防护 |
| security_apply_preset | sensitive | false | true | 应用安全预设，启动与切换预设自动调用 |
