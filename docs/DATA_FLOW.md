# DATA_FLOW — Verthys 关键数据流

> 用时序图说明解锁、加解密、导出、更新/完整性校验、导入域、全库 DEK 轮换与照片原生数据流七类跨层数据流，标注各方参与模块。
>
> Last updated: 2026-11-19 · 维护人：K1Super

---

> 调用链约定：前端控制器 → Tauri command → worker actor（stdin JSON）→ core API（C ABI）→ 容器/密钥模块 → OS/存储。核心 API 契约见 [CORE_API.md](CORE_API.md)，桥接命令以 `verthys-tauri` 的 command 注册为准。

## 1. 解锁流程

```mermaid
sequenceDiagram
    participant FE as 前端控制器（Vue3）
    participant TC as Tauri command（verthys_controller.rs）
    participant WK as verthys-worker（dispatch→FFI）
    participant API as core API（Verthys_V4Unlock）
    participant KM as 密钥模块（vty_keymanager/vty_keyslot/device_root）
    participant CT as 容器模块（vty_format/vty_store/vty_repo）
    participant OS as OS/CNG
    FE->>TC: invoke unlock
    TC->>WK: {op:unlock}（stdin JSON，含 password）
    WK->>WK: VRTY magic 预检
    WK->>API: Verthys_V4Unlock(handle, path, pw, len)
    API->>API: 前置检查 + emergency 门控 + pepper 快速失败 + .vsec 验签
    API->>CT: A/B 元数据择一（magic/版本/头哈希）
    API->>KM: KDF=Argon2id(pw‖pepper,salt) → user 槽解封
    API->>OS: 设备根解封 device 槽（AND 双包裹）
    API->>KM: Keyring 解包 K_c/MDEK
    API->>CT: DataRoot 挂载 + 根段摘要校验
    API->>API: 状态切换 UNLOCKED（单阶段原子）
    API-->>WK: VERTHYS_OK / AUTH / FORMAT
    WK-->>TC: {op:unlock, ok}
    TC-->>FE: 解锁结果
```

## 2. 加解密流程（单条记录写入 + 读取）

```mermaid
sequenceDiagram
    participant FE as 前端控制器
    participant TC as Tauri command（verthys_batch_controller.rs）
    participant WK as verthys-worker
    participant API as core API（Verthys_AddRecord/GetRecord）
    participant REPO as 记录仓库（vty_repo/vty_record）
    participant ST as 数据区（vty_store COW 目录 + 追加段）
    participant KM as 密钥模块（vty_keyslot/vty_keymanager）
    participant OS as OS/磁盘
    FE->>TC: invoke add_record
    TC->>WK: {op:add_record, name, data(base64)}
    WK->>API: Verthys_AddRecord
    API->>KM: 记录密钥派生（HKDF(K_c, lid)）+ AEAD 加密
    API->>REPO: 写记录叶 + 名称盲索引 + 类型盲索引（水位/墓碑）
    API->>ST: 追加段写记录密文 + COW 目录树快照
    API->>OS: 单次提交（DataRoot + A/B 元数据原子落盘）
    API-->>WK: VERTHYS_OK + lid
    WK-->>TC: {op:add_record, ok, id}
    TC-->>FE: 新记录 lid
    Note over FE,OS: 读取：GetRecord → COW 目录叶定位 → 记录段 AEAD 解密 → 名称/类型索引一致
```

## 3. 数据导出流程

```mermaid
sequenceDiagram
    participant FE as 前端控制器
    participant TC as Tauri command（file_controller.rs）
    participant WK as verthys-worker
    participant API as core API（Verthys_Export）
    participant SC as 扫描游标（Verthys_Scan*）
    participant KM as 密钥模块（导出密钥，不混胡椒）
    participant OS as OS/导出文件
    FE->>TC: invoke export（导出路径 + 独立口令）
    TC->>WK: {op:export, path, password}
    WK->>API: Verthys_Export(handle, path, pw)
    API->>KM: 导出口令派生（keymanager_derive_master_export，无胡椒）
    loop 游标分批
        API->>SC: ScanFetch 逐条取得记录
        API->>KM: 逐条解密（明文经用户态缓冲）
        API->>OS: 流式分片写入导出文件
        API->>API: 明文缓冲用后清零
    end
    API-->>WK: VERTHYS_OK（或 EXPORT_TOO_MANY）
    WK-->>TC: {op:export, ok}
    TC-->>FE: 导出完成
```

## 4. 更新/完整性校验流程

```mermaid
sequenceDiagram
    participant API as core API
    participant INT as 完整性模块（integrity/runtime_hash）
    participant CT as 容器模块（vty_format/vty_store/vty_repo）
    participant KM as 密钥模块（vty_keyslot/vty_record）
    participant OS as OS/磁盘
    Note over API,OS: 更新 = 记录仓库写入（COW 目录 + 追加段）后单次提交；防回滚：
    API->>CT: 元数据 epoch/txid 单调递增 + 回退锚点校验
    API->>CT: DataRoot 快照原子切换（A/B 副本）
    API->>INT: runtime_hash_verify_periodic（写路径入口，30 分钟门控）
    INT->>INT: 关键函数内存映像 BLAKE2b 与 .rhat 比对
    Note over API,OS: 完整性校验 = Verthys_VerifyIntegrity：
    API->>CT: 遍历 COW 目录叶与记录段
    CT->>KM: 逐条记录 AEAD 解封与摘要比对
    CT-->>API: 输出损坏 lid 列表 + 损坏数
    API->>INT: 启动期 integrity_verify_startup（.text/.rdata/.rhat HMAC）
```

## 5. 导入域数据流（会话 · 台账 · 去重跳过与结算）

图片（拾光）与文件（清藏）两条导入链路共用同一写入通道与数据面独占槽位：
全部写入经单写者串行，块归属由台账记账，孤儿块回收前先与会话日志结算。
两条链路各自拥有独立的 worker job（`photo_import_job_*` / `file_import_job_*`），
块由 worker 生成并经暂存区按引用提交，块载荷不经过前端。

### 5.1 导入会话与台账结算（含 GC 守卫）

```mermaid
sequenceDiagram
    participant FE as 前端入口（file_import_start / photo_import_start）
    participant TC as Tauri command（verthys_batch_controller.rs）
    participant IW as 单写者通道（state/import_writer.rs）
    participant LG as 块台账（repository/verthys_chunks.rs）
    participant WL as 会话日志（repository/verthys_wal.rs）
    FE->>TC: import_begin
    TC->>WL: 载入快照 → 结算（committed chunk_ids → 台账 owner）并落盘
    Note over TC: 结算落盘失败即拒绝创建会话（防未结算引用被回收）
    FE->>TC: 块引用提交（worker 暂存）
    IW->>LG: 块入账 owner=0（上传中）
    IW->>WL: 追加 pending
    FE->>TC: 元数据提交（含块引用）
    IW->>LG: owner 改写为元数据 ID
    IW->>WL: 追加 committed（含 verthys_id + chunk_ids）
    FE->>TC: import_end（success=true）
    IW->>LG: 台账落盘（失败即拒绝结束、保留日志供续传）
    IW->>WL: 压缩日志
    FE->>TC: gc_orphan_chunks
    TC->>WL: 先结算（无法证明归属的历史条目冻结为不可回收值）
    TC->>LG: 回收 owner 为空且已结算的块
```

### 5.2 续传幂等与删除释放

- **条目键**：`entry_key = SHA-256(source_path | size | mtime)`（解析导入为展示名/大小/序号）；
  非内容哈希，只用于断点续传幂等，不做内容寻址或存在性判定。键集合持久于会话日志。
- **块键**：`chunk_key = SHA-256("chunk" | entry_key | seq)`；记录名为 `chunk_<chunk_key>`，
  同一条目重试复用 ID，不同路径同内容各自落块。
- **导入**：条目键命中即"续传跳过"（不计失败、不入列表、显式报告）；
  不做内容级去重，同内容不同路径会分别导入。
- **删除**：记录批量删除并落盘成功后执行 `verthys_forget_import_keys`（日志追加删除墓碑）
  释放条目键，同一来源文件即可重新导入；释放失败转入待重试队列，由下次导入开始前补释放。
- **清藏删除**：块引用与元数据合并单次批量事务删除；删除提交后立即失效三层缓存
  并落盘。失败语义：删除失败保持原状可重试（零副作用）；落盘失败保持条目并提供
  "仅重放落盘"的重试入口（批量删除对缺失条目整体拒绝，删除步骤不可重放）；
  去重释放失败不改变删除结论。
- **内存口径**：分片读取上界 4MiB/次（越界即报错），块载荷在进程间层为 base64
  但受批量预算约束（≤11.19MiB/批）；导入与多文件/原图导出的内存占用与文件大小
  无关，单文件导出峰值为当前照片密文帧同阶（≤ 单张照片上限）。

## 6. 全库 DEK 轮换数据流（D9，API 版本 0x0010）

仅恢复码会话可发起；源库作业期间只读。轮换在新文件中全量重建后原子替换，
旧恢复码继续有效。

```mermaid
sequenceDiagram
    participant FE as VaultRotateDialog
    participant TC as vault_rotate_controller / service
    participant WK as verthys-worker
    participant DLL as verthys.dll（vty_rotate_v4）
    participant FS as 文件系统
    FE->>TC: attach_keyfile(path)（容器启用 KEYFILE 且会话无摘要时）
    TC->>WK: {op:v4_rotate_attach_keyfile}
    WK->>DLL: 读取 VKFL + 口令验证 user 槽，缓存摘要
    FE->>TC: begin(new_path, flags)（容器口令由宿主注入）
    TC->>WK: {op:v4_rotate_begin}
    WK->>DLL: Verthys_V4RotateBegin
    DLL->>FS: 创建临时新库（新 K_c / epoch+1 / 恢复槽重封）
    DLL-->>FE: 统计( stage=BEGUN, modules_ready, records… )
    FE->>TC: unlock_module(module_id, 模块口令)
    TC->>WK: {op:v4_rotate_unlock_module}
    WK->>DLL: 校验模块口令并解锁源 MDEK
    FE->>TC: run(onProgress, cancel_event)
    TC->>WK: {op:v4_rotate_run}
    WK->>DLL: Verthys_V4RotateRun(cb)
    loop 逐模块/逐记录/逐分片/逐文件
        DLL->>FS: 复制并以新 K_c 重新加密
        DLL-->>WK: 进度回调（统计；取消事件置位时返回 1）
        WK-->>FE: 签名进度行（200ms 节流）
    end
    DLL->>DLL: 记录数/文件数/分片数完整性复核
    DLL-->>FE: stage=COPIED
    FE->>TC: commit(keep_old) 或 abort()
    TC->>WK: {op:v4_rotate_commit | v4_rotate_abort}
    WK->>DLL: Verthys_V4RotateCommit / Abort
    DLL->>FS: （提交·PCR）覆盖前落盘 <库路径>.vtyrotj 恢复日志
    DLL->>FS: （提交）ReplaceFileW 单次原子替换（旧库→备份）+ 回退锚点推进
    DLL->>FS: （提交·PCR）删除恢复日志
    DLL->>DLL: （中止）删除临时库；删除失败返回 IO，源库不变
```

关键约束：

- **只读窗口**：Begin 成功后源库 `rotate_pending=1`，记录/文件/模块/口令/PCR/keyfile
  写入口统一返回 `ROTATE_PENDING`；宿主 UI 不得在此期间放行写操作。
- **已删除文件模块**：源库 fileverthys `deleted` 时跳过文件/分片复制，仅允许
  墓碑；记录复制与提交照常，`next_id` 水位保留，已删除高位 ID 不复用。
- **复制自检**：记录/文件/分片写入新库后逐条回读比对，任何偏差返回 `VERIFY`，
  提交前不会把“计数相同但内容漂移”当成成功。
- **锁定/退出**：lockAll 先调用 `verthys_prepare_lock` 请求取消并等待全部轮换
  操作（Begin/解锁模块/Run/补录/Commit/Abort）在途计数归零（30s 上限），
  失败整体放弃锁定并保留会话；`verthys_lock`/`worker_destroy`
  内部保留同一闸门，并以会话代际（`session_epoch`）原子校验，代际已变返回
  `E_LOCK_SUPERSEDED`，延迟命令不得清空新会话；代际已变且无任何会话时
  补全释放无归属的哨兵锁与旧文件锁。空闲锁定仅在轮换命令在途时
  抑制（ready/failed 解除），安全边界在 Rust。进程级硬退出路径不可拦截，
  其崩溃窗口由 PCR 恢复日志兜底。
- **PCR 崩溃恢复**：Commit 在覆盖 PCR 密钥前落盘恢复日志；若进程在重封后、
  替换前退出，下次口令解锁仅当“日志与当前文件代/位图/策略摘要一致且平台
  PCR 未变”时用当前 `K_c` 重封并重新验证，否则 fail-closed（恢复码仍可打开）。
- **IPC 超时**：流式或普通请求超时后强制回收 worker（kill + 标记死亡），
  下一次请求从新进程开始，不读取旧序号残留行。
- **口令边界**：容器口令由主进程保管模块读取；模块口令只经本次 IPC 透传，worker
  不缓存、不写日志；恢复码不进入普通轮换请求。
- **失败态**：复制/复核失败进入 `FAILED`，只能 `Abort`；`Abort` 删除临时库并释放作业，
  源库保持原状。
- **提交后状态**：C 句柄指向新会话、恢复标记清零；宿主重建会话哨兵锁，前端同步
  收起恢复会话提示。
## 7. 照片原生数据流（Phase 4 收口后）

### 7.1 导入

```mermaid
sequenceDiagram
    participant FE as Vue（拾光）
    participant TC as Tauri（photo_media_controller）
    participant WK as verthys-worker
    participant DLL as verthys.dll
    participant IW as ImportWriter/WAL
    FE->>TC: photo_import_start(paths)
    TC->>TC: 会话 + 路径批量授权
    TC->>WK: photo_import_job_begin/next
    WK->>WK: 读盘 / BLAKE3 / 4MiB 分块 / 缩略图 / 2048px 预览
    WK->>DLL: V4ChunkSeal（块、meta、preview）
    WK-->>TC: 密文块 + 块哈希 + meta/preview 密文
    TC->>IW: AppendChunks → AppendPending
    IW->>DLL: AddRecords / Flush
    TC-->>FE: 进度 / 结果（仅 ID、名称、缩略图）
```

### 7.2 网格与查看

```mermaid
sequenceDiagram
    participant FE as Vue（拾光）
    participant TC as Tauri
    participant WK as verthys-worker
    participant DLL as verthys.dll
    FE->>TC: photo_meta_get(ids)
    TC->>WK: photo_meta_get
    WK->>DLL: GetRecord + 模块解封（meta/slim_meta、thumb）
    WK-->>TC: 展示字段 + 缩略图
    FE->>TC: photo_preview_get(metaId)
    TC->>WK: photo_read_job_begin(mode=preview)
    WK->>DLL: 预览记录命中或逐块 ChunkOpen
    WK-->>TC: 2048px JPEG
    FE->>TC: photo_full_begin/next(metaId)
    WK->>DLL: 逐块 ChunkOpen
    WK-->>TC: 4MiB 明文块（末块整图 BLAKE3）
    FE->>TC: video_stream_open(metaId)
    TC->>WK: video_stream_job_begin（令牌会话 + 8MiB 共享内存）
    TC-->>FE: verthys-media://<token>（仅 Range）
    FE->>TC: Range 请求
    TC->>WK: video_stream_job_read(offset, len)
    WK->>DLL: 跨块 ChunkOpen（最多 8MiB）
    WK-->>TC: 明文块（共享内存，不落盘）
```

### 7.3 导出与备份还原

```mermaid
sequenceDiagram
    participant FE as Vue
    participant TC as Tauri
    participant WK as verthys-worker
    participant DLL as verthys.dll
    FE->>TC: photo_export_start(ids, format, dest, token, catalog)
    alt 单文件
        TC->>TC: 创建同目录随机暂存 + FileId + 一次性写授权
        TC->>WK: photo_export_job_begin(target=temp)
    else 多文件 / 原图
        WK-->>TC: file_begin
        TC->>TC: 创建暂存 + FileId + 一次性写授权
        TC->>WK: photo_export_job_target(temp, fileId)
    end
    WK->>DLL: 逐块 ChunkOpen
    WK->>WK: 原图 / VENC v5 媒体流式产出（有界批次，单文件检查点）
    WK->>WK: 直接写入已授权暂存 + sync_all + close
    WK-->>TC: file_progress（≤64MiB / 250ms 批次）
    WK-->>TC: file_end(total_bytes)
    TC->>TC: FileId/总长校验 + rename（WRITE_MUTEX）
    FE->>TC: photo_parse_start(path, token, deep)
    TC->>WK: photo_venc_inspect_start / next（有界扫描）
    WK-->>TC: 进度（checked_bytes/frames）+ 预览清单 + 分类指纹
    FE->>TC: photo_restore_start(path, token, hashes, catalogHash)
    WK->>WK: 逐帧认证 + 指纹比对 + 重封装为媒体索引与 meta
    TC->>DLL: AddRecords（数据块 + 媒体索引，经单写者）
    FE->>FE: 分类合并一次提交（同名复用、未归类补齐、冲突不覆盖）
```
