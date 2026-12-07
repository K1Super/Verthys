# 拾光照片分类备份迁移与导出链路加固（定稿）

> 状态：已定稿 · 待实施 · Last updated: 2026-11-30 · 维护人：K1Super
>
> 范围：照片分类随 `.venc` 加密备份迁移；导出落盘链路加固；不改 `.verthys` 容器主结构，不改分类快照版本，不改明文导出语义
>
> 依据：`verthys-tauri/src-tauri/src/controller/media/photo_media_controller/`、`verthys-tauri/verthys-worker/src/runtime/media/`、`verthys-tauri/src-tauri/src/controller/files/file_controller/`、`verthys-tauri/src/composables/photo-album/`、`verthys-tauri/src/lib/photo/`、`verthys-tauri/src/lib/crypto/`

---

## 0. 结论

1. 「照片标签」即现有照片分类：单张照片至多一个分类，单条 `TYPE_PHOTO_CATEGORY` 记录，归属键为库内 `metaId`。不引入多标签。
2. 根因不是漏字段，而是身份问题：`metaId` 跨库失效，备份容器又只承载照片字节与 7 字段清单。
3. 方案：在 VENC 中增加**加密分类帧**（type 4，版本 4），以导出内容的 BLAKE3 为跨库身份，携带分类定义与逐张归属；还原后按哈希映射到新 `metaId`，按规范化名称合并，**一次快照提交**。
4. 明文导出（original/png）**不携带任何分类信息**，不写 sidecar，不落明文清单。分类只走加密容器。
5. 冲突默认**非破坏性补齐**：已有归属永不覆盖，只补齐未归类照片并上报计数。
6. 兼容：无分类仍写 v3，读取侧同时接受 v3/v4；浏览器解包对 v4 容错，忽略分类帧。
7. 同步加固导出落盘链路的三处缺陷（目录扫描 O(n²)、崩溃残留锁死重导、截断文件可被 rename），并明确不采用 scratch 缓冲方案。

### 0.1 本轮复核关闭的缺口

| # | 缺口 | 处置 |
|---|---|---|
| 1 | 还原需要历史 `committed_ids`，经 IPC 返回会随历史增长膨胀 | 改为宿主直接读内存导入会话，不扩 IPC 契约 |
| 2 | 旧照片被去重跳过时无法解析真实 `metaId` | 跳过事件携带 `entry_key` 与 `file_hash`，宿主按会话映射解析，解析不到不伪造 |
| 3 | 明文导出误传分类 | 宿主对非 venc 格式携带分类直接拒绝 |
| 4 | 「全选保留空分类」需要 worker 知道导出范围 | 拆开决策与机制：前端决定清单内容，worker 只见 `categories` 非空即写 v4 |
| 5 | v4 无分类帧、v3 带分类帧 | 双向判损坏，规则写入读写两侧 |
| 6 | 分类帧超大在分配前未拦截 | 帧头 `len` 先校验 ≤ 8 MiB，再分配 |
| 7 | 分类未加载/版本不支持/模块锁定时合并 | 一律拒绝合并并保留重试路径，绝不写半成品 |
| 8 | 备份内重复哈希、未知分类索引 | 首个哈希生效并计数；索引越界判清单非法，照片仍可导入 |
| 9 | 合并后超 6 MiB 快照上限 | 整体放弃，不做部分写入 |
| 10 | 还原中途取消丢失分类 | 分类帧位于尾部，取消不产生分类；再次选择同一备份走去重路径补齐 |
| 11 | 分类名进入日志 | 日志只记数量与错误码 |
| 12 | 多文件导出每张建流都全目录扫描 | 按目录节流，5 分钟内至多一次 |

---

## 1. 最终决策

| 项 | 决定 |
|---|---|
| 标签口径 | 现有单分类，不新增多标签 |
| 冲突策略 | 非破坏性补齐；已有归属不覆盖；冲突计数上报 |
| original/png | 不携带分类；不写任何明文清单；界面不新增说明文案（仅文档记录限制） |
| 空分类 | 全选 + single：携带全部分类定义；部分选择：仅携带被引用分类 |
| 目标库分类数触顶 100 | 按备份内创建时间先到先得，合法前 N 个应用，超出部分与其归属计入跳过 |
| 还原是否提供「不恢复分类」开关 | 不提供 |
| 导出时分类不可用 | 允许导出照片但不写分类帧；仅在导出结果状态中如实说明 |
| 分类与冲突信息展示 | 极简：导出前不提示；还原完成后状态行报告计数 |
| VENC 版本 | 有分类写 4，无分类写 3；读取接受 3/4 |
| 分类身份 | 规范化名称（NFKC + 去空白 + 折叠大小写），不做模糊匹配 |
| 合并快照超 6 MiB | 整体放弃，照片保留 |
| 「最近」 | 维持现状：有新导入则替换为该批；全部去重跳过时不动 |
| 单容器 1 万张上限 | 不调整 |
| 浏览器模式读 v4 | 容忍并忽略分类帧 |
| 单张照片导出内存峰值 | 保持「先校验后出帧」语义，去克隆后 2×（100 MiB 照片约 200 MiB），不引入 scratch |
| 64 MiB 帧缓冲 + scratch | 不采用（理由见 8.3） |

---

## 2. 根因证据

| 事实 | 位置 | 影响 |
|---|---|---|
| 导出命令只接收 `ids/format/dest/token` | `controller/media/photo_media_controller/export.rs`（`photo_export_start`） | 没有分类输入通道 |
| 清单字段固定 7 个且 `deny_unknown_fields` | `verthys-worker/src/runtime/media/venc.rs`（`LightMeta`） | 分类不能塞进照片清单 |
| 帧类型只有清单/块/尾部，版本严格相等 | `venc.rs`；`src/lib/crypto/venc_unpack.ts` | 新增帧必须同步版本与读写两侧 |
| 分类是单条记录，归属键为 `metaId` | `src/constants/record_types.ts`；`src/lib/photo/photo_category_model.ts` | 跨库后归属必然失联 |
| 分类上限：100 个分类、50 万归属、6 MiB 快照 | `photo_category_model.ts` | 合并必须一次完成且可预检 |
| 还原入库分配新 `metaId` | `controller/media/photo_media_controller/restore.rs`（`append_restored_meta`） | 不能复用备份中的旧 ID |
| 还原去重键为内容哈希派生键 | `verthys-worker/src/runtime/media/restore_job.rs`（`parsed_entry_key`） | 具备按内容哈希恢复归属的基础 |
| 导入会话持有 `entry_key → verthys_id` | `repository/verthys_wal/import_session.rs` | 可解析去重跳过照片的真实 `metaId` |

结论：必须新增独立、版本化、可认证的分类通道，并在导入侧建立「内容哈希 → 新 `metaId`」映射后合并，而不是修改照片清单或搬运分类记录。

---

## 3. 数据契约

### 3.1 备份内分类清单

```json
{
  "v": 1,
  "categories": [{ "name": "旅行", "createdAt": 1750000000000 }],
  "assignments": [["<64 位十六进制 BLAKE3>", 0]]
}
```

规则：

1. 不携带本地 `categoryId`；名称是跨库唯一可合并身份，本地 ID 在目标库新建。
2. `assignments` 键为导出文件明文的 BLAKE3，等于照片 `meta.fileHash`。
3. 同一哈希多条时末条生效；目标侧解析时取首个 `metaId` 并计重复。
4. 硬上限：序列化 ≤ 8 MiB、`categories` ≤ 256、`assignments` ≤ 10,000（与单次导出上限同阶）、名称非空且 ≤ 64 码点且无控制字符、哈希 64 位十六进制。
5. 业务层名称校验复用 `normalizePhotoCategoryName` / `photoCategoryNameKey`；非法条目跳过并计数，不阻断整批。
6. 归属条目引用的分类索引必须小于 `categories.len()`，否则整份清单判非法。

### 3.2 VENC 分类帧

| 项 | 约定 |
|---|---|
| 帧类型 | `VENC_FRAME_TYPE_CATALOG = 4` |
| 版本 | 含分类帧 `VENC_VERSION = 4`；无分类仍为 3 |
| 位置 | 全部照片清单帧与块帧之后、尾部校验帧之前；至多一帧 |
| 内容 | 3.1 的 JSON 明文，经当前内容密钥 XChaCha20-Poly1305 加密 |
| 读取约束 | 接受 3 与 4；v3 出现分类帧判损坏；v4 缺失或重复分类帧判损坏 |
| 计数 | 尾部 `frame_count` 与 `body_bytes` 计入分类帧（沿用累计逻辑） |
| 保护 | 帧头 `len` 先校验 ≤ 8 MiB 再分配；解密后解析失败判清单非法但容器结构有效 |
| 指纹 | `photo_parse_start` 对分类帧**明文**计算 BLAKE3 返回 `catalogHash`；`photo_restore_start` 校验不一致即拒绝 |

写入规则：`categories` 非空即写分类帧。前端负责决定清单内容（全选 single 带全部定义，部分选择仅带引用分类），worker 只执行机制，不做范围判断。

### 3.3 IPC 契约

| 命令 | 变更 |
|---|---|
| `photo_export_start` | 新增可选 `catalog`（3.1 结构，`assignments` 键为 `metaId`）；结果新增可选 `warning` |
| `photo_parse_start` | 返回由数组改为 `{ previews, catalog, catalogHash, catalogWarning? }` |
| `photo_restore_start` | 新增 `expectedCatalogHash?`；结果新增 `catalog?`、`existing: Array<{ metaId, fileHash }>`、`catalogWarning?` |
| `PhotoImportItem` | 新增 `fileHash`（仅还原路径填充） |
| `photo_import_start` | 不变 |

`verthys_import_begin` 契约不变：还原宿主直接读取内存导入会话的 `committed_ids`，不经 IPC。

---

## 4. 流程

### 4.1 导出

1. 前端在 `doExport` 前构建清单：
   - 逐张取 `categoryOf(metaId)`；
   - 全选（`selectedCount === photos.length`）且格式 single：携带全部分类定义（含空分类），归属只含已归类照片；
   - 部分选择：仅携带被引用分类，索引重排；
   - 无分类数据：传 `null`，worker 写 v3。
2. 宿主校验：格式必须为 `venc-single` 或 `venc-multiple`（其他格式携带分类直接拒绝）；结构、上限、索引范围、名称字符逐项校验；失败则不启动任务。
3. worker 在 `begin` 缓存清单，预检阶段建立 `metaId → fileHash`（元数据已在预检读取）。
4. 逐张导出成功时累计 `fileHash → categoryIndex`；失败照片不进入归属。
5. 写帧：
   - `venc-single`：全部照片帧之后，`categories` 非空则写一个分类帧，再写尾部帧；
   - `venc-multiple`：每个容器在该照片块帧后写分类帧（仅该照片引用的分类，索引重排），再写尾部帧。
6. 分类帧写失败：single 毒化 job 并终止；multiple 记该文件失败；均不产出半成品。
7. 分类状态不可用：不传清单，照片照常导出，结果状态说明未包含分类。

### 4.2 预览

1. 流式扫描，逐帧认证，收集照片清单与分类帧。
2. 分类帧结构合法：返回 `catalog` 与 `catalogHash`。
3. 结构非法：返回 `catalog = null`、`catalogHash`（原始字节哈希）与 `catalogWarning`，照片预览可用。
4. 尾部计数校验与「尾部之后无字节」规则不变。

### 4.3 还原

1. `photo_restore_start` 携带 `expectedCatalogHash`；worker 在打开容器后先校验版本，再逐帧读取。
2. 照片跳过判定：`entry_key ∈ committed` 时跳过，并把 `entry_key` 与 `file_hash` 回传。
3. 宿主对每个跳过项，从内存导入会话 `committed_ids` 解析 `metaId`，写入 `existing`；解析不到计入 `unresolvedExisting`，不伪造。
4. 新入库照片写入 `imported` 并携带 `fileHash`。
5. worker 在读到分类帧时解析并保存，`done` 事件回传。
6. 前端在照片落盘与列表/缓存更新成功后，执行分类合并（4.4），一次提交。

### 4.4 合并算法

纯函数规划 + 状态层应用：

1. **分类映射**：逐条规范化并去重；目标库同名复用本地 ID；不存在则新建（`createdAt` 取清单值，非法取当前时间）；计数达 100 后剩余条目与其归属计入跳过。
2. **照片映射**：`imported + existing` 建立 `fileHash → metaId`，重复哈希取首个并计 `duplicateHashes`。
3. **归属应用**：哈希无对应照片 → `unmatched`；照片已有归属 → `conflicts`，保持原值；其余写入。
4. **最近批次**：本次有新导入则替换为该批 `metaId`；全部去重跳过则不动。
5. **上限预检**：合并后归属数 ≤ 50 万且快照序列化 ≤ 6 MiB；任一超限则整体放弃并提示，不部分写入。
6. **原子提交**：合并为一份快照，走既有保存队列一次写入；失败回滚到最近已验证快照，照片不受影响。
7. **前置条件**：分类加载状态必须为 `ready` 且模块密钥可用；`unsupported` 或 `error` 一律拒绝合并并保留重试路径（重选同一备份即可）。
8. **结果计数**：新建分类、复用分类、写入归属、冲突跳过、未匹配、重复哈希、跳过分类。

---

## 5. 失败语义

| 阶段 | 失败 | 行为 | 用户可见结果 |
|---|---|---|---|
| 导出入参 | 结构/上限/索引非法 | 任务开始前拒绝 | 明确错误，不产生文件 |
| 导出分类帧 | 写帧失败 | single：毒化并回滚；multiple：该文件失败 | 失败计数与原因 |
| 导出分类不可用 | 未加载/锁定 | 无分类帧，照片照常导出 | 结果状态说明未包含分类 |
| 预览分类 | 结构非法/版本未知 | `catalog=null` + 警告 | 提示分类不可用，仅还原照片 |
| 预览后替换 | 照片哈希或分类指纹不符 | 拒绝还原 | 「备份文件在预览后已变更」 |
| 还原认证 | 分类帧 AEAD 失败 | 整容器拒绝 | 密钥错误或文件损坏 |
| 去重解析 | `committed_ids` 缺失 | 计入未解析，不伪造 | 报告未匹配数量 |
| 合并前置 | 分类 `unsupported`/`error`/锁定 | 拒绝合并，照片保留 | 提示分类未恢复，重选备份可重试 |
| 合并上限 | 归属数或快照超限 | 整体放弃 | 明确超限提示，照片保留 |
| 合并落盘 | 新记录未写入 | 回滚分类状态 | 「照片已恢复，分类未恢复」 |
| 还原取消 | 未读到分类帧 | 不合并 | 再次还原走去重路径补齐 |

原则：照片是主数据，分类是附属元数据；分类失败不导致照片丢失或回滚，但必须显式告知。

---

## 6. 安全

1. **机密性**：分类帧与照片帧同一内容密钥、同一 AEAD；分类名不进入容器明文区、文件名、日志、审计或错误消息。
2. **完整性**：分类帧计入尾部计数；版本、帧序、唯一性严格校验；预览指纹防替换。
3. **双重校验**：宿主校验入参，worker 不信任宿主转发内容，独立复核结构与上限。
4. **内存边界**：帧头长度先验证再分配；清单解析在 8 MiB 内完成。
5. **日志纪律**：只记录数量、错误码与截断指纹；不记录分类名、文件名、完整哈希。
6. **明文边界**：original/png 不产生任何分类产物，不新增明文披露面。
7. **路径与权限**：沿用既有用户文件目标解析与系统关键目录拒绝；新增代码不扩大任意路径读写能力。

---

## 7. 性能与内存

| 场景 | 额外成本 | 上界 |
|---|---|---|
| 导出构建清单 | O(选中照片数 × 分类数) 内存查询 | 1e4 × 1e2 |
| 写/读分类帧 | 一次 JSON 序列化 + 一次 AEAD | ≤ 8 MiB |
| 合并规划 | 一次遍历 + 一次快照写 | ≤ 6 MiB 快照 |
| 普通导入 | 0 | 不增加读盘 |
| 单张照片导出峰值 | 保持「先校验后出帧」 | 2×（≤ 200 MiB，100 MiB 照片） |

不引入全库解密、不按 `metaId` 扫描记录、不在前端预取全部照片元数据。去重解析复用导入会话内存映射，不额外读盘。

---

## 8. 导出落盘链路加固

### 8.1 缺陷与处置

| 编号 | 缺陷 | 处置 |
|---|---|---|
| H1 | 每次建流都全目录扫描，多文件导出 O(n²) | 按目录节流：进程内 `HashMap<PathBuf, Instant>`，同目录 5 分钟内至多一次；条目超 1 小时清理 |
| H2 | 崩溃残留使同一文件名最长 24 小时无法重导 | `create_new` 返回 `AlreadyExists` 时删除暂存并重试一次；Windows 上活跃会话持有句柄，删除必失败，安全 |
| H3 | 单张照片峰值 3×（明文块 + 打包字节 + 切段克隆） | 去掉切段克隆，帧直接写入 4 MiB 段缓冲；打包完成后立即释放明文块，峰值降到 2× |
| H4 | 截断容器仍可被 rename 并报成功 | worker `file_end` 携带 `total_bytes`；`stream_finalize_blocking` 接收期望总长，比对不符则删除暂存并报错 |
| H5 | rename 后无父目录 fsync | 不实现，写入残余限制；不变量仍为「旧完整版或新完整版」 |
| H6 | 全局写互斥覆盖 fsync + rename | 不改；导出单槽位，影响有限 |
| H7 | 网络共享 rename 原子性不由本地保证 | 文档记录，不做探测 |
| H8 | 目标被占用/只读时错误过于笼统 | rename 失败映射为「目标文件可能被占用或只读」 |
| H9 | 64 MiB 帧缓冲 + scratch | 不采用 |

> H3 的“峰值 2×”是旧口径；照片导出数据面按 `PHOTO_EXPORT_PERFORMANCE_PLAN` 的 P0 直写执行，single 约 1× 密文帧，不引入 scratch。编码以性能方案为准。

### 8.2 H9 不采用的理由

1. scratch 若存明文照片块，违反「无明文落盘」；若存密文帧，等价于把内存缓冲手动换页，多一次写盘加一次读盘，收益接近零。
2. 峰值根因是「先整图校验后出帧」的语义，不是缓冲参数；阈值补丁不解决根因。
3. 会新增暂存生命周期、崩溃残留、磁盘满、取消时序等失败面，为一个调参常量引入子系统不成立。
4. 若将来确需把峰值降到 O(块)，正确路径是两遍流式（先校验哈希再出帧），代价是二次解密；需另行评审，不在本次范围。

### 8.3 语义保持

H3 与 H4 不改变「损坏照片跳过、其余照常导出」的既有语义，也不改变文件格式。H1、H2、H8 只影响错误恢复与错误文案。H4 使「文件已写入但内容被截断」不再可能被报告为成功。

---

## 9. 结构与职责

### 9.1 现状（物理行数，含注释与测试）

| 文件 | 行数 | 本次处置 |
|---|---:|---|
| `src/components/modules/PhotoAlbum.vue` | 1641 | 只加装配（≤ 30 行） |
| `src/composables/photo-album/usePhotoParse.ts` | 807 | 只透传结果与回调 |
| `src/composables/photo-album/usePhotoExport.ts` | 589 | 只接受清单提供者并透传 |
| `src/composables/photo-album/usePhotoImport.ts` | 459 | 只调整回调契约 |
| `src/composables/photo-album/usePhotoCategories.ts` | 500 | 新增 `applyImportOutcome`（同职责） |
| `controller/.../photo_media_controller/export.rs` | 850 | 已过预警线：仅加校验调用、转发与总长比对，不新增职责 |
| `controller/.../photo_media_controller/restore.rs` | 683 | 加结果字段与跳过项解析 |
| `verthys-worker/src/runtime/media/venc.rs` | 758 | 加帧类型与版本分支，不放业务规则 |
| `verthys-worker/src/runtime/media/export_job.rs` | 614 | 加映射、写帧、总长回报 |
| `verthys-worker/src/runtime/media/restore_job.rs` | 555 | 加分类收集与回传 |
| `controller/files/file_controller/stream.rs` | 669 | 加节流、残留回收、总长校验、错误映射 |

`export.rs` 已进入预警区，本次只做同职责编排；若后续再次触达新增职责，先拆分再改。

### 9.2 新增模块

| 文件 | 职责 | 公开面 |
|---|---|---|
| `src/lib/photo/photo_catalog.ts` | 清单结构、解析、校验、构建、合并规划（纯函数） | `parsePhotoCatalog` / `buildPhotoCatalog` / `planCatalogMerge` |
| `src/composables/photo-album/usePhotoCatalogTransfer.ts` | 导出清单提供、导入结算编排 | `buildExportCatalog` / `applyImportOutcome` |
| `verthys-worker/src/runtime/media/catalog.rs` | worker 侧清单类型与校验 | `PhotoCatalog` / `CatalogInput` |
| `controller/media/photo_media_controller/catalog.rs` | 宿主侧入参校验 | `validate_export_catalog` |

禁止落点：`PhotoAlbum.vue` 内写合并；`usePhotoParse.ts` 内写算法；`export.rs` 内写 JSON 解析；`venc.rs` 内解释分类名；`utils`/`common` 垃圾桶。

---

## 10. 文件级改动

### 10.1 前端

| 文件 | 改动 |
|---|---|
| `src/lib/photo/photo_catalog.ts` | 新增 |
| `src/lib/photo/photo_catalog.spec.ts` | 新增 |
| `src/composables/photo-album/usePhotoCatalogTransfer.ts` | 新增 |
| `src/composables/photo-album/usePhotoCatalogTransfer.spec.ts` | 新增 |
| `src/composables/photo-album/usePhotoCategories.ts` | `applyImportOutcome` |
| `src/composables/photo-album/usePhotoCategories.spec.ts` | 合并与回滚用例 |
| `src/composables/photo-album/usePhotoExport.ts` | 清单提供者、警告展示 |
| `src/composables/photo-album/usePhotoParse.ts` | 预览类型与结果透传 |
| `src/composables/photo-album/usePhotoImport.ts` | 回调契约 |
| `src/composables/photo-album/*.spec.ts` | 契约与回调更新 |
| `src/types/verthys.ts` | DTO |
| `src/lib/ipc/media.ts` | 参数与结果 |
| `src/lib/crypto/venc_unpack.ts` | 接受 v3/v4，忽略分类帧 |
| `src/lib/crypto/venc_unpack.spec.ts` / `crypto-venc.spec.ts` | v3/v4 与非法帧序 |
| `src/components/modules/PhotoAlbum.vue` | 装配 |

### 10.2 worker

| 文件 | 改动 |
|---|---|
| `runtime/media/catalog.rs` | 新增 |
| `runtime/media/venc.rs` | 帧类型、版本参数、写/读分类帧、v3/v4 规则 |
| `runtime/media/export_job.rs` | 清单映射、写帧、`total_bytes`、去克隆 |
| `runtime/media/restore_job.rs` | 分类收集、跳过项回传 |
| `runtime/protocol/payloads.rs` / `request.rs` | 字段 |
| 单测 | v3/v4、帧序、计数、截断、去重映射 |

### 10.3 宿主

| 文件 | 改动 |
|---|---|
| `controller/media/photo_media_controller/catalog.rs` | 新增 |
| `controller/media/photo_media_controller/mod.rs` | 声明与导出 |
| `export.rs` | 校验、转发、总长比对 |
| `restore.rs` | 指纹、结果、跳过项解析（读内存会话） |
| `meta.rs` | 预览返回结构 |
| `types.rs` | DTO |
| `controller/files/file_controller/stream.rs` | H1/H2/H4/H8 |
| `worker/e2e_measure/export_restore.rs` | 端到端 |

### 10.4 文档

- `docs/DATA_FLOW.md`：导出/还原时序加入分类帧与合并。
- `docs/ARCHITECTURE.md`：worker 职责补充分类帧。
- `docs/SECURITY_DESIGN.md`：分类帧加密边界与明文导出限制。
- 本文档验收后并入现行文档并删除。

---

## 11. 测试与验收

### 11.1 单元与集成

| 层 | 用例 |
|---|---|
| 纯模块 | 解析、上限、非法名称、重复名称、重复哈希、索引越界；合并：同名复用、NFKC/大小写、100 上限、空分类、冲突不覆盖、哈希未匹配、快照超限整体放弃 |
| 分类状态 | 单次提交；保存失败回滚；全部跳过不动最近；`unsupported`/`error`/锁定拒绝 |
| 导出 composable | 清单 null/异常不影响照片导出；部分选中只带引用分类；全选带全部定义 |
| 还原 composable | 结果透传；回调异常隔离；取消不合并 |
| VENC（TS/Rust） | v3 可读；v4 含分类可读；v4 缺/重分类帧损坏；分类帧超 8 MiB 拒绝；篡改认证失败；尾部计数含分类帧 |
| worker 导出 | 无分类写 v3；有分类写 v4；失败照片不入清单；single 写帧失败不产出文件；`total_bytes` 正确 |
| worker 还原 | 分类回传；指纹不符拒绝；跳过项回传 `entry_key` + `file_hash` |
| 宿主 | 入参校验；非 venc 携带分类拒绝；`committed_ids` 解析与未解析计数；总长不符拒绝落盘 |
| 落盘链路 | 同目录节流只扫一次；残留回收重试成功；截断总长拒绝；占用/只读错误文案 |

### 11.2 验收用例

1. 3 张照片分属 2 个分类，single 导出到空库还原：名称、数量、逐张归属一致。
2. 全选 single 保留空分类；部分选中不创建未引用分类。
3. v3 备份还原：照片正常，无分类，无错误。
4. 还原到有同名分类的库：不重复建类；未归类补齐；已归类保持并计冲突。
5. 名称大小写/全半角差异正确合并。
6. 目标库分类触顶：合法部分应用，超出部分计数。
7. 中途取消：无分类写入；再次还原走去重补齐分类。
8. 分类帧篡改：拒绝，提示密钥错误或损坏。
9. 合并落盘失败：照片保留，分类回滚，可重试。
10. 10,000 张全分类：额外内存 ≤ 8 MiB；导出耗时含目录节流前后对比；无第二次全量读盘。
11. 浏览器打开 v4：不崩溃，照片可预览/导入，忽略分类。
12. 分类被锁定：照片成功，分类拒绝并提示。
13. 非 venc 格式携带分类：宿主拒绝，不产生文件。
14. 导出中途强杀后立刻重导同名文件：成功（残留被回收）。
15. 人为截断容器分段：导出报失败，目标文件不出现。

### 11.3 验证命令

```powershell
cd verthys-tauri
npm test
npm run build
```

```powershell
Push-Location verthys-tauri/verthys-worker; cargo test; Pop-Location
Push-Location verthys-tauri/src-tauri; cargo test; Pop-Location
```

```powershell
powershell -ExecutionPolicy Bypass -File ci/check_docs.ps1
```

端到端按 `docs/TESTING.md` 既有入口执行；记录 100 MiB 样本导出前后的进程峰值，验证 2× 结论。

---

## 12. 发布与回滚

1. 无库结构迁移：不新增记录类型，不改分类快照版本，不改 `.verthys` 容器。
2. 备份格式：新版本读 v3/v4；无分类仍写 v3。旧版本无法读 v4，明确报「不支持的备份格式版本」。
3. 应用回滚不改变已还原的照片与分类。
4. 不提供「降级导出剥离分类」隐藏开关。

---

## 13. 残余限制

| 限制 | 说明 |
|---|---|
| v4 前向不兼容 | 有分类的备份旧版本不可读；开发阶段无旧用户，接受 |
| 单张峰值 2× | 100 MiB 照片约 200 MiB；如需更低需两遍流式，另行评审 |
| rename 后无目录 fsync | 断电后可能出现「报成功但目标仍是旧文件」；不变量仍为旧完整版或新完整版 |
| 网络共享 | SMB 上 rename 原子性不由本地保证 |
| 分类名即身份 | 源库改名后与目标库旧名不同会新建分类 |
| 单容器 1 万张 | 超大库用多份备份，按名称合并 |
| 取消丢分类帧 | 分类帧在尾部；取消后重选同一备份可补齐 |
| 浏览器忽略分类 | 浏览器模式不启用分类 |
| 冲突不覆盖 | 已有归属保持，需人工调整 |

---

## 14. 实施顺序

1. worker：`catalog.rs`、VENC v4、导出/还原 job、协议字段、`total_bytes`、去克隆。
2. 宿主：`catalog.rs` 校验、预览结构、还原结果与跳过解析、`stream.rs` H1/H2/H4/H8。
3. 前端：纯模块与测试、`applyImportOutcome`、转移 composable、接线、`PhotoAlbum.vue` 装配。
4. 门禁：单元、worker、宿主、e2e、10,000 张与 100 MiB 样本测量。
5. 文档：更新三份现行文档，删除本文。

---

## 15. 完成判据

- 11.2 全部用例通过，含空库往返、v3 兼容、冲突、取消、篡改、截断、残留回收。
- 导出与还原的额外内存与耗时在 7 章上界内，并有实测记录。
- 分类名未出现在任何容器明文区、日志与错误消息中。
- `PhotoAlbum.vue` 新增装配不超过 30 行，合并算法不在 UI 与 I/O 层。
- 构建、测试、文档门禁通过。
