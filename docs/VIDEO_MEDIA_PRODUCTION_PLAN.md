# 拾光视频能力生产执行方案

> 状态：评审中（编码前冻结稿）
> Last updated: 2026-12-01
> 维护人：K1Super
> 适用范围：拾光模块视频导入、存储、播放、导出、VENC 备份与还原、删除与空间治理
> 不变边界：C core、容器磁盘格式、C ABI、模块模型均不修改
>
> 本文是一次性执行方案。验收完成后，长期约束并入 `ARCHITECTURE.md`、`DATA_FLOW.md`、`SECURITY_DESIGN.md`、`TESTING.md`、`MIGRATION.md`，本文按文档治理规则删除。

---

## 0. 评审结论

### 0.1 结论

方向可行。现有容器分片、模块 AEAD、导入单写者、块台账、临时文件直写与原子替换可以直接复用；视频不是新的安全域，而是同一媒体库中的另一种媒体。

真正需要新建的只有三件事：

1. 视频媒体索引布局：解决 2048 个分块无法放入单条 meta 的问题。
2. 随机访问播放数据面：解决现有“整文件读入 Blob”无法承载 GB 级视频的问题。
3. VENC 媒体备份格式：解决现有 2 GiB 容器、64 MiB 单帧、100 MiB 单文件上限与视频不兼容的问题。

### 0.2 “一步到位”的定义

本方案在编码前一次冻结以下契约，后续不再引入临时格式或补丁式旁路：

- 媒体元数据字段与兼容规则；
- 媒体索引记录的形态、命名、写入与解析；
- 视频分块参数、哈希与域标识；
- 播放协议、Range 语义、令牌与会话生命周期；
- VENC 媒体版本格式、上限与还原语义；
- 预算常量、共享内存段尺寸与生成器校验；
- 文件职责拆分与结构门禁。

### 0.3 评审覆盖

| 维度 | 结论 |
|---|---|
| 架构 | 单容器、单模块、单 meta；C core 与容器格式零改动；播放为唯一新增数据面 |
| 存储 | 单条媒体索引记录解决 meta 上限；复用块集与台账；VENC 媒体版本解决备份上限 |
| 安全 | 无明文落盘；令牌会话；Range 白名单；明文缓存与锁定为上线硬门禁 |
| 性能 | 有界批次；64 MiB 暂存预算；播放与导出互不饿死；基准阈值明确 |
| 结构 | 先拆后加；超载文件清单与目标结构明确；公开面与行为基线要求明确 |
| 发布 | 版本单源；SemVer minor；文档、CHANGELOG、构建与签名门禁完整 |

### 0.4 评审修订记录（R1）

| 编号 | 评审发现 | 处置 |
|---|---|---|
| R1-1 | 导出有界推进缺协议与宿主状态机 | 已补 §7.5 的 `file_progress` 字段、worker 游标状态机、宿主 run loop、超时/取消与验收用例 |
| R1-2 | 快速预览未标注“未校验” | 已补 `deep_checked`/`integrity` 返回语义、UI 明示与深度校验动作 |
| R1-3 | 暂存 64 MiB 余量不精确 | 已冻结 `STAGED_MAX_BYTES = 64 MiB + 64 KiB`、视频 8 块/照片 16 块与 8/9 边界测试 |
| R1-4 | 预览缺取消/进度/超时 | 已改为 inspect job + `next` 有界推进 + `photo_parse_cancel` |
| R1-5 | 删除可能阻塞播放 | 已补媒体维护闸门：删除/压缩/轮换前暂停并关闭播放会话 |
| R1-6 | P0-S 拆分缺提交边界 | 已补 S1–S7 独立提交与逐项门禁 |
| 待决 | P0-V 三项证据 | 保留为编码前硬门禁；非 Range 行为已冻结，HEVC/HDR 增加实际播放矩阵 |

### 0.5 硬约束

- 不新增视频模块，不改 `VerthysModuleId`，不做二次解锁。
- 不新增视频 meta 记录类型，不建独立视频库。
- 不发明视频专属备份格式。
- 不引入 ffmpeg，不做转码。
- 不使用明文临时文件承载播放数据。
- 不自动按类型拆分备份产物。
- 不做自动压缩、不做内容级去重。
- 不把新职责堆进已达超载阈值的文件。

---

## 1. 范围

### 1.1 目标

1. 照片与视频可在同一次导入中选择、同批入库、同库管理。
2. 视频在网格中显示封面、时长、大小，可参与分类、最近、未分类、全选、删除。
3. 视频可在应用内播放、暂停、拖动进度、调节音量、全屏、倍速。
4. 视频可导出解密后的原始文件，可进入统一 VENC 备份并完整还原。
5. 删除视频后块台账、孤儿回收、存储统计、压缩存储语义正确。
6. 模块锁定、窗口失焦、会话结束、取消、崩溃等失败路径有明确且安全的语义。
7. 照片现有行为零回归。

### 1.2 非目标

- 视频剪辑、截帧、转码、字幕、画中画。
- 手机、MTP、移动端或跨设备传输。
- 在线流媒体或网络源导入。
- 视频内容级去重。
- 断点续传（v1 不做，P2 再评估）。
- 旧版本应用读取新备份（新版本读取旧备份保留）。
- 浏览器开发模式的视频导入/播放；仅保证 Tauri 桌面运行。

### 1.3 用户可见行为

- 照片与视频共用“全部”视图；类型筛选提供“全部 / 照片 / 视频”。
- “最近”取本批最小 metaId，混合导入时照片与视频同时进入。
- “未分类”包含新导入且未归类的视频；归类后从“未分类”“最近”消失。
- 视频卡片时长角标与照片动图角标同族几何，不引入新视觉语言。
- 视频查看器使用项目自定义控件，不使用浏览器原生控件；无阴影、无渐变、无发光。
- 导入/导出/解析/还原中面向混合媒体的计数统一为“项目”，不再写“照片”；
  分类、最近、未分类名称不变。

---

## 2. 冻结决策

| 编号 | 决策项 | 最终选择 | 依据 |
|---|---|---|---|
| D1 | 物理容器与加密模块 | 同一 `.verthys`、同一照片模块 | 视频不是独立安全域；单次解锁、单份备份、单套台账与轮换 |
| D2 | 记录模型 | 同一 `TYPE_PHOTO_META` + `mediaKind` | 列表、分类、删除、导出、备份零分裂 |
| D3 | 展示入口 | 统一画廊 + 类型筛选 | 独立画廊是 UI 成本，不是架构收益 |
| D4 | 备份格式 | VENC 媒体版本统一 | 备份必须完整；独立格式会带来两套还原与测试 |
| D5 | 备份产物粒度 | 单文件、每项一个、原图三种都保留；允许混合；不自动拆分 | 尊重用户显式选择，避免凭空多出文件 |
| D6 | 单视频上限 | 16 GiB；照片 100 MiB 不变 | 覆盖 4K 手机/运动相机主流片段；2048 个 8 MiB 块，索引与备份可控 |
| D7 | 编码准入 | 严格解码探测后准入 | 保证“入库即可播”；不可播格式在导入阶段拒绝 |
| D8 | 计数语义 | 分类、最近、未分类共享并合并计数 | 一个媒体库；“全部”合并，类型筛选下按该类型呈现 |
| D9 | 全选语义 | “全部”含两类，全选按当前筛选 | 语义一致，不隐藏选择范围 |
| D10 | 取消与续传 | v1 取消即丢弃当前文件；大文件取消二次确认；P2 再评估续传 | 避免部分状态成为第二权威；分块键已确定性，后续可加进度侧车 |
| D11 | 备份封面 | 仅 400px 封面 | 备份体积最小；1280px 预览还原后不重建 |
| D12 | 播放器范围 | 基础播放 + 倍速；不做画中画、截帧、编辑、字幕 | 覆盖高频需求，不把播放器做成编辑器 |
| D13 | 混合导入 | 允许 | 用户拖一个文件夹即可，worker 按文件分派 |

### 2.1 编码准入矩阵（D7 展开）

| 容器/编码 | 准入 | 说明 |
|---|---|---|
| MP4 / MOV / M4V，H.264 + AAC | 必过 | 系统与 WebView2 基线能力 |
| MP4 / MOV，HEVC（Main/Main10） | 本机实际解码通过才准入 | 记录编码；还原到缺少解码器的机器时保留数据并标记不可播 |
| MP4 / MOV，HDR / 杜比视界 | 实际播放色彩正确才准入 | 不能正确播放的拒绝，不做带病入库 |
| WebM，VP8/VP9 + Opus | 仅当 P0 同时验证 MF 抽帧与 WebView2 播放后准入 | 任一不成立则在 v1 拒绝 |
| MKV / AVI / TS / WMV / FLV | 拒绝 | 提示先转封装为 MP4；清藏仅适合不超过 2 GiB 的任意文件 |
| 音频轨不可解码 | 拒绝 | 避免“有画面无声音”的半可用状态 |

### 2.2 不选方案与原因

| 方案 | 不选原因 |
|---|---|
| 新增视频模块/独立容器 | 需改 C 层模块、keyring、启停与轮换；用户二次解锁；分类/备份分裂 |
| 新视频 meta 类型 | 列表枚举、分类、全选、删除、备份全部变成两套 |
| 视频专属备份格式 | 两套格式、两套还原、两套测试；分类跨格式合并复杂 |
| 明文临时文件播放 | 违反无明文落盘边界，崩溃残留不可接受 |
| MSE + 实时转封装 | 需要 fMP4 重封装/转码引擎，复杂度与失败面远超收益 |
| 内置 ffmpeg | 安装包体积、许可证、跨机器兼容与维护成本显著上升 |

---

## 3. 总体架构

```text
Vue（拾光）
  ├─ 导入：文件选择 → photo_import_start（混合媒体）
  ├─ 网格：photo_meta_get（400px 封面 + 时长）
  ├─ 查看：<video src="http://verthys-media.localhost/<token>">
  │         → Tauri 自定义协议（Range）
  │         → video_media_controller
  │         → worker video_stream_job（缓存索引、按范围解密）
  │         → 共享内存明文窗口 → 206 Partial Content
  ├─ 导出：photo_export_start（original / venc-single / venc-multiple）
  └─ 备份：photo_parse_start → photo_restore_start（VENC v5）
```

职责边界：

| 层 | 负责 | 不负责 |
|---|---|---|
| Vue | 选择、渲染、播放器交互、进度展示 | 不接触密钥、不解密文件字节 |
| 宿主 controller | 命令编排、路径授权、会话、令牌、Range 解析、临时文件与原子替换 | 不做媒体解码、不做块加解密 |
| worker | 读盘、探测、封面、分块、封装、范围解密、VENC 打包/解析 | 不决定最终路径、不直接写最终文件 |
| C core | 容器事务、分片 AEAD、记录 AEAD、扫描 | 不感知媒体类型 |

---

## 4. 数据模型与格式

### 4.1 媒体元数据（同一 `TYPE_PHOTO_META`）

新增字段均为可选，旧记录缺省按图片处理：

| 字段 | 类型 | 含义 |
|---|---|---|
| `mediaKind` | `"image"` / `"video"` | 媒体类型 |
| `durationMs` | u64 | 视频时长；图片为 0 |
| `width` / `height` | u32 | 显示尺寸（已按旋转元数据矫正） |
| `codec` | string | 视频编码标识（如 `avc1` / `hvc1`），≤ 32 字节 |
| `chunkSize` | u64 | 该媒体的存储分块大小；图片缺省 4 MiB |
| `chunkSetId` | u64 | 视频媒体索引记录 ID；图片可沿用既有值 |
| `chunkCount` | u32 | 分块总数 |
| `chunkIds` | u64[] | 仍用于图片；视频为空 |

约束：

- 视频 `chunkIds` 必须为空，`chunkSetId` 必须非零，`chunkCount` 与索引项数一致。
- 图片继续走既有内联/`chunkIds`/`chunkSetId` 布局，不改语义。
- `PhotoMetaIn` 不启用 `deny_unknown_fields`，新增字段对旧记录无影响。
- `meta_record` 仍保持小体积；视频的逐块引用与哈希不进入 meta。

### 4.2 媒体索引记录（复用块集）

视频逐块引用与哈希放入**一条**媒体索引记录，复用现有 `TYPE_PHOTO_CHUNK_SET` 与 `chunkset` 内容种类：

```json
{
  "ids": [101, 102, 103],
  "hashes": ["<sealed chunk blake3>", "..."]
}
```

落盘与寻址：

- 记录名：`cset_<chunk_key>`；
  `chunk_key = SHA256("cset|" + entry_key)`，64 位小写十六进制。
- 封装：`module_keys::seal_photo_record(worker, "chunkset", payload)`；
  与既有块集同种类标签，读取侧无需新种类。
- 写入：视频收尾分两阶段：
  1. `index` 阶段：worker 校验数据块数/哈希，封装索引并放入暂存区，返回暂存引用；
  2. 宿主经 `append_chunks` 以 `TYPE_PHOTO_CHUNK_SET` 上传索引，获得记录 ID；
  3. `finish` 阶段：宿主把索引 ID 回传 worker，worker 封装 meta 并写入 `chunkSetId`。
- 寻址：meta 存 `chunkSetId`，复用既有 `source::resolve_chunk_refs` 的 ID 路径；
  读取时校验 rtype 为块集并按 `chunkset` 解封。
- 删除：台账按 owner 展开索引记录与数据块；`photo_meta_children` 继续使用 `chunkSetId`。

为什么不用其它形态：

| 形态 | 问题 |
|---|---|
| 把 2048 个块引用放 meta | meta 密文 b64 上限约 65 KiB，直接越界，且每次网格元数据读取都被放大 |
| 多个 8 KiB 块集 + `chunkSetIds[]` | 需要多记录写入、列表维护与更多台账项；单条索引已足够 |
| 新增独立媒体索引记录类型 | 需扩展记录类型、删除、还原、导出多处；复用块集已达到同一语义 |
| meta 存索引记录名 | 同名记录可能来自重复还原/重复导入，名称解析存在歧义；ID 是唯一权威 |
| meta 存记录 ID 但不加 index 阶段 | worker 无法在 meta 封装前知道宿主分配的 ID；因此需要 index → finish 两阶段 |

上限：

- `MAX_MEDIA_CHUNKS = 100_000`（与既有读取上限一致）。
- `MEDIA_INDEX_PLAIN_MAX = 8 MiB`；16 GiB 视频按 8 MiB 分块为 2048 项，
  索引明文约 164 KiB，密文与 base64 均在单次 IPC 载荷内。
- 索引项数、哈希项数、meta 声明数三者必须一致；任一不符按损坏拒绝。

### 4.3 视频分块与哈希

| 项 | 值 |
|---|---|
| 视频分块 | 8 MiB（`PB_VIDEO_CHUNK_SIZE_BYTES`） |
| 单视频上限 | 16 GiB（`PB_VIDEO_MAX_BYTES`） |
| 单视频最大块数 | 2048（`PB_VIDEO_MAX_CHUNKS`） |
| 分片域标识 | `SHA256("verthys/v4/file-uuid/video" || entry_key)[:16]` |
| 分块键 | `SHA256("chunk|" + entry_key + "|" + seq)` |
| 内容哈希 | 单遍 BLAKE3，收尾时校验大小与 mtime 未变 |
| 块哈希 | 对封装后的密文计算 BLAKE3，写入媒体索引记录 |

设计要点：

- 视频不预哈希。单遍读盘同时完成 BLAKE3、分块封装与暂存，避免 16 GiB 读两遍。
- worker 增加 `seal_media_chunk(domain_id, seq, total, plain)` 薄封装，
  以域标识而非文件哈希封装视频块；不复用照片预哈希路径，也不改变照片调用点。
- 分片域标识由 `entry_key` 派生，重试稳定；不依赖内容哈希，因此无需预读。
- 导入前后对源文件 stat（大小 + mtime）各一次；变化即拒绝收尾，防止读到撕裂文件。
- 分块键与照片同构，续传/重试的幂等语义一致。
- 不做内容级去重；同内容不同路径分别入库，与照片一致。

### 4.4 封面与预览

- 导入时用 Media Foundation 解码一帧（10% / 25% / 50% 三帧采样，选非黑帧）。
- 400px JPEG 内联在 meta 的 `thumbB64`，供网格；预算沿用 `PB_PHOTO_THUMB_MAX_CHARS`。
- 1280px JPEG 作为派生 `preview` 记录随导入同批写入；还原后不重建，
  查看器回退使用 400px 封面。备份只携带 400px 封面（D11）。
- 抽帧必须按容器旋转元数据矫正；封面重新编码为 JPEG，不携带原始元数据。
- 400px 封面按 `PB_PHOTO_THUMB_MAX_CHARS` 预算自适应质量（70→50→40）；
  仍超预算则拒绝该文件，不把超限封面塞进 meta。
- 1280px 预览按 2 MiB 上限编码；超限降质量，不写超限记录。
- 探测/抽帧失败按编码准入拒绝；不允许“无封面也可入库”的隐性降级。

### 4.5 VENC 媒体版本

新增 VENC 媒体版本（`VENC_VERSION_MEDIA`），与旧版本并存读取：

| 项 | 旧版本（当前 v3/v4） | 媒体版本 |
|---|---|---|
| 清单字段 | 7 个固定字段 | 增加 `mediaKind`、`durationMs`、`width`、`height`、`codec`、`chunkSize` |
| 单帧上限 | 64 MiB | 16 MiB（8 MiB 视频块 + 余量） |
| 容器上限 | 2 GiB | 256 GiB |
| 帧数上限 | 100,000 | 1,048,576 |
| 单文件上限 | 100 MiB | 视频 16 GiB；图片 100 MiB |
| 分类帧 | v4 支持 | 支持，语义不变 |
| 尾部帧 | 计数 + 体量 | 不变 |
| 旧应用读取 | — | 明确拒绝并提示升级 |

规则：

- 新写出的备份统一使用媒体版本；旧 v3/v4 继续可读。
- 媒体版本清单使用独立结构并启用 `deny_unknown_fields`，避免 v3/v4 未知字段被误接受。
- 单帧负载上限、容器上限、帧数上限按版本分支，不共用可变全局。
- 视频 `chunkSize` 必须与 `chunkCount`、`size` 自洽：前 `n-1` 块为 `chunkSize`，末块为余数；
  图片允许 `chunkSize = 0`（历史分块长度不统一），还原时按帧长度逐块校验。
- 分类帧仍至多一帧，位于所有项目之后、尾部帧之前。
- 旧版本应用遇到媒体版本返回“备份版本高于当前应用”，不得尝试部分解析。

### 4.6 预算常量与共享内存

新增常量进入 `constants/photo_budget.schema.json` 并由生成器产出，
禁止在 Rust/TS 手写第二份数值：

| 常量 | 值 | 用途 |
|---|---|---|
| `video_chunk_size` | 8,388,608 | 视频分块 |
| `video_max_bytes` | 17,179,869,184 | 单视频上限 |
| `video_max_chunks` | 2,048 | 单视频块数 |
| `video_range_max_bytes` | 8,388,608 | 单次播放 Range 响应上限 |
| `media_index_plain_max` | 8,388,608 | 媒体索引明文上限 |
| `video_preview_jpeg_max` | 2,097,152 | 1280px 预览上限 |
| `venc_media_max_container_bytes` | 274,877,906,944 | 媒体版本容器上限 |
| `venc_media_max_frame_bytes` | 16,777,216 | 媒体版本单帧上限 |
| `venc_media_max_frames` | 1,048,576 | 媒体版本帧数上限 |
| `venc_media_max_items` | 10,000 | 单次备份项目上限 |
| `venc_media_max_item_bytes` | 17,179,869,184 | 视频单项上限 |

共享内存：

- 新增 `VIDEO_READ_SHM_SIZE = 头部 64 + 8 MiB 明文 + 认证块 32`。
- 暂存预算：worker 保持 16 块 / 64 MiB 上限；宿主视频批次 8 块、
  照片批次 16 块；视频暂存单块明文 8 MiB 必须落在同一 64 MiB 预算内。
- `read_shm_blob` 的尺寸校验改为显式期望尺寸，照片传照片段、视频传视频段；
  禁止复用 4 MiB 照片段承载 8 MiB 视频块。
- 生成器新增不变式：`video_chunk_size <= chunk_plain_max`、
  `video_max_chunks == video_max_bytes / video_chunk_size`、
  `video_range_max_bytes <= video_chunk_size`、
  `chunk_record_b64_max` 的照片口径不被视频改写。

---

## 5. 导入链路

### 5.1 流程

```text
Vue 选择文件
  → photo_import_start（路径 + 进度 Channel）
  → 宿主：建立会话、批量路径授权、预检空间、启动 job
  → worker photo_import_job_begin
  → worker next：
       图片：沿用现有预哈希/缩略图/分块
       视频：探测 → 封面 → 单遍分块/BLAKE3 → 暂存
  → 宿主批量上传块（32 块/IPC，台账 owner=0）
  → 文件结束：worker 校验哈希/大小 → index 阶段封装媒体索引并暂存
  → 宿主上传媒体索引（TYPE_PHOTO_CHUNK_SET），获得 chunkSetId
  → worker finish 阶段封装 meta（写入 chunkSetId）
  → 宿主写 meta；chunk_ids 携带索引记录 ID，台账完成归属
  → import_end → 孤儿块 GC
```

### 5.2 视频文件打开

`open_video_file` 顺序：

1. stat：为空、非普通文件、超过 16 GiB 拒绝。
2. 内容嗅探：MP4/MOV 家族按 ISO BMFF 顶层 box（`ftyp`/`styp`/`moov`/`mdat`/`moof`/`sidx`，跳过前置 `free`/`skip`/`wide`/`uuid`），WebM 按 EBML；不信任扩展名（扩展名仅决定嗅探失败时的视频语义错误，防止落入照片链路）。
3. Media Foundation 探测：时长、宽高、旋转、视频编码、音频编码、HDR 标记。
4. 封面：10%/25%/50% 采样，输出 400px 与 1280px JPEG。
5. `entry_key`：沿用 `SHA256("file|" + name + "|" + size + "|" + mtime_ms)`。
6. 视频域标识、块总数、单遍哈希器初始化。
7. 打开文件句柄，读取游标归零。

探测/抽帧在预取线程执行，主循环等待带上限；超时、COM 失败、解码失败均按
`unsupported-codec` / `probe-failed` 跳过该文件，不阻塞整批。

### 5.3 进度、取消与失败

- `MediaNextPayload` 增加 `processed_bytes` 与 `total_bytes`；宿主进度 DTO 增加
  `bytesDone` / `bytesTotal` / `mediaKind`。视频按字节推进，避免 16 GiB 单文件长时间停在 0%。
- 取消在每个 8 MiB 块边界检查；当前文件丢弃，已上传块由台账回收。
- 大文件取消（已处理超过 1 GiB）前端二次确认，明确“当前文件将重新导入”。
- 失败分类：`file-too-large`、`unsupported-codec`、`probe-failed`、`read-failed`、
  `storage-full`、`server-rejected`。不把不可解码伪装成成功。
- 崩溃窗口：meta 未提交则块与索引均为孤儿，GC 回收；meta 已提交则完整。
- v1 不做单文件断点续传；分块键与记录名已确定性，P2 可在不改容器格式的前提下加进度侧车。

### 5.4 媒体索引写入顺序

0. 宿主先 flush 当前文件的全部数据块批次，确保暂存区为空。
1. worker `index` 阶段返回 `chunk_set: { chunk_key, chunk_hash }`，不返回 meta。
2. 宿主以 `TYPE_PHOTO_CHUNK_SET` 上传索引，得到 `index_chunk_id`，台账 owner=0。
3. 宿主调用 `finish`，携带数据块 ID 与 `chunk_set_id = index_chunk_id`；
   worker 封装 meta 并把 `chunkSetId` 写入 meta。
4. 宿主把 `index_chunk_id` 加入本文件的领属列表，再写 meta。
5. 写者把 meta 与索引一同归属到 meta 记录 ID；索引写入失败则整个文件失败。
6. meta 中只出现索引记录 ID，不出现索引名称。

该顺序保证：

- 不会出现 meta 引用了不存在的索引；
- 索引写入后 meta 失败时，索引成为有界孤儿，下次 GC 清理；
- 删除、孤儿回收、续传幂等全部复用现有块台账语义。

幂等要求：

- `index` 在 job 内只生成一次；宿主超时重试时返回同一暂存引用，不重复暂存；
- `finish` 使用宿主回传的 `chunk_set_id` 封装 meta；同一 job 重试返回同一 meta；
- 索引已被宿主提交后 worker 崩溃，meta 未写：索引为孤儿，GC 清理，文件重导。

### 5.5 暂存预算与批次

现有 worker 暂存区是 16 块 / 约 64 MiB（照片 4 MiB × 16 或清藏同口径）。视频 8 MiB
块不能沿用“满 16 块再提交”的策略，否则第 9 块即触发暂存上限。

冻结常量：

```text
STAGED_MAX_CHUNKS          = 16
STAGED_CHUNK_PLAINTEXT     = 8 MiB
STAGED_MAX_BYTES           = 64 MiB + 64 KiB = 67,174,400
视频宿主提交批次            = 8 块/批
照片宿主提交批次            = 16 块/批
```

预算校验：

- 8 块 8 MiB 视频密文（每块含分片头/nonce/tag，约 74 B）：
  `8 × (8,388,608 + 74) = 67,109,456 ≤ 67,174,400`，通过；
- 16 块 4 MiB 照片密文：`16 × (4,194,304 + 74) = 67,110,048 ≤ 67,174,400`，通过；
- 第 9 块 8 MiB 视频或第 17 块照片必须由暂存上限显式拒绝，不允许静默截断。

其它规则：

- 引入 `media_chunk_buffer_limit(mediaKind)`：视频 8、照片/清藏 16；
- 批次提交成功后 worker 立即释放暂存；失败保留供逐条重试，TTL 维持 120 秒；
- 该规则同时约束导入与还原；测试覆盖第 8/9 块、第 16/17 块边界与字节上限断言。

### 5.6 空间预检

导入前对容器卷执行：

```text
可用空间 >= 选中文件总大小 × 1.02 + 512 MiB
```

不足但 `可用 + 可回收 >= 需求` 时，拒绝开始并提示先在设置中压缩存储；
不自动压缩、不静默降级。

---

## 6. 播放链路

### 6.1 会话与 URL

- 前端调用 `video_stream_open(meta_id)`；宿主校验模块已解锁、meta 为视频，
  返回 `{ token, url, size, mime, durationMs, width, height }`。
- URL 形如 `http://verthys-media.localhost/<token>`；URL 不含 metaId、路径或文件名。
- token 为 32 字节随机值（base64url），绑定 `metaId + 会话代际`；
  查看器打开期间有效，每次 Range 刷新活跃时间；查看器关闭、模块锁定、
  窗口销毁、worker 会话失效时立即吊销；后台空闲 30 分钟兜底回收。
- 并发播放会话上限 2；worker 视频流 job 上限 2；单会话并发 Range 请求排队，
  不并发解密同一块。

### 6.2 Range 语义

| 请求 | 响应 |
|---|---|
| `bytes=a-b` | 206；`start=a`，`end=min(b, a+8 MiB-1, size-1)` |
| `bytes=a-` | 206；从 a 起最多 8 MiB |
| `bytes=-n` | 206；末尾最多 n 字节（用于 moov 在尾部的 MP4） |
| 越界/倒置/多区间 | 416；`Content-Range: bytes */size` |
| HEAD | 返回头部，无正文 |
| 非 GET/HEAD | 405 |

响应头：

```text
Accept-Ranges: bytes
Cache-Control: no-store
Content-Type: <meta.mime>
Content-Length: <实际窗口长度>
Content-Range: bytes start-end/size
X-Content-Type-Options: nosniff
```

无 `Range` 的 GET 行为冻结如下：

- 自定义协议**只服务 Range**；无 Range 的 GET 返回 `416` 与
  `Content-Range: bytes */size`，禁止“声明总长但只返回首段”的伪 200；
- 若 P0 证明 WebView2 媒体栈需要无 Range 首请求，`video_stream_open`
  直接返回回环 HTTP 地址（`transport="loopback"`），由回环服务按标准
  200/206 处理；自定义协议不降级为伪 200；
- `video_stream_open` 返回 `transport: "range" | "loopback"`，前端不感知
  差异，只使用返回的 URL；
- 回环服务仅绑定 127.0.0.1、随机端口、同一 token、`no-store`、无 CORS。

### 6.3 worker 流式读取

- `video_stream_job_begin`：读取 meta、解析媒体索引、缓存块 ID 列表与 `chunkSize`；
  不加载任何密文块。
- `video_stream_job_read(offset, len)`：
  计算首末块，逐块 `ChunkOpen`，校验块序号/总数，拼出请求区间；
  最多 8 MiB 响应；缓存最近一块解密结果，顺序播放不重复解密。
- 不计算整文件哈希；块 AEAD 已提供逐块完整性。
- 明文只写入本次响应的共享内存与宿主响应体，不落盘、不写日志。
- 取消/结束时擦除共享内存、释放 job；模块锁定由宿主立即吊销 token 并取消 job。

### 6.4 明文缓存门禁

P0 必须实测：播放 30 秒后扫描 WebView2 用户数据目录、临时目录与应用缓存，
确认无视频明文/帧签名残留。

- 若 `Cache-Control: no-store` 已阻止磁盘缓存：通过。
- 若发现明文落盘且无法通过响应头或 WebView2 启动参数消除：
  暂停播放能力，重新评审 MSE 或原生渲染；不得带病上线。
- 不使用明文临时文件作为兜底。

### 6.5 前端播放器

- `<video>` 关闭原生控件，使用项目自定义控件：播放/暂停、进度、时间、音量/静音、
  全屏、倍速（0.5/1/1.5/2）。
- 打开时先显示 1280px 预览（无则 400px 封面）与统一加载环；首帧就绪后切换。
- 打开前做一次轻量编码可用性检查（按 `codec` 缓存 MF 解码器探测结果）；
  还原到缺少解码器的机器时返回 `codec-unavailable-on-restore`，保留封面与数据。
- 封面读取走 `photo_read_job_begin(mode=preview)`；该入口对视频不得套用
  100 MiB 照片上限，只校验媒体上限并返回已存预览或内联封面。
- 键盘：空格播放/暂停，左右 5 秒，上下音量，Esc 退出，F 全屏。
- 失焦模糊与照片查看器一致；隐私模式开启时与失焦同语义（模糊并停播）。
- 模块锁定立即停播并关闭；错误态用状态红文字直陈，不加底色、不加图标；
  不显示内部路径或堆栈。
- 按钮复用星野键族/ActionButton，禁用与处理中光标明确区分；
  不新增阴影、渐变、发光或占位文案。

---

## 7. 导出链路

### 7.1 原图导出

- 复用“宿主创建同级临时文件 + worker 一次性授权直写 + 宿主原子 rename”。
- 逐块解密、写盘、增量 BLAKE3；结束时与 meta 哈希、字节数比对。
- 视频去 100 MiB 照片门槛；使用 `PB_VIDEO_MAX_BYTES`。
- 照片上限、视频上限、索引上限分别按 `mediaKind` 分支；禁止用一个最大值放行所有媒体。
- 目标卷为 FAT32 且文件超过 4 GiB-1 时提前拒绝并提示改用 NTFS/exFAT。
- 失败、取消、worker 崩溃均删除临时文件；最终目标不存在或保持旧版本。

### 7.2 VENC 多文件

- 每项一个媒体版本容器；逐块加密为帧、直写临时文件、收尾写分类帧与尾部帧。
- 失败只影响该文件；`file_end(total_bytes)` 供宿主核对。
- 内存与文件大小无关，保持 O(单块)。

### 7.3 VENC 单文件

- 单容器逐项写入；每项开始前记录容器偏移与 `VencWriter` 状态检查点。
- 项内任一块失败或哈希不符：截断到检查点、恢复 writer 状态、记该失败，继续下一项。
- 成功项继续追加；全部完成后写分类帧与尾部帧。
- 该机制取代“为单项在内存中保留完整密文帧”的旧策略；
  16 GiB 视频不再需要 16 GiB 内存，也不需要两遍解密。
- 截断失败视为任务级致命错误：删除临时文件，不产出半成品。
- 开始前按选中项总大小估算容器体量；超过 256 GiB 或 10,000 项时拒绝单文件模式，
  提示改用多文件，不允许写到上限才发现失败。

### 7.4 名称、进度与审计

- 名称净化、去重、扩展名保持现有 `export_naming` 语义。
- 进度沿用 `PhotoExportProgress`，增加可选字节字段；视频按字节推进。
- 审计只记录成功/失败/取消与计数，不记录文件名、路径、令牌。

### 7.5 有界推进（播放不被导出饿死）

导出、备份、还原、导入的 `next` 都必须是**有界工作**：

- 单次 `next` 最多处理 64 MiB 或 250 ms（以先到者为准），返回进度后让出；
- 单文件游标、哈希器、VencWriter/Target 状态跨调用保留；
- 禁止在单次 `next` 中处理完整 16 GiB 文件；
- 视频播放的 Range 请求因此可在导出期间穿插执行，不出现分钟级阻塞。

#### 7.5.1 worker 导出状态机

`export_job` 保留 job 级状态，单文件状态跨多个 `next` 持久：

| 状态 | 内容 | 允许迁移 |
|---|---|---|
| `AwaitingTarget` | 已发 `file_begin`，等待宿主回传暂存 | `WritingFile` / `Skipped` |
| `WritingFile` | `file_index`、`cursor_seq`、`processed_bytes`、`hasher`、`writer_state`、`target`、格式 | `WritingFile` / `Finishing` / `RollingBack` |
| `Finishing` | 写分类帧、尾部帧、sync、close | `Idle` / `Fatal` |
| `RollingBack` | venc-single 项失败，截断到检查点并恢复 writer | `Idle` / `Fatal` |
| `Fatal` | 任务级失败，删除暂存 | 终态 |

`next` 处理预算：

```text
max_bytes = 64 MiB
max_time  = 250 ms
达到任一上限即返回 file_progress，不结束 job。
```

`file_progress` 事件字段（`MediaExportPayload`）：

```text
status           = "file_progress"
file_index       = u32
file_name        = string
processed_bytes  = u64   // 当前文件已处理字节
total_bytes      = u64   // 当前文件总字节（来自 meta）
file_ok          = bool  // 仅 file_end 使用
reason           = string? // 失败原因码，仅失败时携带
```

- `file_begin` 仍由 worker 发出，宿主回传 target；
- `file_progress` 只更新进度，不重建 target、不重命名；
- `file_end` 必须携带 `total_bytes`，宿主校验后才 rename；
- venc-single 在项开始时记录 `(target.position, writer.checkpoint())`；
  任一块失败进入 `RollingBack`，截断并继续下一项；截断失败进入 `Fatal`；
- 原图/多文件失败删除当前暂存，继续下一文件；
- 取消标志在 64 MiB/250 ms 边界检查；`photo_export_cancel` 不等待整文件结束。

#### 7.5.2 宿主 run loop 契约

宿主 `export.rs` 必须按事件驱动：

| 事件 | 宿主动作 |
|---|---|
| `file_begin` | 创建暂存、FileId、一次性写授权、登记活跃目标 |
| `file_progress` | 更新 `PhotoExportProgress.bytesDone/bytesTotal`；不触碰目标。single 模式按“已完成项大小 + 当前项 processed_bytes”计算，失败项不回退进度 |
| `file_end` | 校验 `total_bytes`/FileId、sync/close、`WRITE_MUTEX` 内 rename |
| `photo` | 记录该项目的成功/失败计数 |
| `done` | 汇总结果、审计、清理 job |
| 失败/取消/超时 | 结束 worker job、删除尚未 rename 的暂存、报告取消 |

`WorkerReply` / `PhotoExportPayload` 增加 `processed_bytes`、`total_bytes`；
`PhotoExportProgress` 增加可选 `bytesDone`、`bytesTotal`。

超时：

- 单次 `next` 超时 60 秒；超时后取消 job、清理暂存、按可重试错误上报；
- 不允许宿主用“调用返回后再刷新进度”的旧模型；
- 目标句柄在整文件生命周期内保持打开，不按批次重开。

验收：

- 8 GiB 导出期间同时播放另一个视频，Range P95 不因导出恶化超过第 11 节阈值；
- 进度单调递增，单次 `next` 不超过 64 MiB 或 250 ms；
- 取消延迟不超过一个批次 + IPC 往返；
- venc-single 中途损坏项回滚后，后续项与分类帧仍正确。

---

## 8. 备份与还原

### 8.1 预览（inspect job）

预览改为有界 job，禁止单次同步遍历整个备份：

```text
photo_venc_inspect_start { job_id, path, token, deep }
photo_venc_inspect_next  { job_id }  // 64 MiB / 250 ms / 256 帧为一批
photo_venc_inspect_cancel { job_id }
photo_venc_inspect_end    { job_id }
```

宿主命令：

```text
photo_parse_start(path, token, deep, onProgress) -> VencInspectResult
photo_parse_cancel(job_id)
```

`deep` 语义：

| 模式 | 行为 | 返回 |
|---|---|---|
| `deep=false`（默认） | 只认证清单帧、分类帧、尾部帧；块帧读头后 seek 跳过 | `deep_checked=false`、`integrity="manifest-only"` |
| `deep=true` | 所有块帧完整认证并计数，不写记录；整文件 BLAKE3 仍由还原校验 | `deep_checked=true`、`integrity="verified"` |

UI 契约：

- `deep_checked=false` 时，解析结果必须显式显示“清单预览 · 数据块未校验”；
- 提供“深度校验”动作，调用 `deep=true` 重新解析；用户可跳过；
- 还原始终全量认证；预览的 `deep_checked` 不改变还原强度；
- 不得把清单预览呈现成“备份可用”的最终结论。

其它规则：

- 快速预览读取器要求 `Read + Seek`；v3/v4 可继续走现有完整扫描，行为不变；
- 快速预览仍累计块帧数、体量与清单声明，并校验尾部计数；
  项目数、块数、帧数任一不符即拒绝预览；
- `next` 返回 `checked_bytes`、`checked_frames`、`total_bytes` 与阶段；
  宿主推进度、支持取消；
- 单次 `next` 超时 30 秒；超时取消 job 并清理；
- 缩略图预算 16 MiB；超预算只省略封面，不影响清单；
- 分类帧指纹照常返回；分类帧出现在项目之前或之后出现项目均拒绝。

验收：

- 篡改一个块帧：`deep=false` 不报错但 `deep_checked=false`；
  `deep=true` 必须报错；还原必须以认证失败拒绝；
- 256 GiB 备份的清单预览可取消、进度可见、不长时间无响应。

### 8.2 还原

1. 宿主建立导入会话，授权备份路径。
2. worker 流式读取：逐帧认证 → 按 `chunkSize` 校验块长 → 重封装为当前模块密文 → 暂存。
3. 单项目块完成后：校验字节数与 BLAKE3 → `index` 阶段生成媒体索引并暂存。
4. 宿主上传索引，得到 `chunkSetId`；再调用 `finish`，worker 封装含 `chunkSetId` 的 meta。
5. 宿主写 meta，台账归属与导入一致。
6. 分类清单按哈希映射回新 metaId，一次快照提交；视频与照片同等参与。
7. 单项目失败只跳过该项；尾部计数、分类指纹、项目数任一不一致即整体拒绝。

### 8.3 兼容与回滚

- 新版本可读旧 v3/v4 备份；旧版本遇到媒体版本明确拒绝。
- 容器格式与 ABI 不变，代码回滚不损坏已有容器。
- 回滚后旧版本会把视频 meta 当作图片处理：可见但不可播/不可导出；
  数据不丢失，重新安装新版本即可恢复。该限制写入 `MIGRATION.md` 与发布说明。

---

## 9. 删除、空间与轮换

### 9.1 删除

- 前端只提交 metaId；宿主/台账展开数据块、媒体索引、预览与缩略图记录。
- 批量删除合并单次事务；失败保持原状可重试，零副作用。
- `photo_meta_children` 继续使用 `chunkSetId` 展开，避免台账缺失时误删存活块。
- **媒体维护闸门**：删除、压缩、轮换开始前，宿主吊销全部播放 token、取消
  video stream job、等待在途 Range 结束；前端先关闭/模糊播放器并显示停播态。
  删除 2048 块的单事务在无播放并发时执行，不再与 Range 争抢 worker。
- 单条视频删除若其查看器正打开：先关闭查看器，再执行删除；删除结果返回后
  前端刷新网格。
- 播放中删除**其它**视频同样触发维护闸门：暂停当前播放，删除完成后由用户恢复；
  不接受“删除期间播放卡顿但继续”的隐性降级。

### 9.2 空间

- 删除不立即收缩容器；可回收空间由存储统计展示。
- 导入前预检可用空间与可回收空间；不足时提示压缩，不自动执行。
- 压缩需要约等于存活数据的额外空间；前台明确提示，失败不触碰源容器。
- 大视频删除后不触发自动压缩，避免不可预期的长 IO。
- 压缩需要额外空间；磁盘几乎满时无法通过压缩自愈。这是现有容器的核心限制，
  本次不引入段级空闲复用或容器格式变更；导入前预检与释放空间提示是唯一防线。

### 9.3 轮换

- 模块轮换与全库轮换会重写全部视频密文；现有进度按块计数即可覆盖。
- 轮换前预检：可用空间不小于新库预计大小；保留旧库备份时按双份计算。
- 视频库较大时提示耗时与空间需求；不改变轮换事务与回滚语义。

---

## 10. 安全设计

### 10.1 威胁与对策

| 威胁 | 对策 |
|---|---|
| 恶意视频触发解码器漏洞 | worker 隔离、进程 mitigation、预取线程限时、不信任容器字段、失败即拒绝 |
| 播放 URL 被其它页面/进程复用 | 256 位随机 token、绑定 metaId 与会话、锁定/关闭/空闲即吊销、CSP 限制 media-src |
| Range 越界/溢出/多区间 | 显式解析、饱和运算、单区间、8 MiB 截断、416 |
| 明文落盘 | 不写临时文件；`no-store`；P0 明文缓存扫描为上线硬门禁 |
| 日志泄露 | 不记录文件名、路径、令牌、媒体内容；错误文本不含内部路径 |
| 封面泄露原始元数据 | MF 解码后重新编码 JPEG |
| VENC 篡改 | 外层 KDF + 内容密钥 + 逐帧 XChaCha20-Poly1305 + 尾部计数；快速预览不认证块体，还原必须完整认证 |
| 索引/块错配 | 域标签 + 块序号/总数 + 索引项数/哈希项数 + 整文件 BLAKE3 |
| 模块锁定后继续播放 | 宿主吊销 token、取消 job、前端停播并关闭 |
| 恢复码/轮换后内容损坏 | 复用既有模块重封装与轮换回读校验；视频索引同样纳入 |

### 10.2 不变量

1. 视频明文只存在于 worker/宿主内存与 WebView2 播放缓冲，不落盘。
2. 最终目标文件只能是完整旧版本或完整新版本。
3. meta 引用的索引必须存在；索引项数与 meta 声明一致。
4. 任何失败不得留下半截目标文件或半截备份。
5. 模块锁定后不存在可继续读取视频明文的 token。
6. 旧版本无法读取媒体版本备份时明确拒绝，不部分解析。

---

## 11. 性能预算与基准

| 指标 | 目标 |
|---|---|
| 导入吞吐 | ≥ 0.8 × 同盘清藏原生导入（同文件、热缓存） |
| 首帧 | ≤ 1.5 s P95（1 GiB H.264 MP4，本地 SSD） |
| Seek | ≤ 300 ms P95（随机 10 次） |
| 持续播放 | 100 Mbps 本地文件无 rebuffer |
| worker RSS | ≤ 96 MiB（导入/播放/导出任一） |
| 宿主 RSS 增量 | ≤ 160 MiB（播放会话 2 个） |
| 播放 SHM | 8 MiB/会话 + 头部/认证 |
| 导出吞吐 | ≥ 0.8 × 导入吞吐 |
| 备份/还原 | ≥ 0.8 × 导入吞吐；内存与文件大小无关 |
| 网格滚动 | 不额外解密视频数据；封面内联，P95 帧 ≤ 16 ms |
| 删除 2048 块 + 索引 | ≤ 3 s P95（本地 SSD，批量事务） |

基准需记录：磁盘型号、文件系统、样本编码/码率/大小、冷热缓存、阶段计时
（探测、读盘、哈希、封装、写盘、sync、rename）、IPC 字节数、峰值 RSS。

---

## 12. 结构治理（先拆后加）

### 12.1 现状体检

| 文件 | 物理行 | 主要职责 | 处置 |
|---|---:|---|---|
| `src/components/modules/PhotoAlbum.vue` | 1791 | 顶栏、网格、查看器、导出、解析、选择栏、删除/修复/分类弹窗、编排 | **先拆后加** |
| `src/composables/photo-album/usePhotoData.ts` | 992 | 列表来源、索引/记录加载、批量解密、选择、虚拟滚动 | **先拆后加** |
| `src/composables/photo-album/usePhotoParse.ts` | 881 | VENC 预览、还原、分类合并 | **先拆后加** |
| `src-tauri/.../photo_media_controller/restore.rs` | 824 | 还原编排、块上传、meta 写入 | **先拆后加** |
| `verthys-worker/src/runtime/media/venc.rs` | 1028 | 格式、读写、清单、分类 | **先拆后加** |
| `verthys-worker/src/runtime/media/import_job.rs` | 779 | 导入生命周期、图片准备、分块 | **先拆后加**（新增视频职责） |
| `verthys-worker/src/runtime/media/restore_job.rs` | 709 | 还原生命周期、块读取、收尾 | **先拆后加**（新增视频职责） |
| `src-tauri/.../photo_media_controller/import.rs` | 616 | 导入编排、块上传、meta | 拆分后加视频分支 |
| `src-tauri/.../photo_media_controller/export.rs` | 758 | 导出编排、格式、进度、审计 | 保持编排；增加 `file_progress` 事件驱动 |
| `verthys-worker/.../media/export_file.rs` | 228 | 单文件全部块一次写入 | 改为有界状态机；新增 `export_stream` 游标 |
| `verthys-worker/.../media/export_single.rs` | 196 | 单容器逐项写入 | 改为检查点/回滚；有界 `next` |
| `verthys-worker/src/runtime/module_keys.rs` | 775 | 内容加解密入口 | 仅加薄封装，逼近 800 时拆分 |
| `verthys-worker/src/runtime/media/source.rs` | 291 | meta/块引用/遍历 | 增加索引解析，职责不变 |
| `verthys-worker/src/runtime/media/read_job.rs` | 621 | 预览与原图分块读取 | 仅加媒体分支；视频预览不得套用照片 100 MiB 上限 |
| `verthys-worker/src/runtime/media/payloads.rs` | 253 | 协议载荷 | 增加媒体字段，职责不变 |

阈值口径：有效代码行 ≥ 800 预警、≥ 1200 超载；顶级职责数 ≥ 3 必须拆分。
上表在 P0-S 阶段记录物理行与有效行两项，并在拆分报告中给出前后对比。

### 12.2 目标结构

前端：

```text
src/components/modules/
  PhotoAlbum.vue                     # 仅装配、生命周期、安全闸门、布局
  photo/
    PhotoTopBar.vue                  # 顶栏与动作
    PhotoGrid.vue                    # 瀑布流、虚拟滚动、卡片、选择态
    PhotoImageViewer.vue             # 图片查看器
    PhotoExportDialog.vue            # 导出面板
    PhotoParseDialog.vue             # 解析/还原面板
    PhotoSelectionBar.vue            # 选择模式操作栏
    PhotoRepairDialog.vue            # 损坏扫描/清理
    MediaTypeFilter.vue              # 全部/照片/视频
  media/
    VideoViewer.vue                  # 视频查看器外壳
    VideoControls.vue                # 自定义播放控件
src/composables/photo-album/
  usePhotoData.ts                    # 列表编排、选择、视图
  usePhotoListSource.ts              # 索引/记录扫描与加载
  usePhotoDecryptQueue.ts            # 批量元数据解密
  usePhotoParse.ts                   # 解析编排
  useVencInspect.ts                  # 备份预览
  useRestoreImport.ts                # 还原与分类合并
  useVideoPlayback.ts                # 播放会话、封面、错误
```

宿主：

```text
src-tauri/src/controller/media/
  photo_media_controller/
    import/        mod.rs run.rs file.rs finish.rs
    export/        mod.rs run.rs media_policy.rs
    restore/       mod.rs run.rs finish.rs
    meta.rs reader.rs worker.rs types.rs
  video_media_controller/
    mod.rs commands.rs session.rs stream.rs range.rs protocol.rs types.rs
```

worker：

```text
verthys-worker/src/runtime/media/
  import/          mod.rs job.rs photo.rs video.rs finish.rs keys.rs
  video/           mod.rs probe.rs poster.rs stream_job.rs
  venc/            mod.rs format.rs writer.rs reader.rs manifest.rs
  restore/         mod.rs inspect.rs next.rs finish.rs
  export_job.rs export_single.rs export_file.rs export_stream.rs export_common.rs export_state.rs
  source.rs staged.rs catalog.rs preview.rs decoder.rs mime.rs meta_job.rs read_job.rs
```

约束：

- 新目录不得使用 `utils` / `common` / `misc` 作为跨领域垃圾桶。
- 每个新文件首部写明单一职责与不负责项。
- 不在 `PhotoAlbum.vue` 中新增视频业务逻辑，只增加组件挂载与事件转发。

### 12.3 拆分协议

1. 行为基线：现有 `vue-tsc`、`vite build`、`vitest`、宿主/worker `cargo test` 全绿；
   组件拆分用 SSR 渲染快照或等价 DOM 断言建立基线。
2. 接缝设计：按变更理由划界；列出每个组件的 props/events 与 composable 导出。
3. 公开面审计：拆分前后组件 props/events、composable 导出清单，
   `MISSING/EXTRA` 均为 0；确需变化逐项记录调用方迁移。
4. 机械迁移：只移动模板/样式/纯展示逻辑，不改行为；与功能变更分开提交。
5. 依赖方向：组件只依赖 props/events 与 composable；禁止跨层直接调用 IPC。
6. 验证：构建、测试、关键路径手工核对（网格、查看、导出、解析、删除、分类）。
7. 汇报：拆分前后五项指标、接缝理由、等价证据、剩余风险、回滚方式。

#### 12.3.1 提交边界（S1–S7）

每个拆分独立提交、独立门禁；任一项未过，不进入下一项，也不进入 P1：

| 编号 | 范围 | 门禁 |
|---|---|---|
| S1 | `PhotoAlbum.vue` 模板拆为展示组件，入口保留装配 | `vue-tsc`、`vite build`、SSR/组件快照、手工关键路径 |
| S2 | `usePhotoData.ts` 拆为列表来源/解密队列/编排 | `vitest` 现有用例全绿，导出清单 MISSING/EXTRA=0 |
| S3 | `usePhotoParse.ts` 拆为 inspect/restore 合并 | `vitest`、解析/还原手工链路 |
| S4 | 宿主 `restore.rs` 拆分 | `cargo test`、还原链路 |
| S5 | worker `venc.rs` 拆分 | `cargo test`、v3/v4 往返 |
| S6 | worker `import_job.rs` 拆分 | `cargo test`、导入链路 |
| S7 | worker `restore_job.rs` 拆分 | `cargo test`、还原链路 |

提交信息必须标明“结构拆分，无行为变更”；不得夹带媒体功能代码。

### 12.4 新增文件职责

| 文件 | 单一职责 | 不负责 |
|---|---|---|
| `video_media_controller/session.rs` | 播放令牌、TTL、并发上限、锁定吊销 | 不解析 Range、不解密 |
| `video_media_controller/range.rs` | 纯函数 Range 解析与截断 | 不访问 worker、不写响应 |
| `video_media_controller/stream.rs` | 打开/读取/关闭会话，worker 调用与 SHM 读取 | 不决定 URL 之外的命名 |
| `video_media_controller/protocol.rs` | 自定义协议 HTTP 适配 | 不做业务判断 |
| `worker/media/video/probe.rs` | MF 初始化、探测、编码矩阵判定 | 不写记录、不决定准入文案 |
| `worker/media/video/poster.rs` | 抽帧、旋转、400/1280 JPEG | 不封装记录 |
| `worker/media/video/stream_job.rs` | 范围解密、块缓存、SHM 输出 | 不管理宿主 token |
| `worker/media/venc/manifest.rs` | 版本化清单结构与校验 | 不读写文件 |
| `MediaTypeFilter.vue` | 类型筛选展示 | 不管理分类与列表 |
| `VideoViewer.vue` | 播放器 UI 与交互 | 不直接调用 worker |
| `useVideoPlayback.ts` | 会话、封面、错误与清理 | 不渲染控件 |

---

## 13. 接口契约

### 13.1 Tauri 命令

| 命令 | 入参 | 返回 | 说明 |
|---|---|---|---|
| `photo_import_start` | `paths`, `onProgress` | `PhotoImportResult`（扩展媒体字段） | 混合导入 |
| `photo_meta_get` | `ids` | 媒体展示字段（类型/时长/宽高） | 网格 |
| `photo_preview_get` | `meta_id` | 1280/400 封面 | 查看器首屏 |
| `video_stream_open` | `meta_id` | `{ token, url, transport, size, mime, durationMs, width, height }` | 新 |
| `video_stream_close` | `token` | `()` | 新 |
| `photo_export_start` | `ids`, `format`, `dest`, `token`, `catalog`, `onProgress` | 进度与结果 | 媒体版本；`file_progress` 字节进度 |
| `photo_parse_start` | `path`, `token`, `deep`, `onProgress` | 清单（含媒体字段与 `deepChecked`） | inspect job；可取消 |
| `photo_parse_cancel` | `job_id` | `()` | 新；取消 inspect |
| `photo_restore_start` | `path`, `token`, `hashes`, `catalogHash` | 还原结果 | 媒体版本 |

### 13.2 worker 协议

| op | 变更 |
|---|---|
| `photo_import_job_begin/next/index/finish/cancel/end` | 增加媒体字段、`processed_bytes`；`index` 返回暂存引用，`finish` 接收 `chunk_set_id` |
| `photo_read_job_begin(mode=preview)` | 视频返回 1280 预览或内联 400 封面 |
| `video_stream_job_begin/read/cancel/end` | 新；范围读取与 SHM |
| `photo_export_job_begin/next/target/cancel/end` | 媒体版本、检查点/回滚、`file_progress`、有界 `next` |
| `photo_venc_inspect_start/next/cancel/end` | 新；`deep` 开关、有界 `next`、进度与取消 |
| `photo_restore_job_begin/next`、`photo_restore_photo_index/finish/cancel/end` | 媒体版本、索引暂存、chunkSize；`index` 返回暂存引用，`finish` 接收 `chunk_set_id` |

请求新增字段：

- `offset`、`len`（视频流读取）；
- `deep`（inspect 是否完整认证块帧）；
- `chunk_set_id`（导入/还原 finish 阶段，宿主已上传的索引记录 ID）；
- 无新增密钥字段；令牌只存在宿主。

响应新增字段：

- `processed_bytes`、`total_bytes`、`media_kind`、`duration_ms`、`width`、`height`、`codec`；
- `status="file_progress"` 的 `file_index`、`file_name`、`processed_bytes`、`total_bytes`；
- `chunk_set: { chunk_key, chunk_hash }`（导入/还原 index 阶段）；
- `deep_checked`、`integrity`、`checked_bytes`、`checked_frames`（inspect）；
- `video_stream: { status, offset, len, shm_name, shm_len, eof }`。

### 13.3 DTO

- `PhotoMeta` / `PhotoEntry`：新增 `mediaKind`、`durationMs`、`width`、`height`；
- `PhotoImportProgress`：`bytesDone`、`bytesTotal`、`mediaKind`；
- `PhotoImportItem`：`mediaKind`、`durationMs`；
- `PhotoExportProgress`：`bytesDone`、`bytesTotal`；
- 宿主 `WorkerReply` / `PhotoExportPayload`：`status="file_progress"`、
  `processed_bytes`、`total_bytes`；
- `VencInspectResult`：`deepChecked`、`integrity`、`checkedBytes`、`checkedFrames`；
- `VideoStreamOpen`：`transport`；
- `MediaMetaItem` / `WorkerMetaItem`：媒体字段；
- `MediaVencPreview`：媒体字段与 `chunkSize`；
- `PhotoReadPayload`：媒体字段（封面路径）。

### 13.4 配置与常量

- `tauri.conf.json` CSP 增加 `media-src 'self' http://verthys-media.localhost`；
- `photo_budget.schema.json` 与生成器新增第 4.6 节常量；
- `shm_schema.rs` 增加 `VIDEO_READ_SHM_SIZE` 与版本常量；
- worker 增加 `windows` crate（与宿主同版本 0.58，已存在于依赖清单）；
  不引入新 crate 版本；`THIRD_PARTY.md` 的用途列补充 worker Media Foundation，
  `Cargo.lock`/`dep-versions.txt` 由构建流程复核，不手改版本号。

### 13.5 错误码

新增稳定前端原因码（文本仅诊断，不泄露路径）：

```text
file-too-large
unsupported-codec
probe-failed
storage-full
index-missing
decrypt-failed
backup-version-unsupported
codec-unavailable-on-restore
media-not-image
```

`media-not-image` 用于 `photo_full_*` 误读视频：明确拒绝，不进入图像解码路径。

---

## 14. 测试与门禁

### 14.1 单元

| 模块 | 用例 |
|---|---|
| `range.rs` | 开区间/闭区间/后缀/越界/倒置/多区间/溢出/8 MiB 截断/HEAD |
| `session.rs` | token 随机性、TTL、锁定吊销、并发上限、重复关闭 |
| `venc/manifest.rs` | 版本分支、字段校验、未知字段拒绝、上限、chunkSize 自洽 |
| `venc/writer.rs` | 检查点/回滚、截断、计数、分类帧、尾部 |
| `venc/reader.rs` | v3/v4/v5、旧版本拒绝、篡改、尾随字节 |
| `venc/reader.rs` | 快速预览跳过块体：篡改块在 `deep=false` 不报错、`deep=true` 必须报错、还原必须失败 |
| 媒体索引 | 封装/解析、ID 寻址、缺失/损坏、项数/哈希不一致 |
| 导入 | 嗅探、上限、单遍哈希、stat 变化、索引暂存、取消、清理 |
| 暂存 | `STAGED_MAX_BYTES = 64 MiB + 64 KiB`；8/9 块视频、16/17 块照片边界 |
| 导出 | 原图逐字节、`file_progress` 有界推进、单文件检查点/回滚、多文件失败隔离、FAT32 |
| 还原 | 媒体清单、chunkSize、索引重建、哈希不符、取消 |
| 删除 | 台账级联、ID 兜底、孤儿 GC、维护闸门关闭播放 |

### 14.2 集成与 E2E

新增 `e2e_measure/video.rs`，环境变量门控：

```text
VERTHYS_NATIVE_VIDEO_E2E=1
VERTHYS_NATIVE_VIDEO_E2E_WORKER=<worker.exe>
VERTHYS_NATIVE_VIDEO_E2E_DLL=<verthys.dll>
VERTHYS_NATIVE_VIDEO_E2E_FIXTURE=<mp4 fixture>
VERTHYS_NATIVE_VIDEO_E2E_BYTES=<可选样本大小>
```

覆盖：

1. 1 GiB / 8 GiB 导入 → 网格字段 → 范围读取（0、块边界、末字节）。
2. 原图导出逐字节一致；8 GiB 导出期间播放另一视频，Range P95 不超阈值。
3. 单文件/多文件备份 → 还原 → 逐字节一致；分类帧一致。
4. 损坏块/截断备份/错误令牌/篡改帧 → 失败且无半成品。
5. 清单预览 `deep=false` 对篡改块不报错但标注未校验；`deep=true` 报错；还原失败。
6. 取消、worker 崩溃、磁盘满 → 临时文件清理、孤儿回收。
7. 删除 → 维护闸门停播 → GC → 存储统计可回收 → 压缩后空间下降。
8. 模块锁定/会话结束 → 播放 token 失效、job 清理。
9. 256 GiB 备份清单预览可取消、进度可见、单次 `next` 有界。

### 14.3 安全

- Range 模糊输入、token 重放/过期/跨会话、非法方法、超长头。
- 明文残留扫描：WebView2 数据目录、临时目录、应用缓存。
- 日志扫描：无文件名、路径、令牌、媒体内容。
- 备份篡改：帧替换、重排、截断、版本降级。
- worker 沙盒下 MF 探测可用性。

### 14.4 性能

- 按第 11 节指标记录基线；
- 基准脚本环境变量门控，不进入默认 CI；
- 发布前实机 1 GiB / 8 GiB / 16 GiB 样本与 10k 项目备份。

### 14.5 CI 门禁

```text
ci\sync_version.ps1 -CheckOnly
ci\check_docs.ps1
ci\run_ci.ps1
cargo test（src-tauri）
cargo test（verthys-worker）
npx vitest run
npx vue-tsc --noEmit
ctest --test-dir build -C Release --output-on-failure
```

新增文件不得引入 AST 违规；`ci/ast_baseline.txt` 当前为空，若出现新增豁免必须单独评审。
常量生成器 `--check` 必须与权威来源一致。

---

## 15. 版本、发布与文档

### 15.1 版本

- 本次为功能新增，按 SemVer 升 minor 版本；目标迭代：5.1.2，发布阶段写入根 `VERSION`。
- 只编辑 `VERSION`，随后执行 `ci\sync_version.ps1`，审阅 diff；禁止手改
  `Cargo.toml`、`package.json`、`package-lock.json`、`config.ts` 版本。
- `tauri.conf.json` 不承载产品版本；`ci\sync_version.ps1 -CheckOnly` 必须通过。
- 本次不修改容器格式与 ABI；`VERTHYS_CONTAINER_FORMAT_VERSION` 与
  `VERTHYS_API_VERSION` 保持当前值。
- 新增 VENC 媒体版本常量只在 `venc` 格式模块单点定义；
  文件名、目录名、内部符号不得出现 `v5` 之类代际后缀。

### 15.2 文档

- 本方案验收后，把长期约束并入：
  `ARCHITECTURE.md`（媒体数据面职责）、`DATA_FLOW.md`（导入/播放/导出/备份）、
  `SECURITY_DESIGN.md`（播放令牌与明文边界）、`TESTING.md`（视频测试）、
  `MIGRATION.md`（媒体备份版本与回滚边界）、`GLOSSARY.md`（媒体索引/媒体版本）。
- `CHANGELOG.md` 增加本次功能段；当前 CHANGELOG 头部未覆盖 4.7.x 迭代，
  发布时按实际发布范围补齐，不虚构历史条目。
- 用户可见发布文件名保持无版本号；更新清单版本与 PE `FileVersion` 由发布脚本生成。

### 15.3 构建与发布

1. 开发验证：增量构建；跑全部测试与静态检查。
2. 发布候选：`build_production.ps1 -Profile local -AllowLocal -NoPause`（默认增量）。
3. 发布门禁：`-Clean` 全量清理构建；签名、更新物料、NSIS 包冒烟按
   `RELEASE.md` 执行；三件产物 Authenticode 复核。
4. 打 tag 与更新 CHANGELOG 在门禁全绿后执行。

### 15.4 回滚

- 代码回滚不改变容器格式；用户数据不迁移。
- 旧版本可打开容器，但会把视频 meta 当作图片处理：可见但不可播/不可导出；
  重新安装新版本即可恢复。
- 媒体版本备份只能由新版本读取；回滚前保留旧版本备份或原图导出。
- 回滚说明写入 `MIGRATION.md` 与发布说明。

---

## 16. 分阶段执行计划

### P0-S：结构基线（无功能变更）

1. 建立行为基线：全量构建/测试；拆分前记录文件有效行、职责、公开面、目录平铺度。
2. 按 §12.3.1 的 S1–S7 逐个独立提交、逐个门禁：
   - S1 `PhotoAlbum.vue`；S2 `usePhotoData.ts`；S3 `usePhotoParse.ts`；
   - S4 宿主 `restore.rs`；S5 worker `venc.rs`；S6 `import_job.rs`；S7 `restore_job.rs`。
3. 每个提交只做机械迁移，不改行为；提交信息注明“结构拆分，无行为变更”。
4. 输出拆分报告：前后指标、接缝、props/events 与导出清单、行为等价证据。
5. 任一 S 项未过门禁，停止后续拆分与功能编码，先修复该拆分。

门禁：`vue-tsc`、`vite build`、`vitest`、宿主/worker `cargo test`、手工关键路径
（网格、查看、导出、解析、删除、分类）全部通过；无功能差异。

### P0-V：技术验证

1. 自定义协议 + Range + WebView2 播放 1 GiB H.264 MP4；10 次 seek；30 秒播放；
   记录首帧、Seek、RSS、Range 请求序列与 416/206 行为。
2. 明文缓存扫描：WebView2 数据目录、临时目录、应用缓存；
   扫描视频帧签名与样本哈希，输出“命中/未命中”报告。
3. Media Foundation：H.264、HEVC、HDR、WebM、音频轨、旋转、抽帧、超时。
4. **实际播放矩阵**：MF 可解码不等于 WebView2 可播放；HEVC/HDR 必须在本机
   WebView2 实际播放并检查色彩/声音；跨机器还原保留“不可播”标记。
5. 非 Range 行为验证：确认 WebView2 是否先发无 Range 请求；
   若需要，`video_stream_open` 返回 loopback，自定义协议保持仅 Range + 416。
6. 冻结格式 ADR：meta 字段、媒体索引、VENC 媒体版本、预算常量、SHM 尺寸。

门禁：五项全部有可复现证据（命令、日志、截图/录制、扫描报告、样本）；
任一项不成立先调整方案，不进入 P1。P0 证据必须随方案复审附件提交。

### P1：格式与导入

1. 预算常量、生成器、SHM 尺寸、CSP。
2. meta 字段、媒体索引解析、内容种类、worker 收尾暂存。
3. 视频探测/封面/单遍分块/进度/取消；宿主索引上传与 meta 领属。
4. 网格媒体字段、类型筛选、导入 UI。
5. 删除级联与孤儿回收回归。

门禁：1 GiB / 8 GiB 导入；取消、磁盘满、崩溃；照片零回归；无明文落盘。

### P2：播放

1. 播放会话、token、Range、自定义协议、SHM 读取。
2. worker 流式 job、块缓存、锁定吊销。
3. 视频查看器、自定义控件、封面回退、错误态。
4. 安全与缓存门禁回归。

门禁：首帧/Seek/内存/持续播放；token 与 Range 模糊测试；锁定即停播；
明文残留扫描通过。

### P3：导出与备份

1. VENC 媒体版本读写与清单校验。
2. 原图导出、多文件、单文件检查点/回滚。
3. 还原：媒体清单、索引重建、分类合并、失败隔离。
4. 导出/解析/还原 UI 文案与结果。

门禁：逐字节往返；8 GiB 样本；损坏/截断/取消；v3/v4 兼容；旧版本拒绝媒体版本；
导出/还原 `next` 单次不超过 64 MiB 或 250 ms，导出期间 Range 读取不被饿死。

### P4：空间、性能与发布

1. 空间预检、压缩提示、轮换提示。
2. 性能基准与阈值固化；10k 项目备份。
3. 文档同步、CHANGELOG、版本号、全量构建与发布门禁。
4. Windows 10/11、编解码矩阵、干净机安装冒烟。

门禁：DoD 全部满足；发布物料复核通过。

---

## 17. 风险登记

| 风险 | 触发条件 | 影响 | 对策 |
|---|---|---|---|
| WebView2 自定义协议不支持 Range | P0 实测 | 播放不可用 | 回退回环 HTTP 流式；仍不支持则暂停评审 |
| 明文媒体缓存落盘 | P0 扫描命中 | 安全边界破坏 | 关闭缓存/调整响应头；无法消除则暂停 |
| HEVC/HDR 跨机器不可播 | 还原到无解码器机器 | 黑屏/色彩错误 | 严格准入、记录编码、还原标记不可播、不删除数据 |
| MF 在 worker 沙盒不可用 | P0 实测 | 无封面/无法准入 | 调整解码路径或暂停视频能力；不引入 ffmpeg |
| 大文件导入磁盘满 | 预检不足/并发写入 | 导入失败 | 预检、块级失败、孤儿清理、不自动压缩 |
| 删除后容器不收缩 | 大视频删除 | 空间体感差 | 存储统计 + 手动压缩；不自动压缩 |
| 轮换耗时/空间放大 | 视频库较大 | 轮换失败 | 预检空间、进度、取消、保留旧库双份提示 |
| 拆分引入行为漂移 | P0-S | 照片回归 | 行为基线、机械迁移、公开面审计、分阶段验证 |
| VENC 媒体版本与旧版冲突 | 旧版读取 | 备份不可用 | 明确版本拒绝；文档与发布说明 |
| 单 worker 串行阻塞播放 | 大块解密/并发 Range | 卡顿 | 8 MiB 窗口、块缓存、并发请求排队、RSS/Seek 门禁 |

---

## 18. 残余限制

| 限制 | 说明 | 处置 |
|---|---|---|
| 容器删除不收缩 | 删除只释放记录，空间需手动压缩回收 | 预检可回收空间；提示压缩；不自动执行 |
| 磁盘几乎满时无法压缩 | 压缩需要额外空间 | 导入前预留空间；不承诺满盘自愈 |
| HEVC/HDR 依赖系统解码器 | 换机器可能不可播 | 保留数据与封面并明确标记；不删除 |
| 还原后仅 400px 封面 | 备份不带 1280 预览 | 查看器回退封面；播放不受影响 |
| v1 无断点续传 | 大文件取消需重导 | 二次确认；P2 评估 |
| 导入期源文件静默变更 | 同大小同 mtime 的变更无法被单遍哈希发现 | 导入前后 stat；导出时整文件哈希复核 |
| 旧应用不能读媒体版本备份 | 备份格式升级 | 明确拒绝；发布说明与回滚边界 |
| 浏览器开发模式不保证视频 | 仅桌面 Tauri | 文档声明 |

## 19. 完成定义（DoD）

- [ ] P0-S 结构报告完成，触及文件均低于超载阈值或按协议拆分。
- [ ] P0-V 三项验证有证据，且明文缓存门禁通过。
- [ ] 照片导入/查看/导出/备份/删除零回归。
- [ ] 视频 1 GiB / 8 GiB / 16 GiB 导入、播放、导出、备份、还原通过。
- [ ] 媒体索引、VENC 媒体版本、预算常量、SHM 尺寸单点定义且生成器校验通过。
- [ ] 模块锁定、取消、崩溃、磁盘满、损坏备份、篡改数据语义有测试。
- [ ] 无明文落盘、无敏感日志、无路径/令牌泄露。
- [ ] Range/token/协议模糊测试通过。
- [ ] `vue-tsc`、`vitest`、宿主/worker `cargo test`、`ctest`、`ci\run_ci.ps1`、
      `ci\check_docs.ps1`、`ci\sync_version.ps1 -CheckOnly` 全绿。
- [ ] 文档、CHANGELOG、`VERSION`、发布物料与签名复核完成。
- [ ] 干净 Windows 10/11 安装冒烟通过。

---

## 20. 评审结论与待决

- 产品方向已冻结，不存在未决产品选项。
- 唯一保留的技术门禁是 P0-V：自定义协议 Range 播放、明文缓存、MF 编解码矩阵。
- P0-V 任一不成立，只调整播放传输或准入矩阵，不改变 D1–D13 的存储与备份决策。
- 本方案审核通过后进入编码；编码按 P0-S → P0-V → P1 → P2 → P3 → P4 顺序推进，
  每阶段门禁通过才进入下一阶段。

---

## 附录 A：文件改动矩阵

| 层 | 文件/目录 | 动作 |
|---|---|---|
| 前端 | `PhotoAlbum.vue` | 拆分，保留编排 |
| 前端 | `components/modules/photo/*` | 新增展示组件 |
| 前端 | `components/modules/media/VideoViewer.vue`、`VideoControls.vue` | 新增 |
| 前端 | `composables/photo-album/usePhotoData.ts`、`usePhotoParse.ts` | 拆分 |
| 前端 | `composables/photo-album/useVideoPlayback.ts` | 新增 |
| 前端 | `composables/photo-album/usePhotoImport.ts`、`usePhotoExport.ts` | 媒体字段与文案 |
| 前端 | `lib/ipc/media.ts`、`types/crypto.ts` | 新命令与字段 |
| 宿主 | `controller/media/video_media_controller/*` | 新增 |
| 宿主 | `controller/media/photo_media_controller/import.rs`、`restore.rs`、`export.rs`、`meta.rs`、`reader.rs`、`types.rs` | 拆分/扩展 |
| 宿主 | `infrastructure/ipc/shared_memory.rs` | 期望尺寸参数 |
| 宿主 | `lib.rs` | 命令注册与协议挂载（薄） |
| 宿主 | `shm_schema.rs`、`photo_budget.rs`、`constants/*` | 生成物与常量 |
| 宿主 | `tauri.conf.json` | CSP |
| worker | `runtime/media/import/*`、`video/*`、`venc/*`、`restore/*` | 新增/拆分 |
| worker | `runtime/media/source.rs`、`mime.rs`、`payloads.rs`、`read_job.rs`、`meta_job.rs` | 扩展 |
| worker | `runtime/dispatch/routes_media.rs`、`runtime/media/mod.rs` | 路由 |
| worker | `Cargo.toml` | `windows` crate（Media Foundation） |
| C core | 无 | 不修改 |
| 文档 | `docs/VIDEO_MEDIA_PRODUCTION_PLAN.md` 及索引 | 本方案 |
| 文档 | `ARCHITECTURE.md`、`DATA_FLOW.md`、`SECURITY_DESIGN.md`、`TESTING.md`、`MIGRATION.md`、`GLOSSARY.md`、`CHANGELOG.md` | 验收后同步 |

## 附录 B：测试矩阵

| 用例 | 层 | 关键断言 |
|---|---|---|
| V-IMP-01 | worker | 8 GiB 视频单遍导入，块数/哈希/大小一致 |
| V-IMP-02 | worker | 取消/崩溃/磁盘满后无 meta，块可回收 |
| V-IMP-03 | worker | 探测失败/编码不支持按原因跳过 |
| V-IDX-01 | worker | 索引封装/ID 寻址/项数不一致拒绝 |
| V-PLAY-01 | 宿主 | Range 边界/后缀/越界/截断 |
| V-PLAY-02 | E2E | 1 GiB 播放 30 秒 + 10 次 seek + 内存 |
| V-PLAY-03 | 安全 | token 过期/重放/锁定即失效 |
| V-PLAY-04 | 安全 | 明文残留扫描为 0 |
| V-EXP-01 | worker | 原图逐字节一致 |
| V-EXP-02 | worker | 单文件中途损坏回滚到检查点 |
| V-VENC-01 | worker | 媒体版本清单/上限/未知字段 |
| V-VENC-02 | E2E | 备份 → 还原逐字节一致 |
| V-VENC-03 | worker | 旧版本拒绝媒体版本 |
| V-DEL-01 | 宿主 | 台账展开索引与块，GC 后无残留 |
| V-SPACE-01 | 宿主 | 预检拒绝/压缩后放行 |
| V-REG-01 | 全链路 | 照片导入/查看/导出/备份零回归 |

## 附录 C：格式与常量速查

```text
视频分块             8 MiB
单视频上限           16 GiB
单视频最大块数       2048
媒体索引             1 条 cset_<chunk_key>，{ids, hashes}
索引上限             8 MiB 明文 / 100,000 项
播放窗口             8 MiB / Range 单区间
播放 SHM             64B 头 + 8 MiB + 32B 认证
VENC 媒体版本        容器 256 GiB / 帧 16 MiB / 帧数 1,048,576 / 项目 10,000
封面                 400px 内联；1280px 派生预览，不进备份
```

---

以上为编码前冻结方案。审核通过后按第 16 节顺序执行，任何偏离必须先更新本方案并重新评审。
