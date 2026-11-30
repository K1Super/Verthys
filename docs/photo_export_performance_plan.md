# 照片导出数据面性能根治方案

> 状态：P0-A/B/C/D 已实施 · Last updated: 2026-11-30 · 维护人：K1Super
>
> 范围：拾光照片导出（单文件 / 多文件 / 原图）；不改备份格式、不改分类清单语义、不改导入与还原数据面
>
> 依据：`verthys-worker/src/runtime/media/export_job.rs`、`src-tauri/src/controller/media/photo_media_controller/export.rs`、`src-tauri/src/controller/files/file_controller/stream.rs`、`verthys-worker/src/runtime/media/source.rs`、`verthys-worker/src/runtime/protocol/request.rs`

---

## 0. 结论

1. 导出偏慢不是照片分类帧或 PNG 移除导致；这两项分别是 O(1) 的尾部小帧和纯删除。
2. 根因是导出数据面仍采用「worker 产出 base64 段 → JSON 行 IPC → 宿主解码写盘」的旧模型，而导入/还原已经改为「worker 内暂存密文 → 宿主只提交引用 → 批量写者」。
3. 本方案不做局部提速，而是**替换照片导出数据面**：宿主创建并授权作业专属临时文件，worker 直接顺序写入，宿主只负责命名、校验与原子 rename。
4. 同时移除导出侧的全量 preflight 双读、整图缓冲与分段复制，把导出改成有界批次的流式写入。
5. 预期消除：base64 编解码与 33% 体积膨胀、每 4MiB 一次控制往返、首字节前的全库元数据扫描、整图 3 倍内存峰值。

---

## 1. 现状根因（代码级已追踪）

| 根因 | 位置 | 影响 |
|---|---|---|
| 每个 4 MiB 段以 base64 进入 JSON 行，宿主解码后再写盘 | `export_job.rs`（`SEGMENT_BYTES`、`data_b64`）；`export.rs`（`BASE64.decode`、`stream_append_async`） | 每 GB 多搬约 1.33 GB 文本；每 4 MiB 一次请求/响应、编解码与 `spawn_blocking` |
| 导入/还原只传暂存引用 | `import_job.rs`（`chunk_staged=true`）、`restore_job.rs`（`staged::stage`） | 照片字节不经宿主，天然没有 base64 与逐段 IPC |
| 全量 preflight 与 prepare 双读元数据 | `export_job.rs`（`preflight`、`prepare_photo`） | 1 万张 = 2 万次索引解密，全部发生在首字节之前，且无进度 |
| 整图缓冲与复制 | `source.rs`（`load_plain_chunks`、`verify_plain`）；`export_job.rs`（整图 `bytes`、`into_segments`） | 峰值接近「明文 + 完整加密输出 + 段副本」三份；大图分配与拷贝压力大 |
| 严格 ping-pong | `export_job.rs` 单段 `next`；`export.rs` 写一段再请求下一段 | 无预取、无批量，固定开销随段数线性增长 |
| 多文件逐文件 fsync/rename | `stream.rs`（`stream_create_blocking`、`stream_finalize_blocking`） | 上千文件时系统调用与同步开销远高于单容器 |

---

## 2. 目标与非目标

### 2.1 目标

1. 照片字节不再经过 base64/JSON IPC；导出吞吐由「磁盘读 + 解密 + 校验 + 加密 + 磁盘写」决定。
2. 首字节不再等待全库元数据扫描；元数据每张照片只读一次。
3. 大图导出峰值内存与单张照片同阶，不再出现三份驻留与分段复制。
4. 单文件容器仍保持原子落盘：失败/取消/崩溃不留下半成品目标文件。
5. 取消、部分失败、路径安全、审计与现有 UI 进度语义不退化。
6. 导出/还原交叉验证：导出容器可被现有还原链路完整还原，字节一致。

### 2.2 非目标

1. 不改 VENC 格式、分类帧、照片清单字段与备份兼容策略。
2. 不改导入、还原、查看、删除数据面。
3. 不改前端导出对话框与用户可见格式。
4. 不追求「比导入更快」；目标是消除导出独有的结构性浪费，让同一磁盘与 CPU 条件下差距回到合理量级。

---

## 3. 方案总览

### 3.1 核心决策：作业专属临时文件直写

```text
宿主                                           worker
  │ 创建目标同级临时文件（create_new）              │
  │ 生成最终文件名（宿主唯一决定）                   │
  │ 授予临时文件精确写权限（job 绑定）               │
  │ ── photo_export_job_begin(target=temp) ──────▶ │
  │                                               │ 打开已授权临时文件
  │                                               │ 逐批读取/解密/校验/加密
  │                                               │ 顺序 write_all 到临时文件
  │                                               │ sync_all + close
  │ ◀── photo(file_begin/progress/file_end) ────── │
  │ 校验大小/结构 → rename(temp, final)             │
  │ 失败/取消/崩溃 → 删除 temp                     │
```

边界：

- worker **不接触最终目标路径**，只写宿主创建并授权的临时文件。
- 最终命名、去重、rename、失败清理、审计全部留在宿主。
- 临时文件与目标同目录，保证同卷原子 rename。

### 3.2 为什么不用另外两种方案

| 方案 | 结论 |
|---|---|
| 继续 base64，仅增大段 | 只减少往返次数，33% 膨胀与编解码仍在；治标不治本 |
| 共享内存环形缓冲 | 可去掉 base64，但仍要 worker 写内存、宿主读内存再写盘，多一次拷贝；协议与并发复杂度高于直写 |
| 命名管道/二进制侧通道 | 需要新阻塞 I/O 与背压/超时模型，worker 主循环被管道写阻塞的风险高 |
| **宿主临时文件 + worker 直写** | **推荐**：零字节 IPC、天然背压（磁盘写）、复用现有路径授权与原子 rename 语义 |

---

## 4. 安全边界与不变量

1. **临时文件由宿主创建**：`create_new(true)`、应用专属前缀、随机后缀、与目标同目录。
2. **精确授权**：worker 只获得本 job、本文件、该临时路径的写权限；不授予目录通配写权。
3. **路径校验**：宿主 canonicalize 目标目录；worker 通过一次性授权消费并规范化临时路径（拒绝非绝对路径与设备命名空间），再以 FileId 绑定宿主创建的同一文件；宿主 deny-delete 句柄保证“签发→打开”期间路径不可被替换。
4. **最终目标不可达**：worker 代码中不存在最终目标路径；rename 只由宿主执行。
5. **活跃暂存不可删**：临时文件句柄必须使用 Windows `share_mode` 只允许 `READ | WRITE`，显式排除 `DELETE`；宿主维护 job 级活跃目标表。任何清理/重试删除都必须先确认不是活跃目标。
6. **失败清理**：写失败、取消、worker 崩溃、rename 失败均删除临时文件；残留由下次导出到同一目录时按应用前缀与年龄清理；不做未知目录的启动全盘扫描，若需要启动清理，只清理有界登记表内的最近导出目录。
7. **数据不新增暴露面**：`.venc` 临时文件是密文；原图导出的明文本来就要写入用户选择目录，临时文件不扩大权限边界。
8. **审计**：保留现有 `audit_export_event`，记录最终目标的成功/失败/中止与 rename 结果；临时路径不进入审计，错误文本不含路径。
9. **不落日志**：临时路径只记录脱敏形式；不记录照片内容、分类名或密钥。

### 4.1 临时文件身份与授权落地（B1 闭环）

当前基础设施事实：

- `authorize_job_target` 只接受 `read`，TTL 600s，单 job 上限 10,000 条；
- 单条 `authorize` TTL 30s，上限 32 条；
- 现有批处理写授权只有 `v4_create` / `v4_rotate_begin` 等，不存在 `photo_export` 写组合；
- 主进程与 worker 均没有现成的 VolumeSerialNumber + FileId 绑定工具。

本方案采用：

1. 新增受控的 `(photo_export, write)` 单条授权组合，最小权限；不把 10,000 条写路径塞进 job 读授权。
2. 单文件导出：begin 前签发一次；多文件/原图：每个 `file_begin` 后、worker 打开前签发一次。TTL 30s 覆盖“签发→打开”，超时可重新签发；不使用 600s job 写授权，避免万张导出中途过期。
3. 宿主创建临时文件后保留一个 **deny-delete** 句柄（share = `FILE_SHARE_READ | FILE_SHARE_WRITE`，显式排除 `FILE_SHARE_DELETE`），直到 worker 完成并关闭。
4. 宿主把 `tempPath + fileId(volumeSerial, fileIndex)` 随 begin/target 传给 worker；worker 以 `READ|WRITE` 共享打开同一路径，立即校验 FileId，不一致拒绝写入。
5. worker `sync_all` + close 后返回 `file_end(total_bytes)`；宿主用自己保留的句柄复核 FileId 与大小，关闭句柄后 rename。
6. 若安全评审不接受宿主保留句柄，备选：worker `create_new` 随机名临时文件，宿主在 rename 前按 FileId 核验并拒绝被替换的路径；不得只靠 canonicalize 防 TOCTOU。
7. 临时文件前缀 + 随机后缀；**不复用** `stream_create_blocking` 的确定性 `.verthys-<目标名>.tmp` 命名与会话。

---

## 5. 数据流与协议

### 5.1 单文件（venc-single）

1. 宿主校验目标路径，创建临时文件，生成最终路径。
2. `photo_export_job_begin` 新增 `target: { tempPath, fileId, jobId }`；worker 校验写授权与 FileId 后打开。
3. worker 按照片顺序处理：读元数据一次 → 逐块解密/校验/加密 → 写入容器。
4. 所有照片完成后写分类帧（如有）与尾部帧 → `sync_all` → close → `file_end`，`file_end` 必须携带 `total_bytes`。
5. 宿主用临时文件元数据大小与 `total_bytes` 双向比对，一致才 rename 到最终路径；不一致删除临时文件并报失败。

### 5.2 多文件（venc-multiple）与原图（original）

1. worker `next` 返回 `file_begin`（索引、显示名、MIME、大小预估），**不返回任何段字节**。
2. 宿主创建该文件临时路径、签发 `(photo_export, write)` 授权，并调用 `photo_export_job_target` 回传 `{ tempPath, fileId }`；worker 校验 FileId 后开始写。
3. worker 逐批写完后 `sync_all` + close，返回 `file_end`（携带 `total_bytes`）。
4. 宿主核对 `total_bytes` 与文件元数据后 rename；失败只影响该文件，继续下一张（保持现有失败隔离）。

### 5.3 控制与进度

- 移除 `segment` 事件与 `data_b64` 字段（照片导出路径不再使用）。
- `next` 每次处理一个有界批次：字节预算（建议 32 MiB）或时间预算（建议 100 ms），返回 `progress` 事件后让出，保证取消与 UI 响应。
- 进度分母仍是选中照片数；大批次内按已处理字节/照片推进 `currentName` 与百分比。
- `photo_export_cancel` 保持现有作业槽位与取消标志；worker 在批次边界检查并停止。

---

## 6. Worker 实现

### 6.1 新增 `media/export_target.rs`

职责：

- 打开宿主授权的临时文件（只写、不创建最终目标）。
- 消费一次性路径授权并校验 FileId；路径规范化拒绝非绝对路径与设备命名空间。
- 不自行推断应用前缀/后缀：临时路径由宿主生成且授权精确绑定，worker 不搜索目录。
- 提供顺序写入、`sync_all`、close；错误分类（授权/身份/IO）。
- 不解释 VENC，不决定文件名。

### 6.2 `export_job.rs` 状态机

移除：

- `preflight` 与 `pre_failures`（`prepare_photo` 已能逐张报错；失败照片继续后续，语义不变）。
- `Pending.segments`、`into_segments`、整图 `bytes` 缓冲。
- 单段 `next` 返回 base64 的逻辑。

新增状态：

| 状态 | 内容 |
|---|---|
| `Idle` | 等待下一张 |
| `ReadingPhoto` | 当前照片元数据、块游标、BLAKE3、已加密帧缓冲（仅 single 需要） |
| `WritingPhoto` | 已校验通过的帧/明文块，按批写入临时文件 |
| `AwaitingTarget` | 多文件/原图：已发 `file_begin`，等待宿主回传临时路径 |

按格式：

- **original**：逐块读取/解密 → 写临时文件 → 增量 BLAKE3；结束时校验；不符删除临时文件并记该张失败。
- **venc-multiple**：逐块读取/解密/加密 → 写临时文件 → 增量 BLAKE3；结束校验；不符删除并失败。
- **venc-single**：逐块读取/解密/加密到**当前照片的加密帧缓冲** → 增量 BLAKE3；校验通过后按批写入容器；不符丢弃该照片帧并记失败，容器继续。
  - 语义约束只是「先校验后出帧」；它要求保留可回滚的当前照片产物，不要求「明文 + 完整容器 + 段副本」三份驻留。当前 3× 中只有 1× 与语义相关，另 2× 是整图 `bytes` 与 `into_segments` 克隆的实现放大。
  - 不采用 scratch/阈值方案（H9 已判定不采用：明文落盘违反边界；密文 scratch 虽不破密文边界，但多一次写读且新增一套生命周期/磁盘满/取消/残留失败面，投入产出不成立）。
  - 默认内存上界即单张照片密文帧（PB 单张上限内）；若后续内存评审要求降到 O(块)，采用**两遍流式**：第一遍只计算 BLAKE3，第二遍加密写出；代价是二次解密，另行评审。
  - 分类帧与尾部帧在所有照片之后写入；v3/v4 规则不变。

### 6.3 VENC 写入接口

- 增加 `write_manifest_to<W: Write>`、`write_chunk_to`、`write_catalog_to`、`finish_to`，直接写目标 writer。
- 保留现有返回 `Vec` 的接口供测试与单帧逻辑；导出主路径使用直写接口，避免整图 `Vec` 与二次复制。
- 帧加密仍逐帧完成；单帧明文上限与尾部计数逻辑不变。

---

## 7. 宿主实现

### 7.1 新增 `photo_media_controller/export_target.rs`

职责：

- 根据最终目标路径创建同级临时文件（`create_new`、应用前缀、随机后缀），保留 deny-delete 句柄；记录 `{fileIndex, finalPath, tempPath, fileId, displayName}` 与 job 级活跃目标表。
- 不复用 `stream_create_blocking` 的确定性暂存名与会话；新目标管理器独立实现。
- 残留清理只在 job 开头对当前目标目录执行一次；共享 `stream` 层若仍被清藏导出使用，增加按目录节流（建议 5 分钟），禁止每次建流全目录扫描。不做未知目录的启动全盘扫描；如需启动清理，只清理有界最近导出目录登记表。
- `create_new` 返回 `AlreadyExists` 时：随机后缀碰撞概率可忽略，直接生成新随机名重试；不删除既有文件。同目标并发由最终路径活跃表拒绝。
- `file_end` 后校验 `total_bytes`、FileId 与文件元数据；关闭宿主句柄后，通过 file_controller 暴露的 rename helper 在 `WRITE_MUTEX` 内执行 rename；失败映射为“目标文件可能被占用或只读”，不报通用内部错误。
- 失败/取消/作业结束时清理临时文件。
- 不写照片字节，不做加解密。

### 7.2 `export.rs` 收敛

- 删除照片导出的 base64 解码、`stream_append_async` 调用与 `ActiveExportFile` 段状态。
- 保留：路径校验、取消、进度、结果汇总、审计、失败计数。
- 单文件：begin 前创建临时文件并传入；file_end 后 rename。
- 多文件/原图：file_begin 时创建临时文件并回传 target；file_end 后 rename。
- 现有 `file_controller/stream.rs` 继续服务清藏导出，不删除。

### 7.3 进度与结果

- `PhotoExportProgress` 字段保持；`phase` 仍为 scanning/exporting/finishing/done/cancelled。
- `PhotoExportResult` 的 `exported/failed/total` 语义不变。
- 取消后已 rename 的文件保留，临时文件删除；与现有逐文件语义一致。

---

## 8. 失败、取消与崩溃语义

| 场景 | 行为 |
|---|---|
| 单张元数据/块损坏 | original/multiple：删除该文件临时文件，记该张失败，继续；single：丢弃该张帧，继续容器 |
| 磁盘满/写失败 | 当前文件失败；single 中止整批并删除临时文件；multiple 继续下一张 |
| 用户取消 | 批次边界停止；已 rename 文件保留；未完成临时文件删除 |
| worker 崩溃 | 宿主检测会话失效；删除所有登记临时文件；最终目标不受影响 |
| rename 失败 | 删除临时文件，报“目标文件可能被占用或只读”；目标保持旧版本或不存在 |
| 同一目标并发导出 | 活跃目标表拒绝第二个 job；不删除第一个 job 的暂存 |
| 临时文件已存在（随机名碰撞） | 生成新随机名重试；不删除既有文件 |
| 进程退出残留 | 下次导出到同一目录时按应用前缀与年龄清理；不做未知目录的启动全盘扫描；不触碰非本应用文件 |
| 分类帧写失败 | single 中止并删除临时文件；multiple 该文件失败（现有语义） |

不变量：任何时刻最终目标要么是完整旧版本，要么是完整新版本；不存在半截目标文件。

---

## 9. 性能预期

| 指标 | 现状 | 方案后 |
|---|---|---|
| 照片字节 IPC | base64 JSON，约 1.33 倍文本量 | 0 |
| 每 GB 控制往返 | 约 256 次（4 MiB/段） | 约 32 次（32 MiB/批） |
| 元数据读取 | 每张 2 次（preflight + prepare） | 每张 1 次 |
| 首字节等待 | 全库 preflight 完成后 | 首张校验完成后 |
| 单图内存峰值 | 明文 + 完整输出 + 段副本 | 单图加密帧缓冲，不 scratch；O(块) 需求走两遍流式 |
| 多文件同步 | 每文件 fsync/rename | 保持不变（P1 再评估批量策略） |

量化验证目标（以同一磁盘、同一批样本对比；先测基线，再冻结阈值）：

1. IPC 照片字节 = 0（硬门禁）。
2. 首字节 ≤ 2 s，且 100 / 1,000 / 10,000 三点的首字节斜率不随总照片数线性增长（硬门禁）。
3. 峰值 RSS：single ≤ 1.25 × 最大单图密文帧 + 64 MiB；original/multiple ≤ 96 MiB。
4. 墙钟吞吐 ≥ 0.8 × 同语料还原链路（同磁盘、热缓存）；若低于该值，必须定位到阶段计时并说明。
5. 多文件导出对同一目标目录的残留扫描次数 ≤ 1 次/job；`create_new` 重试仅发生在真实残留。
6. 1 GB 导出不再出现 1.33 GB base64 文本搬运与 256 次段往返。
7. 导出容器与源照片往返还原逐字节一致；分类帧行为不变。

---

## 10. 结构与职责

| 文件 | 变更 | 职责 |
|---|---|---|
| `worker/media/export_target.rs` | 新增 | 临时文件写入、批次、sync、取消 |
| `worker/media/export_job.rs` | 重构状态机 | 生命周期、照片处理、格式策略 |
| `worker/media/venc.rs` | 增加直写接口 | 格式与密码学，不理解文件命名 |
| `worker/protocol/request.rs` | 新增 target/ack 字段 | 协议 |
| `host/photo_media_controller/export_target.rs` | 新增 | 临时文件创建、登记、rename、清理 |
| `host/photo_media_controller/export.rs` | 收敛 | 编排、进度、结果、审计 |
| `host/photo_media_controller/types.rs` | 字段调整 | DTO |
| 测试与基准 | 新增 | 往返、失败、取消、路径安全、性能 |

结构约束：

- `export_job.rs` 若因状态机超过 800 有效行，按「作业生命周期 / 单张处理 / 输出目标」拆为独立模块，不把新逻辑堆回入口。
- `export.rs` 只保留编排；临时文件生命周期全部进 `export_target.rs`。
- 前端不改；`PhotoAlbum.vue` 零改动。

---

## 11. 测试与门禁

### 11.1 单元

- 临时文件创建：同目录、前缀、随机后缀、拒绝已存在/相对/系统路径/重解析点。
- 授权：错误 job、错误路径、只读授权、过期授权均拒绝；`(photo_export, write)` 单次授权消费即失效；30s 过期后可重新签发。
- 身份绑定：宿主与 worker FileId 不一致拒绝；硬链接/同路径替换/rename 替换注入全部拒绝。
- 写入：批次边界、取消、磁盘满、sync 失败、close 失败、取消发生在 sync 中。
- 单文件容器：单张损坏跳过、分类帧、尾部计数、v3/v4；`total_bytes` 截断检测。
- 原图/多文件：哈希不符删除临时文件、失败隔离、名称去重；崩溃残留立即重导。
- 宿主：rename 原子性、失败清理、残留清理、审计；与 `WRITE_MUTEX` 下其他原子写并发验证。
- 基础设施：H1 万张目录扫描次数、H2 崩溃残留重导、H4 截断检测、授权过期、worker 崩溃清理、同目标并发。

### 11.2 集成与端到端

1. 单文件导出 → 解析预览 → 还原 → 与原照片逐字节一致（含分类）。
2. 多文件导出 → 逐文件还原一致。
3. 原图导出 → 逐字节等于源文件。
4. 损坏照片混入：单文件跳过该张且容器可还原其余；多文件仅该文件失败。
5. 取消/会话中断：最终目标不存在或保持旧版本；临时文件清理。
6. 路径攻击：符号链接、junction、越权目录、目标替换均拒绝。
7. 分类帧 v4 与无分类 v3 兼容。

### 11.3 性能基准

新增受环境变量门控的基准（不进入 CI 默认门禁）：

- 样本：17.73 MB、24.43 MB、100 MB；数量 100 / 1,000 / 10,000。
- 格式：单文件、多文件、原图；冷/热缓存。
- 阶段计时：元数据读取、解密、校验、加密、写盘、sync、rename。
- 指标：墙钟、worker CPU、宿主 CPU、峰值 RSS、IPC 字节数、首字节时间。
- 门禁：首字节不随全库元数据增长；IPC 照片字节为 0；峰值内存与单图同阶；往返字节一致。

---

## 12. 分阶段执行

### P0-A：安全模型与基础设施（先合入、可独立验证）

1. 新增 `(photo_export, write)` 单次授权组合；单文件/逐文件签发与消费测试。
2. 宿主 deny-delete 句柄 + FileId（volume serial + file index）双向校验；worker 共享打开与校验。
3. 临时文件 `share_mode` 排除 `DELETE`；job 级活跃目标表；残留 `AlreadyExists` 删除重试。
4. 共享 `stream` 层目录清理节流；`file_end.total_bytes` 协议字段；rename 错误具体化；rename 接入 `WRITE_MUTEX`。

### P0-B：单文件直写

1. `export_target.rs`（worker/host）+ 协议 target。
2. `venc.rs` 直写接口；`export_job.rs` 移除 preflight/整图缓冲/段事件，改为单图密文帧 + 有界批次直写。
3. `export.rs` 单文件路径接入临时文件、total 校验与 rename。
4. 单文件往返、损坏跳过、取消、崩溃残留、截断检测回归。

### P0-C：多文件与原图直写

1. 逐文件 target 握手与授权。
2. 单遍流式 + 增量哈希；失败删除该文件临时文件。
3. 多文件往返、失败隔离、同目标并发、残留重导回归。

### P0-D：移除旧段路径

1. 删除照片导出的 base64/segment 路径与测试桩。
2. 全量回归 + 1 GB / 1 万张基准，达到第 9 章门禁。

### P1：边界与性能收口

1. 大图单图密文帧峰值验证；若内存预算不达标，评审两遍流式，不引入 scratch。
2. 多文件 fsync/rename 批量策略评估（保持逐文件原子性前提）。
3. 进度粒度、取消延迟与异常清理压测。
4. 性能基准与门禁固化。

### P2：清理与文档

1. 删除已无调用的段导出代码与测试桩。
2. 更新 `DATA_FLOW`、`ARCHITECTURE`、`SECURITY_DESIGN`。
3. 发布前 1 GB / 1 万张实机验收。

**回滚**：改动只涉及导出数据面；回滚代码即可，备份格式与库内数据无迁移。若 P0 上线后发现严重问题，回滚到当前 base64 段路径，不触碰用户已导出的文件。

---

## 13. 风险与备选

| 风险 | 缓解 |
|---|---|
| worker 获得临时文件写权限扩大攻击面 | 精确路径授权、宿主创建、同目录前缀、拒绝重解析点、最终 rename 只在宿主 |
| Windows 文件占用导致 rename 失败 | worker 在 file_end 前显式 close；宿主失败重试/清理；单文件失败不触碰旧目标 |
| 取消与删除竞争 | 批次边界取消、等待 worker 结束、失败清理可重试；残留按龄清理 |
| 删除到活跃暂存 | 句柄 `share_mode` 排除 `DELETE` + job 级活跃目标表；删除失败即视为活跃 |
| TOCTOU/硬链接替换 | 宿主 deny-delete 句柄 + FileId 双向校验；路径 canonicalize 只作辅助 |
| 30s 授权过期 | 授权在 worker 打开前签发；过期可重新签发；不依赖 600s job 写授权 |
| rename 与清藏/原子写交错 | 复用 `WRITE_MUTEX` 或目标级锁；rename 不放宽现有互斥 |
| 大图加密帧缓冲内存 | 不引入 scratch；单图密文帧或两遍流式，基准验证峰值 |
| 多文件仍逐文件 fsync | 保持原子性优先；P1 评估批量策略，不以性能牺牲一致性 |
| 直写绕过现有 stream 审计 | 复用 `audit_export_event`，补充临时文件生命周期审计 |

若安全评审不接受 worker 写临时文件，备选方案为**SHM 环形缓冲**：worker 写共享内存槽，宿主写盘并按槽 ack。该方案仍保留一次内存拷贝，且协议复杂度更高，但可保持「worker 只产出字节、不接触文件」的旧边界。

---

## 14. 评审决策点

1. 是否批准「宿主创建临时文件 + worker 精确授权直写 + 宿主 rename」的核心架构。
2. 是否批准移除导出 preflight（失败改为导出过程中逐张发现，语义仍为跳过失败照片）。
3. venc-single 是否接受「单图加密帧缓冲」作为默认内存上界；若要求 O(块)，改用两遍流式，不引入 scratch。
4. 多文件导出是否接受继续逐文件 fsync/rename（推荐接受，P1 再评估）。
5. 是否接受 P0 完成后以 1 GB 与 1 万张实机基准作为发布门禁。
6. 是否接受临时文件句柄 `share_mode` 排除 `DELETE` + job 级活跃目标表作为直写架构的安全前置（不接受则不能采用直写）。

---

## 15. 对现有落盘链路复核结论的确认

| 编号 | 评审结论 | 判定 | 证据 | 本方案处置 |
|---|---|---|---|---|
| H1 | 多文件导出每次建流全目录扫描，O(n²) | **真实缺陷（严重）** | `export.rs` 每个 `file_begin` 调 `stream_create_blocking`；`stream.rs` 每次都 `cleanup_stale_stream_temps` 全目录枚举 | 新目标管理器在 job 开头清理一次；共享 stream 层加按目录节流 |
| H2 | 崩溃残留使同一文件名最长 24 小时无法重导 | **真实缺陷（严重）** | 暂存名确定 `.verthys-<目标名>.tmp`；`create_new`；清理阈值 24 小时 | 活跃目标表 + `share_mode` 排除 `DELETE`；确认非活跃后删除并重试一次 |
| H2-fix | “活跃会话持有句柄，删除必失败”作为安全依据 | **不成立，必须修正** | Windows 实测：Rust 默认共享模式允许在句柄打开时删除，输出 `remove while open: Ok(())`、`exists while open: false` | 必须显式排除 `DELETE` 共享，或使用活跃表；不得盲目删除 |
| H3 | 单张峰值 3× | **真实缺陷；3× 中仅 1× 是语义必需，另 2× 是实现放大** | `load_plain_chunks` + 整图加密输出 + `into_segments` 副本 | 直写后 original/multiple 单遍流式；single 单图密文帧；不采用 scratch |
| H4 | `file_end` 无总长，截断仍可 rename | **真实加固缺口**（无已复现丢失路径） | `MediaExportPayload` 无 total；宿主只信已写计数 | `file_end` 携带 `total_bytes`；宿主与文件元数据双向比对 |
| H5 | rename 后无父目录 fsync | **真实限制，已接受** | `stream_finalize_blocking` 只 `sync_all` 文件 | 不实现；文档记录“成功持久性以系统缓存刷新为准” |
| H6 | 全局写互斥覆盖 fsync+rename | **真实，低危已接受** | `WRITE_MUTEX` 在 sync 前获取 | 照片导出改为 worker 先 sync、宿主短临界区 rename，缩小影响 |
| H7 | SMB rename 原子性不由本地保证 | **真实限制，已接受** | 现有路径未探测网络共享 | 文档记录，不做探测 |
| H8 | rename 失败错误笼统 | **真实，低危** | 当前映射 `ErrorCode::Internal` | 映射“目标文件可能被占用或只读” |
| H9 | 64 MiB + scratch | **已判定不采用** | 明文落盘/密文搬页/新增失败面 | 维持不采用；O(块) 需求走两遍流式 |

### 15.1 结论

- 评审列出的 3 个主要缺陷中，H1、H2 是真实且可达的缺陷；H5（父目录 fsync）是真实现象但已被接受为残余限制。
- 评审建议的 H2 修法不能按原文实现：Windows/Rust 默认允许删除已打开文件，必须补 `share_mode` 排除 `DELETE` 或活跃目标表，否则会删除正在写入的暂存。
- “内存峰值是‘先校验后出帧’语义的代价”这一表述需要限定：语义要求先校验、允许保留当前照片的 1× 密文帧或采用两遍流式；3× 不是不可避免，另 2× 可由直写消除。
- PHOTO_CATALOG 计划 H3 的“2×”是旧口径；P0 直写后 single 约 1× 密文帧，H3 由本方案取代，需在 H3 行标记 superseded，避免与新方案并存。
- “密文 scratch 没有收益”这一表述过于绝对：它能降低受控峰值并避免依赖系统换页，但会新增写读与失败面，投入产出不成立；结论仍是不采用。
- H4（`total_bytes`）、H8（错误具体化）成本低，纳入本次 P0；H5/H6/H7 维持文档化与接受；H9 仍不采用。

---

## 16. 实施落地记录（P0-A/B/C/D）

已落地：

1. **授权**：新增 `(photo_export, write)` 单次授权（TTL 30s，消费即失效）。单文件在 begin 前签发；多文件/原图在 `file_begin` 后逐文件签发。
2. **临时目标**：宿主 `ExportTemp` 在同目录创建 `.verthys-export-<job>-<index>-<pid>-<rand>.tmp`，保留 deny-delete 句柄（`share_mode` 排除 `DELETE`），记录 FileId；worker `ExportTarget` 消费授权、校验 FileId、顺序写入并 `sync_all`。未提交暂存由 worker Drop 与宿主 abort 双重清理。
3. **协议**：`photo_export_job_begin` 单文件携带 `target_path/target_file_id/target_file_index`；新增 `photo_export_job_target` 回传逐文件目标或 `skip_target`；`file_end` 必带 `total_bytes`；`segment` 与 `data_b64` 已从照片导出路径删除。
4. **单文件**：移除 preflight；每张只读一次元数据；克隆 `VencWriter` 产出当前照片密文帧并增量 BLAKE3，校验通过后才写入真实容器（约 1× 单图密文帧），失败照片不向容器写入任何帧。
5. **原图/多文件**：单遍逐块解密/写入 + 增量 BLAKE3；失败或校验不符删除该文件暂存并只记该张失败。
6. **清理与替换**：`run_export` 每 job 每目录执行一次暂存残留清理；共享 stream 层保留 5 分钟按目录节流；rename 在 `WRITE_MUTEX` 内执行，失败映射“目标文件可能被占用或只读”。
7. **测试**：worker 165 通过（1 忽略），宿主 680 通过（2 忽略）；新增 FileId/授权消费/暂存提交与未提交删除/去重目标/大小不符清理/宿主 deny-delete 并发打开/协议字段等单元用例；`e2e_measure/export_restore.rs` 已同步新协议。

实现偏差（评审确认）：

- 未新增 `venc.rs` 的 `write_*_to<W>` 直写接口。导出路径直接消费现有帧字节写入 `ExportTarget`：原图/多文件按块写入，单文件按当前照片帧写入；内存上界与本文一致，不增加额外 API 复制层。
- `next` 的批次边界取“一张照片/一个文件”而非固定 32 MiB/100 ms。单张上限 100 MiB，取消检查位于照片/文件边界；P1 再评估更细粒度取消延迟。
- 结构按第 10 章约束落地：worker `export_job.rs`（生命周期，353 有效行）、`export_single.rs`（174）、`export_file.rs`（211）、`export_state.rs`（37）、`export_common.rs`（99）、`export_target.rs`（197）；宿主 `export.rs`（705）、`export_naming.rs`（143）、`export_progress.rs`（59）、`export_target.rs`（362）。均低于 800 有效行阈值。

未覆盖：

- 1 GB / 1 万张实机基准（需真实样本与 `VERTHYS_NATIVE_EXPORT_E2E` 环境）；
- 崩溃注入、SMB/网络卷 rename 行为、父目录 fsync（H5/H7 维持接受）；
- 多文件每文件独立 VENC 头仍执行 600k PBKDF2（既有格式语义，本轮不改派生策略），10k 基准需将其计入基线。
