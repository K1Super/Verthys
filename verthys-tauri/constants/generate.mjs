#!/usr/bin/env node
/*
 * generate.mjs — 跨层预算常量生成器
 *
 * 职责：读取单一权威来源（同目录的预算 schema），计算派生量，校验跨层
 *   不变式，产出前端 TS 与 Rust 两侧常量文件。
 *
 * 用法：
 *   node constants/generate.mjs          重新生成两侧常量
 *   node constants/generate.mjs --check  只校验生成物与权威来源一致（CI 门禁）
 *
 * 设计约束：
 *   - 零第三方依赖（仅 node 内置模块），本地与 CI 行为一致；
 *   - 生成物禁止手工编辑：漂移由 --check 检出并让门禁变红；
 *   - 不产出 C 头文件：C 层不消费编译期预算（预算经函数参数传入，由调用方
 *     运行时给定），凭空产出无消费者的常量只会制造新的漂移面。
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const projectRoot = join(here, "..");
const schemaPath = join(here, "photo_budget.schema.json");
const tsOutPath = join(projectRoot, "src", "constants", "photo_budget.generated.ts");
const rsOutPath = join(projectRoot, "photo_budget.rs");

const schema = JSON.parse(readFileSync(schemaPath, "utf8"));
const C = schema.constants;
const L = schema.layouts;

/** base64 编码长度（无换行，按 4 字节对齐向上取整） */
const b64Len = (raw) => Math.ceil(raw / L.base64_den) * L.base64_num;
/** 单条记录密文 base64 长度：明文 JSON + 盐 + nonce + 认证标签 */
const recordB64 = (plainChars, cryptoOverhead) =>
  b64Len(plainChars + cryptoOverhead);

const derived = {
  scan_batch_max_bytes: Math.floor(
    (C.shm_default_size * C.scan_batch_waterline_num) / C.scan_batch_waterline_den,
  ),
  // 批量枚举单批可承载的数据预算（base64 长度合计）：与单条写入上限同值——
  // 写入侧允许的最大单条记录经取回再编码后必须仍可单独返回；多记录聚合由
  // worker 按本预算截批并以游标续批（详见 worker 侧 build_enum_batch）
  enum_response_data_budget: C.ipc_max_payload,
  meta_record_b64_max: recordB64(
    C.photo_thumb_max_chars + C.meta_index_overhead_chars,
    L.meta_crypto_overhead,
  ),
  // 照片存储分块口径：记录密文上限必须按实际写入的 4MiB 块推导，
  // 不能沿用 VENC 帧/旧路径的 1MiB 分片口径。
  // chunk_crypto_overhead 是整条分片密文的附加长度，不是单一 AEAD 认证标签：
  // 内容域标签 6 + 分片头 28 + nonce 24 + 认证标签 16 = 74 字节。
  chunk_record_b64_max: recordB64(C.photo_chunk_size, L.chunk_crypto_overhead),
  max_legal_response_line: Math.floor((C.ipc_max_payload / L.base64_den) * L.base64_num) + L.json_frame_overhead,
  // 索引瘦身布局的索引明文上界：逐块项已移入块集记录，索引只含展示字段与聚合引用
  // （名称最坏 JSON 转义 + 固定字段 + 缩略图/块集引用与包裹密钥）
  photo_index_plain_max:
    C.max_record_name_bytes * 2 + C.meta_fixed_plain_bytes + C.meta_ref_bytes,
  // 块集记录明文上界：按最大照片的最坏分块数推导（逐块引用 + 逐块哈希）。
  // 这里刻意使用 1MiB 兼容口径而不是 4MiB 写入口径：存量 1MiB 块集的项数
  // 是新写入的 4 倍，上界必须同时容纳两类数据，不能把写入口径当成读取上界。
  chunk_set_plain_max: (() => {
    const chunks = Math.ceil(C.photo_max_bytes / C.payload_chunk_size);
    return chunks * (C.chunk_ref_bytes + C.chunk_hash_bytes) + C.chunk_set_fixed_plain_bytes;
  })(),
};
derived.photo_index_record_b64_max = recordB64(
  derived.photo_index_plain_max,
  L.meta_crypto_overhead,
);
derived.chunk_set_record_b64_max = recordB64(
  derived.chunk_set_plain_max,
  L.meta_crypto_overhead,
);
/* 单批块上传的实际载荷上限由运行期按字节预算切批；条数上限与字节上限
 * 相互独立。此处取二者较小值，既允许“多张小图合并为一批”，又保证
 * 最坏情况不越过单次 IPC 载荷。 */
derived.chunk_batch_b64_max = Math.min(
  derived.chunk_record_b64_max * C.max_chunks_per_ipc,
  C.ipc_max_payload - L.json_frame_overhead,
);

const checks = [
  {
    name: "扫描取批预算 + 单条最大内联记录 + 段内固定开销 不超过共享内存段容量",
    ok:
      derived.scan_batch_max_bytes + C.scan_index_inline_max + C.scan_shm_overhead_bytes
      <= C.shm_default_size,
  },
  {
    name: "含缩略图的元数据记录密文 可被扫描缓存承载（不超过缓存管控阈值）",
    ok: derived.meta_record_b64_max <= C.datab64_cache_max,
  },
  {
    name: "扫描缓存管控阈值 不超过后端索引投影内联阈值（请求值不被后端夹紧）",
    ok: C.datab64_cache_max <= C.scan_index_inline_max,
  },
  {
    name: "最大合法响应行 落在 worker 写侧行上限内",
    ok: derived.max_legal_response_line <= C.ipc_max_response_line,
  },
  {
    name: "最大合法响应行 落在主进程读取行上限内",
    ok: derived.max_legal_response_line <= C.ipc_max_line,
  },
  {
    name: "单批块上传（base64 口径）+ JSON 头 不超过单次载荷上限",
    ok:
      derived.chunk_batch_b64_max + L.json_frame_overhead
      <= C.ipc_max_payload,
  },
  {
    name: "单次载荷上限 + JSON 头 落在 worker 请求行上限内",
    ok: C.ipc_max_payload + L.json_frame_overhead <= C.ipc_max_request_line,
  },
  {
    name: "索引瘦身布局的索引密文 可被扫描缓存承载（列表渲染零 IPC 的前提）",
    ok: derived.photo_index_record_b64_max <= C.datab64_cache_max,
  },
  {
    name: "块集记录密文 可被扫描缓存承载（查看原图/导出零 IPC 的前提）",
    ok: derived.chunk_set_record_b64_max <= C.datab64_cache_max,
  },
  {
    name: "缩略图记录密文 可被扫描缓存承载",
    ok:
      recordB64(
        Math.floor((C.photo_thumb_max_chars * 3) / 4),
        L.meta_crypto_overhead,
      ) <= C.datab64_cache_max,
  },
  {
    name: "批量枚举单批数据预算 + JSON 头 落在 worker 响应行上限内",
    ok:
      derived.enum_response_data_budget + L.json_frame_overhead
      <= C.ipc_max_response_line,
  },
  {
    name: "照片存储分块 不超过 C 层单块明文上限",
    ok: C.photo_chunk_size <= C.chunk_plain_max,
  },
  {
    name: "单条 4MiB 块密文 + JSON 头 不超过单次载荷上限",
    ok:
      derived.chunk_record_b64_max + L.json_frame_overhead
      <= C.ipc_max_payload,
  },
  {
    name: "至少两块 4MiB 块密文可同批装入单次载荷",
    ok:
      derived.chunk_record_b64_max * 2 + L.json_frame_overhead
      <= C.ipc_max_payload,
  },
  {
    name: "单文件块大小 不超过单条载荷上限一半",
    ok: C.max_file_chunk_size <= Math.floor(C.ipc_max_payload / 2),
  },
  {
    name: "导出分片 不超过单次载荷上限一半",
    ok: C.write_file_chunk_bytes <= Math.floor(C.ipc_max_payload / 2),
  },
  {
    name: "单文件体量上限（统一口径） 不小于 导出分片（否则任何导出都无法开始）",
    ok: C.user_file_size_limit >= C.write_file_chunk_bytes,
  },
  {
    name: "会话结束超时 大于 会话开始超时",
    ok: C.session_end_timeout_ms > C.session_begin_timeout_ms,
  },
  {
    name: "视频分块 不超过 C 层单块明文上限",
    ok: C.video_chunk_size <= C.chunk_plain_max,
  },
  {
    name: "视频块数上限 等于 单视频上限 / 分块大小（整除）",
    ok:
      C.video_max_bytes % C.video_chunk_size === 0
      && C.video_max_chunks === C.video_max_bytes / C.video_chunk_size,
  },
  {
    name: "播放单次 Range 响应上限 不超过视频分块",
    ok: C.video_range_max_bytes <= C.video_chunk_size,
  },
  {
    name: "媒体索引明文上限 可容纳最大视频的逐块引用与哈希",
    ok:
      C.media_index_plain_max
      >= C.video_max_chunks * (C.chunk_ref_bytes + C.chunk_hash_bytes)
        + C.chunk_set_fixed_plain_bytes,
  },
  {
    name: "VENC 媒体单项上限 与视频单文件上限同源",
    ok: C.venc_media_max_item_bytes === C.video_max_bytes,
  },
  {
    name: "VENC 媒体单帧上限 可容纳 8MiB 视频块与分片开销",
    ok: C.venc_media_max_frame_bytes >= C.video_chunk_size + L.chunk_crypto_overhead,
  },
  {
    name: "VENC 媒体容器上限 不小于单项上限",
    ok: C.venc_media_max_container_bytes >= C.venc_media_max_item_bytes,
  },
  {
    name: "暂存单块明文 与视频分块同源",
    ok: C.staged_chunk_plaintext === C.video_chunk_size,
  },
  {
    name: "暂存字节上限 精确等于 64MiB + 64KiB",
    ok: C.staged_max_bytes === 64 * 1024 * 1024 + 64 * 1024,
  },
  {
    name: "视频一批 8 块密文 落在暂存字节上限内",
    ok:
      C.video_upload_batch * (C.video_chunk_size + L.chunk_crypto_overhead)
      <= C.staged_max_bytes,
  },
  {
    name: "照片一批 16 块密文 落在暂存字节上限内",
    ok:
      C.photo_upload_batch * (C.photo_chunk_size + L.chunk_crypto_overhead)
      <= C.staged_max_bytes,
  },
  {
    name: "照片批次 不超过暂存块数上限",
    ok: C.photo_upload_batch <= C.staged_max_chunks,
  },
  {
    name: "视频批次 小于暂存块数上限（第 9 块必须被拒绝）",
    ok: C.video_upload_batch < C.staged_max_chunks,
  },
  {
    name: "视频读取段容量 等于 头部 + 视频块 + 认证块",
    ok: C.video_read_shm_size === 64 + C.video_chunk_size + 32,
  },
];

const failures = checks.filter((c) => !c.ok);
if (failures.length > 0) {
  console.error("[常量生成] 跨层不变式校验失败，拒绝生成：");
  for (const f of failures) console.error(`  - ${f.name}`);
  process.exit(1);
}

/** Rust 整数书写：千位下划线分隔，提升可读性 */
const rs = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, "_");

/** 生成物文件头：单一权威来源提示（注释仅描述本文件的生成属性） */
const header = (title, extraLines = []) =>
  [
    `/* ${title}`,
    " *",
    " * 本文件为生成物：由跨层预算常量生成器按单一权威来源产出，禁止手工编辑。",
    " * 修改预算请改权威来源并重新生成；门禁会校验生成物与来源一致。",
    ...extraLines.map((l) => (l ? ` * ${l}` : " *")),
    " */",
  ].join("\n");

const tsContent = `${header("photo_budget.generated.ts — 跨层预算常量（前端侧）")}

/** 扫描缓存 dataB64 管控阈值（字节）：超过仅缓存索引，数据置空按需 IPC 取回 */
export const DATAB64_CACHE_MAX_BYTES = ${C.datab64_cache_max};

/** 单次 IPC 载荷上限（字节，base64 编码后的字符数口径） */
export const MAX_IPC_PAYLOAD_BYTES = ${C.ipc_max_payload};

/** 单次块上传的块数上限 */
export const MAX_CHUNKS_PER_IPC = ${C.max_chunks_per_ipc};

/** VENC 容器帧与旧路径兼容的数据分片大小（字节），不是照片存储分块 */
export const PAYLOAD_CHUNK_SIZE_BYTES = ${C.payload_chunk_size};

/** 照片存储分块大小（字节）：导入分块与块记录上限的唯一口径 */
export const PHOTO_CHUNK_SIZE_BYTES = ${C.photo_chunk_size};

/** 批量枚举单批数据预算（字节，base64 长度合计）：worker 按此截批并以游标续批 */
export const ENUM_RESPONSE_DATA_BUDGET_BYTES = ${derived.enum_response_data_budget};

/** 单文件分块大小（字节）：FileVerthys 分块模型的分片口径 */
export const MAX_FILE_CHUNK_SIZE_BYTES = ${C.max_file_chunk_size};

/** 照片单文件上限（字节）：导入闸门按此拒绝超限文件 */
export const PHOTO_MAX_BYTES = ${C.photo_max_bytes};

/** 视频存储分块大小（字节） */
export const VIDEO_CHUNK_SIZE_BYTES = ${C.video_chunk_size};

/** 视频单文件上限（字节） */
export const VIDEO_MAX_BYTES = ${C.video_max_bytes};

/** 视频最大块数 */
export const VIDEO_MAX_CHUNKS = ${C.video_max_chunks};

/** 单次播放 Range 响应上限（字节） */
export const VIDEO_RANGE_MAX_BYTES = ${C.video_range_max_bytes};

/** 媒体索引明文上限（字节） */
export const MEDIA_INDEX_PLAIN_MAX_BYTES = ${C.media_index_plain_max};

/** 视频 1280px 预览 JPEG 上限（字节） */
export const VIDEO_PREVIEW_JPEG_MAX_BYTES = ${C.video_preview_jpeg_max};

/** VENC 媒体版本容器上限（字节） */
export const VENC_MEDIA_MAX_CONTAINER_BYTES = ${C.venc_media_max_container_bytes};

/** VENC 媒体版本单帧上限（字节） */
export const VENC_MEDIA_MAX_FRAME_BYTES = ${C.venc_media_max_frame_bytes};

/** VENC 媒体版本帧数上限 */
export const VENC_MEDIA_MAX_FRAMES = ${C.venc_media_max_frames};

/** VENC 媒体版本单次备份项目上限 */
export const VENC_MEDIA_MAX_ITEMS = ${C.venc_media_max_items};

/** VENC 媒体版本单项上限（字节） */
export const VENC_MEDIA_MAX_ITEM_BYTES = ${C.venc_media_max_item_bytes};

/** 宿主单批上传块数：视频 */
export const VIDEO_UPLOAD_BATCH = ${C.video_upload_batch};

/** 宿主单批上传块数：照片 */
export const PHOTO_UPLOAD_BATCH = ${C.photo_upload_batch};

/** 单文件体量上限（字节）：用户授权文件读写（含分片）与单文件导出的统一上限 */
export const USER_FILE_SIZE_LIMIT = ${C.user_file_size_limit};

/** 单文件导出累计上限（字节）：与 USER_FILE_SIZE_LIMIT 同源（同一上限的两个消费名） */
export const MAX_EXPORT_SINGLE_BYTES = ${C.user_file_size_limit};

/** 落盘 flush 链重试次数上限 */
export const FLUSH_MAX_RETRIES = ${C.flush_max_retries};

/** 落盘 flush 链重试退避（毫秒） */
export const FLUSH_RETRY_BACKOFF_MS = ${C.flush_retry_backoff_ms};

/** 落盘校验（结构自查）超时（毫秒） */
export const FLUSH_VERIFY_TIMEOUT_MS = ${C.flush_verify_timeout_ms};

/** 导入会话开始阶段超时（毫秒） */
export const SESSION_BEGIN_TIMEOUT_MS = ${C.session_begin_timeout_ms};

/** 导入会话结束阶段超时（毫秒） */
export const SESSION_END_TIMEOUT_MS = ${C.session_end_timeout_ms};

/** 导入会话强制清理超时（毫秒） */
export const SESSION_FORCE_CLOSE_TIMEOUT_MS = ${C.session_force_close_timeout_ms};
`;

const rsContent = `${header("photo_budget.rs — 跨层预算常量（主进程与 worker 同源）", [
  "",
  "引入方式：与共享内存协议契约同源，主进程与 worker 各自 include! 引入本文件，",
  "使跨进程预算常量为单一定义，改权威来源后两端同步重编译。",
  "",
  "命名前缀 PB_：预算常量，避免与协议契约既有常量重名。",
])}

/// 共享内存段容量（字节）：扫描通道单批传输窗口
pub const PB_SHM_DEFAULT_SIZE: u64 = ${rs(C.shm_default_size)};

/// 扫描单批取数预算（字节，名称 + 数据合计）：段容量水位线，越过即收批
pub const PB_SCAN_BATCH_MAX_BYTES: u64 = ${rs(derived.scan_batch_max_bytes)};

/// 段内固定开销预留（字节）：头部 + 索引条目表 + 载荷认证块
pub const PB_SCAN_SHM_OVERHEAD_BYTES: u64 = ${rs(C.scan_shm_overhead_bytes)};

/// 索引投影内联阈值上限（字节）：后端接受的单条内联记录上限
pub const PB_SCAN_INDEX_INLINE_MAX_BYTES: u64 = ${rs(C.scan_index_inline_max)};

/// 扫描缓存数据管控阈值（字节）
pub const PB_DATAB64_CACHE_MAX_BYTES: u64 = ${rs(C.datab64_cache_max)};

/// 缩略图 base64 字符上限
pub const PB_PHOTO_THUMB_MAX_CHARS: u64 = ${rs(C.photo_thumb_max_chars)};

/// 元数据 JSON 非缩略图部分的字符预算（名称与引用等）
pub const PB_META_INDEX_OVERHEAD_CHARS: u64 = ${rs(C.meta_index_overhead_chars)};

/// 元数据记录密文 base64 长度上限：与缓存管控阈值相等（缩略图可被缓存承载）
pub const PB_META_RECORD_B64_MAX: u64 = ${rs(derived.meta_record_b64_max)};

/// 索引瘦身布局的索引明文上界（字节）
pub const PB_PHOTO_INDEX_PLAIN_MAX: u64 = ${rs(derived.photo_index_plain_max)};

/// 索引瘦身布局的索引密文 base64 长度上界（须落在缓存管控阈值内）
pub const PB_PHOTO_INDEX_RECORD_B64_MAX: u64 = ${rs(derived.photo_index_record_b64_max)};

/// 块集记录明文上界（字节）
pub const PB_CHUNK_SET_PLAIN_MAX: u64 = ${rs(derived.chunk_set_plain_max)};

/// 块集记录密文 base64 长度上界（须落在缓存管控阈值内）
pub const PB_CHUNK_SET_RECORD_B64_MAX: u64 = ${rs(derived.chunk_set_record_b64_max)};

/// 单次 IPC 载荷上限（字节，base64 编码后的字符数口径）
pub const PB_IPC_MAX_PAYLOAD_BYTES: u64 = ${rs(C.ipc_max_payload)};

/// 单次块上传的块数上限
pub const PB_MAX_CHUNKS_PER_IPC: u64 = ${rs(C.max_chunks_per_ipc)};

/// VENC 容器帧与旧路径兼容的数据分片大小（字节）
pub const PB_PAYLOAD_CHUNK_SIZE_BYTES: u64 = ${rs(C.payload_chunk_size)};

/// 照片存储分块大小（字节）：导入分块与块记录上限的唯一口径
pub const PB_PHOTO_CHUNK_SIZE_BYTES: u64 = ${rs(C.photo_chunk_size)};

/// 照片单文件上限（字节）：产品边界，不是样本尺寸
pub const PB_PHOTO_MAX_BYTES: u64 = ${rs(C.photo_max_bytes)};

/// C 层单块明文上限（字节）：视频分块准入校验
pub const PB_CHUNK_PLAIN_MAX_BYTES: u64 = ${rs(C.chunk_plain_max)};

/// 视频存储分块大小（字节）
pub const PB_VIDEO_CHUNK_SIZE_BYTES: u64 = ${rs(C.video_chunk_size)};

/// 视频单文件上限（字节）
pub const PB_VIDEO_MAX_BYTES: u64 = ${rs(C.video_max_bytes)};

/// 视频最大块数
pub const PB_VIDEO_MAX_CHUNKS: u64 = ${rs(C.video_max_chunks)};

/// 单次播放 Range 响应上限（字节）
pub const PB_VIDEO_RANGE_MAX_BYTES: u64 = ${rs(C.video_range_max_bytes)};

/// 媒体索引明文上限（字节）
pub const PB_MEDIA_INDEX_PLAIN_MAX_BYTES: u64 = ${rs(C.media_index_plain_max)};

/// 视频 1280px 预览 JPEG 上限（字节）
pub const PB_VIDEO_PREVIEW_JPEG_MAX_BYTES: u64 = ${rs(C.video_preview_jpeg_max)};

/// VENC 媒体版本容器上限（字节）
pub const PB_VENC_MEDIA_MAX_CONTAINER_BYTES: u64 = ${rs(C.venc_media_max_container_bytes)};

/// VENC 媒体版本单帧上限（字节）
pub const PB_VENC_MEDIA_MAX_FRAME_BYTES: u64 = ${rs(C.venc_media_max_frame_bytes)};

/// VENC 媒体版本帧数上限
pub const PB_VENC_MEDIA_MAX_FRAMES: u64 = ${rs(C.venc_media_max_frames)};

/// VENC 媒体版本单次备份项目上限
pub const PB_VENC_MEDIA_MAX_ITEMS: u64 = ${rs(C.venc_media_max_items)};

/// VENC 媒体版本单项上限（字节）
pub const PB_VENC_MEDIA_MAX_ITEM_BYTES: u64 = ${rs(C.venc_media_max_item_bytes)};

/// 暂存块数上限（单 job）
pub const PB_STAGED_MAX_CHUNKS: u64 = ${rs(C.staged_max_chunks)};

/// 暂存字节上限（单 job）
pub const PB_STAGED_MAX_BYTES: u64 = ${rs(C.staged_max_bytes)};

/// 暂存单块明文上限（字节）
pub const PB_STAGED_CHUNK_PLAINTEXT: u64 = ${rs(C.staged_chunk_plaintext)};

/// 宿主单批上传块数：视频
pub const PB_VIDEO_UPLOAD_BATCH: u64 = ${rs(C.video_upload_batch)};

/// 宿主单批上传块数：照片
pub const PB_PHOTO_UPLOAD_BATCH: u64 = ${rs(C.photo_upload_batch)};

/// 视频读取共享内存段容量（字节）：头部 + 视频块 + 认证块
pub const PB_VIDEO_READ_SHM_SIZE: u64 = ${rs(C.video_read_shm_size)};

/// 单批块上传载荷上限（字节，base64 口径）
pub const PB_MAX_CHUNK_BATCH_B64: u64 = ${rs(derived.chunk_batch_b64_max)};

/// 单条记录 chunk 密文 base64 长度上限
pub const PB_CHUNK_RECORD_B64_MAX: u64 = ${rs(derived.chunk_record_b64_max)};

/// 最大合法响应行（字节）：单条载荷上限再编码一次 + JSON 头
pub const PB_MAX_LEGAL_RESPONSE_LINE: u64 = ${rs(derived.max_legal_response_line)};

/// worker 请求行上限（字节）
pub const PB_IPC_MAX_REQUEST_LINE_BYTES: u64 = ${rs(C.ipc_max_request_line)};

/// worker 响应行上限（字节，写侧自我约束）
pub const PB_IPC_MAX_RESPONSE_LINE_BYTES: u64 = ${rs(C.ipc_max_response_line)};

/// 主进程读取行上限（字节，读侧兜底）
pub const PB_IPC_MAX_LINE_BYTES: u64 = ${rs(C.ipc_max_line)};

/// JSON 帧固定开销预留（字节）
pub const PB_JSON_FRAME_OVERHEAD_BYTES: u64 = ${rs(L.json_frame_overhead)};

/// 批量枚举单批数据预算（字节，base64 长度合计）：worker 按此截批并以游标续批
pub const PB_ENUM_RESPONSE_DATA_BUDGET_BYTES: u64 = ${rs(derived.enum_response_data_budget)};

/// 单文件分块大小（字节）
pub const PB_MAX_FILE_CHUNK_SIZE_BYTES: u64 = ${rs(C.max_file_chunk_size)};

/// 记录名长度上限（字节）
pub const PB_MAX_RECORD_NAME_BYTES: u64 = ${rs(C.max_record_name_bytes)};

/// 流式导出单次追加分片上限（字节）
pub const PB_WRITE_FILE_CHUNK_BYTES: u64 = ${rs(C.write_file_chunk_bytes)};

/// 单文件体量上限（字节）：用户授权文件读写（含分片）与单文件导出的统一上限
pub const PB_USER_FILE_SIZE_LIMIT: u64 = ${rs(C.user_file_size_limit)};

/// 单文件导出累计上限（字节）：与 PB_USER_FILE_SIZE_LIMIT 同源（同一上限的两个消费名）
pub const PB_MAX_EXPORT_SINGLE_BYTES: u64 = ${rs(C.user_file_size_limit)};

/* 落盘与导入会话超时属前端语义，由前端生成物承载并消费，
   不在本文件发射，避免无消费者常量沉淀。 */

/// 编译期不变式断言（const 上下文 panic 即编译错误，锚点行号即失败断言）
const fn pb_assert(cond: bool) {
    if !cond {
        panic!("photo budget invariant violated");
    }
}

const _: () = {
    pb_assert(
        PB_SCAN_BATCH_MAX_BYTES + PB_SCAN_INDEX_INLINE_MAX_BYTES + PB_SCAN_SHM_OVERHEAD_BYTES
            <= PB_SHM_DEFAULT_SIZE,
    );
    pb_assert(PB_META_RECORD_B64_MAX <= PB_DATAB64_CACHE_MAX_BYTES);
    pb_assert(PB_DATAB64_CACHE_MAX_BYTES <= PB_SCAN_INDEX_INLINE_MAX_BYTES);
    pb_assert(PB_MAX_LEGAL_RESPONSE_LINE <= PB_IPC_MAX_RESPONSE_LINE_BYTES);
    pb_assert(PB_MAX_LEGAL_RESPONSE_LINE <= PB_IPC_MAX_LINE_BYTES);
    pb_assert(PB_MAX_CHUNK_BATCH_B64 + PB_JSON_FRAME_OVERHEAD_BYTES <= PB_IPC_MAX_PAYLOAD_BYTES);
    pb_assert(PB_IPC_MAX_PAYLOAD_BYTES + PB_JSON_FRAME_OVERHEAD_BYTES <= PB_IPC_MAX_REQUEST_LINE_BYTES);
    pb_assert(PB_PHOTO_INDEX_RECORD_B64_MAX <= PB_DATAB64_CACHE_MAX_BYTES);
    pb_assert(PB_CHUNK_SET_RECORD_B64_MAX <= PB_DATAB64_CACHE_MAX_BYTES);
    pb_assert(
        PB_ENUM_RESPONSE_DATA_BUDGET_BYTES + PB_JSON_FRAME_OVERHEAD_BYTES
            <= PB_IPC_MAX_RESPONSE_LINE_BYTES,
    );
    pb_assert(PB_PHOTO_CHUNK_SIZE_BYTES <= 16 * 1024 * 1024);
    pb_assert(PB_CHUNK_RECORD_B64_MAX + PB_JSON_FRAME_OVERHEAD_BYTES <= PB_IPC_MAX_PAYLOAD_BYTES);
    pb_assert(PB_CHUNK_RECORD_B64_MAX * 2 + PB_JSON_FRAME_OVERHEAD_BYTES <= PB_IPC_MAX_PAYLOAD_BYTES);
    pb_assert(PB_MAX_FILE_CHUNK_SIZE_BYTES <= PB_IPC_MAX_PAYLOAD_BYTES / 2);
    pb_assert(PB_WRITE_FILE_CHUNK_BYTES <= PB_IPC_MAX_PAYLOAD_BYTES / 2);
    pb_assert(PB_MAX_EXPORT_SINGLE_BYTES >= PB_WRITE_FILE_CHUNK_BYTES);
    // 统一口径：读写上限与导出上限必须同源（任一漂移即编译失败）
    pb_assert(PB_MAX_EXPORT_SINGLE_BYTES == PB_USER_FILE_SIZE_LIMIT);
    // 视频分块、块数与媒体索引/暂存预算
    pb_assert(PB_VIDEO_CHUNK_SIZE_BYTES <= PB_CHUNK_PLAIN_MAX_BYTES);
    pb_assert(PB_VIDEO_MAX_BYTES.is_multiple_of(PB_VIDEO_CHUNK_SIZE_BYTES));
    pb_assert(PB_VIDEO_MAX_CHUNKS == PB_VIDEO_MAX_BYTES / PB_VIDEO_CHUNK_SIZE_BYTES);
    pb_assert(PB_VIDEO_RANGE_MAX_BYTES <= PB_VIDEO_CHUNK_SIZE_BYTES);
    pb_assert(PB_VENC_MEDIA_MAX_ITEM_BYTES == PB_VIDEO_MAX_BYTES);
    pb_assert(PB_VENC_MEDIA_MAX_FRAME_BYTES >= PB_VIDEO_CHUNK_SIZE_BYTES + 74);
    pb_assert(PB_VENC_MEDIA_MAX_CONTAINER_BYTES >= PB_VENC_MEDIA_MAX_ITEM_BYTES);
    pb_assert(PB_STAGED_CHUNK_PLAINTEXT == PB_VIDEO_CHUNK_SIZE_BYTES);
    pb_assert(PB_STAGED_MAX_BYTES == 64 * 1024 * 1024 + 64 * 1024);
    pb_assert(PB_STAGED_MAX_BYTES >= PB_VIDEO_UPLOAD_BATCH * (PB_VIDEO_CHUNK_SIZE_BYTES + 74));
    pb_assert(PB_STAGED_MAX_BYTES >= PB_PHOTO_UPLOAD_BATCH * (PB_PHOTO_CHUNK_SIZE_BYTES + 74));
    pb_assert(PB_STAGED_MAX_CHUNKS == PB_PHOTO_UPLOAD_BATCH);
    pb_assert(PB_VIDEO_UPLOAD_BATCH < PB_STAGED_MAX_CHUNKS);
    pb_assert(PB_VIDEO_READ_SHM_SIZE == 64 + PB_VIDEO_CHUNK_SIZE_BYTES + 32);
};
`;

const outputs = [
  { path: tsOutPath, content: tsContent, label: "前端 TS 常量" },
  { path: rsOutPath, content: rsContent, label: "Rust 同源常量" },
];

if (process.argv.includes("--check")) {
  let drift = false;
  for (const out of outputs) {
    let current = null;
    try {
      current = readFileSync(out.path, "utf8");
    } catch {
      current = null;
    }
    // Windows 检出可能应用 CRLF；行尾差异不构成生成物漂移。
    const normalized = current === null ? null : current.replace(/\r\n/g, "\n");
    if (normalized !== out.content) {
      drift = true;
      console.error(
        `[常量生成] 生成物与权威来源不一致：${out.label}（${relative(projectRoot, out.path)}）`,
      );
    }
  }
  if (drift) {
    console.error("[常量生成] 请运行 node constants/generate.mjs 重新生成并提交生成物");
    process.exit(1);
  }
  console.log("[常量生成] 校验通过：生成物与权威来源一致");
  process.exit(0);
}

for (const out of outputs) {
  writeFileSync(out.path, out.content, "utf8");
  console.log(`[常量生成] 已写出${out.label}：${relative(projectRoot, out.path)}`);
}
for (const c of checks) console.log(`[常量生成] 不变式通过：${c.name}`);