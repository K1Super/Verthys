/*
 * types/verthys.ts — Verthys IPC 层统一类型定义
 *
 * 与后端 Rust 结构体严格对齐，字段名保持 snake_case（Tauri 自动映射）
 */
import type { PhotoCatalog, PhotoCatalogInput } from "../lib/photo/photo_catalog";

export type { PhotoCatalog, PhotoCatalogInput };

/** 回退锚点条目（与宿主 AnchorInfo / worker AnchorEntry 对齐） */
export interface AnchorInfo {
  uuid: string;
  generation: number;
  /**
   * unknown / active / dead / tampered
   *
   * active 只表示 TPM 见证密钥存在且指纹匹配，不代表容器文件仍然存在；
   * 容器是否存在以扫描证据为准。
   */
  witness: string;
}

/** 批量释放的单条结果（与宿主 AnchorReleaseOutcome 对齐） */
export interface AnchorReleaseOutcome {
  uuid: string;
  /** true=本次删除条目；false=条目不存在（仍幂等清理见证） */
  released: boolean;
  /** true=该 UUID 的见证键删除失败 */
  cleanup_failed: boolean;
}

/** 扫描到的单个 UUID 及其路径证据（同一 UUID 可对应多个容器副本） */
export interface AnchorScanEntry {
  uuid: string;
  paths: string[];
  /**
   * 路径数超过单锚点展示上限，列表只保留前若干条。
   *
   * 只描述证据展示完整性；该 UUID 已被找到，不代表目录遍历被截断。
   */
  capped: boolean;
}

/** 单个扫描位置的覆盖率与状态 */
export interface AnchorScanRootReport {
  path: string;
  /** file / dir */
  kind: string;
  /** container / recent / custom / volume */
  source: string;
  available: boolean;
  last_success_at: number;
  last_attempt_at: number;
  files_seen: number;
  matched_count: number;
  permission_errors: number;
  other_errors: number;
  truncated: boolean;
  /** 本次扫描因预算用尽未尝试该位置，证据沿用上次快照 */
  deferred: boolean;
  entry_count: number;
}

/** 容器扫描摘要；路径仅用于本次展示，不进入审计 */
export interface AnchorScanResult {
  entries: AnchorScanEntry[];
  roots: AnchorScanRootReport[];
  files_seen: number;
  matched_count: number;
  /** 目录遍历被预算、取消或读取错误截断；单 UUID 证据展示上限不计入 */
  truncated: boolean;
  /** 本次扫描不完整：预算用尽、位置不可用或遍历被截断 */
  partial: boolean;
  permission_errors: number;
  other_errors: number;
  scanned_at: number;
  /** 全盘扫描的最大目录层级（从盘符根算起；自定义位置更深） */
  depth: number;
  /** 本次结果是否来自持久化缓存（true 表示未实际遍历磁盘） */
  cached: boolean;
}

/** 扫描进度（长时间全量扫描逐目标推送） */
export interface AnchorScanProgress {
  phase: string;
  roots_total: number;
  roots_done: number;
  current_path: string;
  files_seen: number;
  matched_count: number;
  partial: boolean;
}

/** 存储统计（非敏感计数；与后端 StorageStatsEntry 对齐） */
export interface StorageStats {
  file_size: number;
  data_end: number;
  live_tree_bytes: number;
  live_segment_bytes: number;
  live_bytes: number;
  reclaimable_bytes: number;
  record_count: number;
  file_count: number;
  chunk_count: number;
}

/** 后端统一响应（脱敏：仅返回操作结果与必要数据，不含密钥/句柄） */
export interface VerthysResponse {
  ok: boolean;
  op: string;
  id?: number;
  rtype?: number;
  name?: string;
  data?: string; // base64 编码的二进制数据
  error?: string;
  /** 结构化错误码（前端按码分支控制流与引导文案，不做文案判定） */
  error_code?: string | null;
  /** 锁定/限流的建议等待秒数（仅 0x0A / 0x1D 等锁定类错误返回） */
  retry_after_secs?: number | null;
  /** 批量枚举记录列表（仅 enumerate_records 操作返回） */
  records?: VerthysRecordEntry[];
  /** 改钥清理结果：新记录已落盘但旧记录未删除干净（仅 change_global_key 返回） */
  cleanup_pending?: boolean;
  /** 摘要扫描记录列表（仅 scan_summary_open / scan_summary_next 操作返回） */
  summary_records?: VerthysSummaryEntry[];
  /** 游标是否已遍历结束（scan_open / scan_next 返回） */
  exhausted?: boolean;
  /** 共享内存名称（scan_open 返回） */
  shm_name?: string;
  /** 共享内存总大小（字节） */
  shm_size?: number;
  /** 共享内存中本次返回的记录数 */
  record_count?: number;
  /** 扫描批内解密失败/索引不一致的记录 ID（仅 scan_open / scan_next 返回） */
  failed_ids?: number[];
  /* 解锁响应内联全局主密钥探测结果
   *   worker 解锁成功后进程内一次性完成 has_record + find_lid + get_record，
   *   结果内联到 unlock 响应三字段，避免前端多次 IPC 往返。
   *
   * 健壮性契约（前端据此决策）：
   *   - has_global_key=true + global_key_id + global_key_record → 命中且读取成功
   *   - has_global_key=true + global_key_id（无 record）        → 命中 lid 但读取失败
   *   - has_global_key=false                                    → 确认无全局密钥记录
   *   - has_global_key 缺失（undefined）                        → 探测异常，前端回退 findGlobalKeyRecord */
  /** 是否存在全局主密钥记录（仅 unlock 操作返回） */
  has_global_key?: boolean;
  /** 全局主密钥记录的 lid（仅 unlock 操作且 has_global_key=true 时返回） */
  global_key_id?: number;
  /** 全局主密钥记录数据 base64（仅 unlock 操作且 has_global_key=true 时返回） */
  global_key_record?: string;
  /* 防御闭环状态报告（仅 security_status 操作返回）
   *
   * 与后端 Rust controller::types::SecurityStatusReport 严格对齐
   * （字段名保持 snake_case）。防御状态为进程级事实，锁定态亦可查询。 */
  security_status?: SecurityStatusReport;
  /** 回退锚点列表（仅 verthys_rollback_anchor_list 返回） */
  anchors?: AnchorInfo[];
  /** 状态文件整体状态（0=absent / 1=ok / 2=corrupt） */
  anchor_state?: number;
  /** 批量释放逐条结果（仅 verthys_rollback_anchor_release_batch 返回） */
  anchor_release_results?: AnchorReleaseOutcome[];
  /** 释放条数汇总（批量释放：released=true 的数量） */
  anchor_released?: number;
  /** 见证清理失败条数汇总（批量释放返回） */
  anchor_cleanup_failed?: number;
  /** 容器扫描结果（仅 verthys_rollback_anchor_scan 返回） */
  anchor_scan?: AnchorScanResult;
  /* 异步批处理流水线 — 批量导入字段
   *
   * 「N 次加密，1 次 IPC 传输」：verthys_add_records_batch 单次 IPC 写入 N 条记录，
   * 返回分配的 verthys ID 列表 + 失败索引 + 检查点信息。WAL 保证断点续传幂等。
   *
   * 字段语义（仅 verthys_add_records_batch / verthys_import_begin / verthys_import_checkpoint 返回）：
   *   - ids：本批次每条记录分配的 verthys ID（0 表示去重跳过或失败）
   *   - batch_id：本批次 ID（从 1 递增，前端据此对齐检查点）
   *   - failed_indices：本批次失败记录的下标列表（加密/入库异常）
   *   - entry_keys：已 committed 的非内容条目键列表（verthys_import_begin / verthys_wal_recover 返回，供生产者续传幂等）
   *   - import_id：导入会话 ID（verthys_import_begin 生成，贯穿整个导入生命周期）
   *   - processed_count：本批次实际处理（含去重跳过）的记录数
   *   - total_count：导入会话累计已 committed 记录数（检查点）
   *   - skipped_count：本批次因哈希去重跳过的记录数 */
  ids?: number[];
  batch_id?: number;
  failed_indices?: number[];
  entry_keys?: string[];
  import_id?: string;
  processed_count?: number;
  total_count?: number;
  skipped_count?: number;
  /* 落盘自查结果（仅 verthys_verify_disk_persist 返回）
   *
   * 由 worker 进程内 C 层持锁句柄自查产生；字段名与后端
   * VerthysResponse 保持一致（snake_case）。前端据此做三态判定。 */
  /** C 端 VerPersistStatus 状态码（0=OK / 1=HEADER / 2=SIZE / 3=WAL / 4=IO / 5=INTERNAL） */
  status_code?: number;
  /* 内容层加密的公开参数（worker 透传，不含原始密钥） */
  /** 文件盐 base64 */
  salt?: string;
  /** 包裹态文件密钥 base64（可落盘） */
  wrapped_key?: string;
  /** 文件块 v2 实际使用的 PBKDF2 迭代次数 */
  iterations?: number;
  /** 记录型块密文内嵌的块序号（仅 chunk 布局解密返回） */
  seq?: number;
  /** 记录型块密文内嵌的块总数（仅 chunk 布局解密返回） */
  total?: number;
  /** 容器文件字节大小 */
  file_size?: number;
  /** 文件修改时间（Unix 毫秒；不可得为 0） */
  mtime_ms?: number;
  /** 磁盘偏移 0 的副本帧头 magic */
  header_magic?: number;
  /** 容器格式版本 */
  header_version?: number;
  /** 一次性恢复码（仅 v4_create 返回；确认后前端必须清零） */
  recovery_code?: string;
  /** PCR 是否已启用（仅 v4_pcr_status 返回） */
  pcr_enabled?: boolean;
  /** PCR 位图（PCR0–23，仅 v4_pcr_status 返回） */
  pcr_select?: number;
  /** keyfile 因子是否已启用（仅 v4_keyfile_status/enable/disable 返回） */
  keyfile_enabled?: boolean;
  /** 当前会话是否由恢复码打开（仅 v4_keyfile_status 返回；恢复会话可重绑/关闭 keyfile） */
  recovery_mode?: boolean;
  /** 模块加密是否已启用（仅 v4_module_status 返回） */
  enabled?: boolean;
  /** 模块本会话是否已解锁（仅 v4_module_status 返回） */
  unlocked?: boolean;
  /** 模块是否已绑定恢复码槽（仅 v4_module_status 返回） */
  has_recovery?: boolean;
  /** 模块是否已删除（仅 v4_module_status 返回） */
  deleted?: boolean;
  /* 全库 DEK 轮换统计（仅 v4_rotate_begin 返回）
   *
   * 与 worker/controller 的 rotate_* 字段一一对应；均为统计计数，
   * 不含记录名、明文或密钥。 */
  rotate_stage?: number;
  rotate_modules_ready?: number;
  rotate_records?: number;
  rotate_files?: number;
  rotate_chunks?: number;
  rotate_bytes?: number;
  /** 存储统计（仅 verthys_storage_stats 返回） */
  storage_stats?: StorageStats;
}

/**
 * 全库 DEK 轮换进度（Tauri Channel 流式推送）
 *
 * 与后端 worker/controller RotateProgress 严格对齐（snake_case）。
 * stage：1=已开始 2=复制完成 3=已提交 4=失败；
 * 其余字段为已登记模块与已复制记录/文件/分片/字节计数。
 */
export interface RotateProgress {
  stage: number;
  modules_ready: number;
  records: number;
  files: number;
  chunks: number;
  bytes: number;
}

/**
 * 前端解锁流程进度信息
 *
 * 由 initCreate / initUnlock / initGlobalKey / verifyGlobalKey 在前端
 * 阶段边界直接推送，不经后端 C 回调。字段名保持 snake_case。
 *
 * 字段含义：
 *   - stage：前端阶段编号
 *   - percent：0~100 累计进度百分比
 *   - elapsed_ms：自流程开始累计耗时（毫秒）
 *   - message：阶段描述（供前端直接展示）
 */
export interface UnlockProgress {
  stage: number;
  percent: number;
  elapsed_ms: number;
  message: string;
}

/**
 * 防御闭环状态报告
 *
 * 与后端 Rust controller::types::SecurityStatusReport 严格对齐
 * （字段名保持 snake_case）。Verthys_GetSecurityStatus 的结构化输出。
 *
 * 7 条攻击路径（path_state 下标，与 verthys.h VerthysDefensePath 对齐）：
 *   0=挂起绕过 1=内存转储 2=休眠取证 3=IAT Hook
 *   4=DLL 劫持 5=进程读取 6=跨设备
 *
 * 路径状态值（VerthysDefenseState）：
 *   0=未校验 1=已阻断 2=降级 3=校验失败
 *
 * 0x0014 追加：path_reason（VerthysDefenseReason 0–20）、limited_count
 * （已加固的用户态上限项数）、policy_flags（bit0=心跳 bit1=挂起守卫 bit2=防转储）、
 * checked_at_unix_ms（快照采样时间）。
 */
export interface SecurityStatusReport {
  /** 7 条攻击路径各自的状态（0=未校验 1=已阻断 2=降级 3=失败） */
  path_state: number[];
  /** 处于阻断态的路径数 */
  blocked_count: number;
  /** 处于降级态的路径数 */
  degraded_count: number;
  /** 校验失败的路径数 */
  failed_count: number;
  /** 关键路径是否全部阻断（安全基线达成） */
  all_critical_blocked: boolean;
  /** 是否存在降级路径（环境不支持部分防护时为 true） */
  has_degraded: boolean;
  /** 逐路径判定原因码（VerthysDefenseReason，0=无附加原因） */
  path_reason: number[];
  /** 已加固的用户态上限路径数（UI 显示"已加固"，与可修复降级区分） */
  limited_count: number;
  /** 运行时守卫与策略位（bit0=心跳 bit1=挂起守卫 bit2=防转储巡检） */
  policy_flags: number;
  /** 快照采样时间（Unix 毫秒，用于标识证据新鲜度） */
  checked_at_unix_ms: number;
  /** 内核加固状态（旧核心或查询失败时缺失） */
  kernel_status?: KernelStatusReport;
}

/** 内核加固状态（与 Rust KernelStatusReport 对齐） */
export interface KernelStatusReport {
  /** 0=未知 1=未启用 2=待登记 3=生效 4=降级 5=丢失 6=未安装 7=未运行 8=版本不匹配 9=异常 10=不支持 */
  state: number;
  /** 原因码（与 C/服务契约一致） */
  reason: number;
  capabilities: number;
  protocol_major: number;
  protocol_minor: number;
}

/** 批量枚举返回的单条记录（与后端 VerthysRecordEntry 对齐） */
export interface VerthysRecordEntry {
  id: number;
  rtype: number;
  name: string;
  data: string; // base64
}

/**
 * 枚举记录流式分页批次（Tauri Channel 推送载荷）
 *
 * 与后端 Rust controller::types::EnumerateBatch 严格对齐（字段名保持 snake_case）。
 * verthys_enumerate_records_stream 命令循环调用 worker，每批通过 Channel 推送到前端。
 *
 * 字段含义：
 *   - records：本批记录列表（id/type/name/dataB64）
 *   - last_id：本批最后一条记录的 ID（前端据此发起下一批，0 表示无记录）
 *   - count：本批记录数
 *   - exhausted：是否已遍历完毕（true 时前端停止循环）
 *   - total_pushed：累计已推送记录数（用于前端进度展示）
 */
export interface EnumerateBatch {
  records: VerthysRecordEntry[];
  last_id: number;
  count: number;
  exhausted: boolean;
  total_pushed: number;
}

/** 摘要扫描返回的单条记录（轻量元数据，不含数据块）
 *
 * 与 VerthysRecordEntry 的区别：
 *   - 无 data 字段（不解密数据块，解锁后 1-2 秒内完成列表渲染）
 *   - 新增 data_size / physical_offset / merkle_leaf（供按需加载定位 + 完整性校验）
 *   - 新增 created_time（创建时间戳，列表展示用）
 *
 * 与后端 Rust VerthysSummaryEntry 严格对齐（字段名保持 snake_case）
 */
export interface VerthysSummaryEntry {
  id: number;
  rtype: number;
  name: string;
  /** 原始数据大小（字节，用于显示"大小"列） */
  data_size: number;
  /** 物理槽位偏移（按需加载时直接定位磁盘位置，跳过 B+ 树查找） */
  physical_offset: number;
  /** Merkle 叶子哈希 base64（完整性校验码，后台巡检用） */
  merkle_leaf: string;
  /** 创建时间戳（Unix 秒，列表展示用） */
  created_time: number;
}

/** 账号记录字段（前端序列化为 JSON → base64 → 传给 worker → DLL 存储） */
export interface AccountFields {
  platform: string;
  username: string;
  password: string;
  note: string;
  /** 是否对该密码追加独立加密层（需携带 encKey 才能查看） */
  encrypted: boolean;
  /** 独立加密密钥（仅在新增时由用户输入，查看时需重新输入；不随记录序列化存储明文，仅存盐/校验值） */
  encKey?: string;
}

/**
 * 统一条目（列表的内存形态）：记录 id + 类型 id + 字段值字典 + 敏感字段展示态。
 *
 * 字段值一律为字符串；敏感字段的展示值与明文分离保存在条目上，使列表渲染
 * 不必反复解密，也使掩码/显示切换只需改动条目自身（配合浅层响应式更新）。
 */
export interface VaultEntry {
  /** 内存唯一 id（列表渲染与更新定位用，与 recordId 无关） */
  id: number;
  /** 记录 id（编辑与删除的依据；新增失败时可能缺失） */
  recordId?: number;
  /** 类型 id（内置短标识或自定义 id） */
  kind: string;
  /** 字段值字典（键为字段 id） */
  data: Record<string, string>;
  /** 敏感字段是否处于明文展示态（对条目内全部敏感字段统一生效） */
  secretVisible: boolean;
  /**
   * 已解出的敏感字段明文（键为字段 id）。
   * 非独立加密字段的明文即载荷取值，不需要写入此表；独立加密字段在用户
   * 输入密钥解密、或展示态重建后写入。隐藏展示态时必须清空，避免明文
   * 在内存条目上驻留。
   */
  plainSecrets?: Record<string, string>;
  /**
   * 记录载荷不可读（解码失败 / 无任何字段值）。
   *
   * 条目仍然保留在列表中 —— 记录在容器内真实存在，静默丢弃会让用户误判为
   * 「数据丢失」。此类条目只呈现「数据不可读」与删除入口，不提供编辑：
   * 以空表单覆盖保存会把仍然可能恢复的原始载荷彻底抹掉。
   */
  corrupt?: boolean;
}

/** 枚举得到的记录条目 */
export interface RecordEntry {
  id: number;
  type: number; // 0x01 照片, 0x02 账号
  name: string;
}

/** 路径预检结果（错误码脱敏，dir 字段不承载路径） */
export interface PreflightResult {
  ok: boolean;
  error: string | null;
  /** 标准化错误码（INVALID_PATH/PERMISSION_DENIED/DISK_SPACE_INSUFFICIENT/DISK_SPACE_UNKNOWN/TEMPORARY_FAILURE） */
  error_code?: string | null;
  /** @deprecated 后端不透传路径，字段仅保留占位 */
  dir: string;
  is_system_protected: boolean;
  file_exists: boolean;
  /** 磁盘剩余空间（MB） */
  disk_space_mb: number;
  /** 是否自动创建了目录 */
  dir_created: boolean;
}

/** 初始化状态结果 */
export interface InitStatusResult {
  /** "none" | "ready" | "broken" */
  status: string;
  /** 加密库路径（ready 时有值） */
  verthys_path: string | null;
  /** 状态描述 */
  detail: string;
}

/** 设备绑定校验结果（结构化返回） */
export interface DeviceBindingResult {
  /** 绑定状态（match/mismatch/unbound/partial_match/error） */
  status: "match" | "mismatch" | "unbound" | "partial_match" | "error";
  /** 用户可读描述 */
  detail: string;
  /** 错误码（status=error 时有值） */
  error_code?: string | null;
  /** 匹配度百分比（0-100） */
  match_score?: number | null;
}

/** 剪贴板清空结果（结构化返回） */
export interface ClipboardResult {
  /** 操作是否成功（true=剪贴板已安全擦除） */
  ok: boolean;
  /** 用户可读描述 */
  detail: string;
  /** 错误码（CLIPBOARD_LOCKED/RATE_LIMITED/CLIPBOARD_MONITOR_FAILED/TEMPORARY_FAILURE/INTERNAL） */
  error_code?: string | null;
}

/** 防截屏保护设置结果（结构化返回）
 *
 * 窗口捕获排除为整体成功或整体失败，不存在部分保护：
 * partial_protection 恒为 false，保留字段仅为结构稳定。 */
export interface PrivacyModeResult {
  /** 操作是否成功（true=保护已按预期切换） */
  ok: boolean;
  /** 保护当前状态（true=已启用，false=已关闭） */
  enabled: boolean;
  /** 恒为 false：保护不存在"部分成功" */
  partial_protection: boolean;
  /** 用户可读描述 */
  detail: string;
  /** 错误码（PRIVACY_* 系列 / RATE_LIMITED） */
  error_code?: string | null;
  /** 会话令牌（仅开启成功时返回一次；关闭需作为 authToken 传入） */
  session_token?: string | null;
}

/** 防截屏保护状态快照（按钮状态、接管与恢复入口的唯一依据） */
export interface PrivacyStatusResult {
  /** 状态机：disabled / enabled / transitioning / quarantined */
  state: "disabled" | "enabled" | "transitioning" | "quarantined";
  /** 凭证槽位：empty / pending_adoption / active */
  slot: "empty" | "pending_adoption" | "active";
  /** 受保护窗口数量 */
  protected_count: number;
  /** 隔离原因（仅 quarantined 时存在） */
  quarantined_reason?: string | null;
}

/** v2 安全预设 */
export type VerthysPreset = 0 | 1;

/** 三档预设代号（3 = CUSTOM 自定义模板，仅前端处理） */
export type SecurityPresetCode = 0 | 1 | 2 | 3;

/** 暴力拦截检查结果（与 Rust BruteForceCheckResponse 对齐，tag=kind）
 *
 * 纯查询：仅返回是否允许尝试与锁定剩余秒数；尝试过频仅由后端入口判定。 */
export type BruteForceCheckResponse =
  | { kind: "Allow" }
  | { kind: "Locked"; remaining_secs: number };

/** 暴力拦截状态快照 */
export interface BruteForceStatus {
  consecutive_failures: number;
  /** 累计失败次数（仅审计，不参与闸门判定） */
  total_failures: number;
  remaining_lock_secs: number;
}

/** 模块巡检中的未知/可疑模块 */
export interface UnknownModuleInfo {
  name: string;
  path: string;
  reason: string;
}

/** 影子休眠状态 */
export interface ShadowSleepStatus {
  in_shadow_sleep: boolean;
  txid: number;
}

/** 可移动介质绑定状态（检测命令响应）
 *  verdict：trusted / clone_suspected / first_use / not_applicable /
 *           disabled_by_preset / undetermined */
export interface UsbVolumeStatus {
  applicable: boolean;
  drive_letter: string;
  volume_label: string;
  registered: boolean;
  verdict: string;
  enabled_by_preset: boolean;
}

/** 预设下的安全特性开关集合 */
export interface PresetFeatures {
  anti_debug: boolean;
  anti_inject: boolean;
  integrity_check: boolean;
  memory_guard: boolean;
  key_separation: boolean;
  emergency_response: boolean;
  session_lock_on_idle: boolean;
  module_patrol: boolean;
  clip_clear_on_lock: boolean;
  usb_clone_detect: boolean;
  trace_cleanup: boolean;
}

/** 三档预设配置详情 */
export interface PresetConfig {
  name: string;
  code: number;
  features: PresetFeatures;
}

/* ================================================================== *
 * 照片导入异步批处理流水线类型                                       *
 *                                                                  *
 * 与后端 Rust controller::verthys_batch_controller 严格对齐            *
 * （字段名保持 snake_case，Tauri 自动映射）                          *
 * ================================================================== */

/**
 * 单条已加密记录输入（前端 Worker 池加密后产出）
 *
 * 与后端 BatchRecordInput 对齐。前端传输器阶段并行加密后，
 * 消费者阶段将多条 BatchRecordInput 打包为单次 IPC 调用 verthys_add_records_batch。
 */
export interface BatchRecordInput {
  /** 记录类型（TYPE_PHOTO_META=1 等） */
  rtype: number;
  /** 记录名称（如 `meta_xxx.jpg`） */
  name: string;
  /** 调用方生成的非内容身份键（用于会话内幂等/WAL 续传） */
  entry_key: string;
  /** 已加密的记录数据 base64（前端 XChaCha20-Poly1305 加密产物） */
  data_b64: string;
  /** 外置块记录 ID 列表（大文件外置模式携带；后端校验块已上传） */
  chunk_ids?: number[];
  /** 外置块密文哈希列表（与 chunk_ids 等长，块完整性校验权威值） */
  chunk_hashes?: string[];
}

/**
 * 单条外置加密块输入（verthys_add_chunk_batch 载荷元素）
 *
 * 与后端 ChunkBlob 对齐。大文件照片的块密文总量超过内联阈值时，
 * 块先经 verthys_add_chunk_batch 落为独立记录，meta 再引用其 ID。
 */
export interface ChunkBlobInput {
  /** 调用方生成的非内容块键（记录名与会话内幂等依据） */
  chunk_key: string;
  /** 块密文 base64（前端 XChaCha20-Poly1305 加密产物） */
  data_b64: string;
  /**
   * 记录类型（外置载荷角色）：缺省为照片数据块；
   * 索引瘦身布局的缩略图记录显式指定缩略图类型（写者据此分配记录名与类型）
   */
  rtype?: number;
}

/**
 * verthys_add_chunk_batch 返回结果
 */
export interface AddChunkBatchResult {
  /** 是否成功 */
  ok: boolean;
  /** 每块的记录 ID（0 = 失败；同哈希重复上传复用既有 ID） */
  ids: number[];
  /** 失败块的下标列表 */
  failed_indices: number[];
  /** 错误信息（ok=false 时有值） */
  error?: string;
}

/**
 * 批量写入进度（通过 Tauri Channel 流式推送到前端）
 *
 * 与后端 ImportBatchProgress 对齐。前端在 requestAnimationFrame 内接收并绘制进度条，
 * 保证任何时刻最多一帧间隔更新，绝不参与数据处理热路径。
 */
export interface ImportBatchProgress {
  /** 本批次 ID（从 1 递增，前端据此对齐检查点） */
  batch_id: number;
  /** 本批次已处理记录数（含去重跳过 + 失败） */
  processed_in_batch: number;
  /** 本批次总记录数 */
  total_in_batch: number;
  /** 导入会话累计已 committed 记录数（检查点） */
  total_committed: number;
  /** 导入会话累计因哈希去重跳过的记录数 */
  total_skipped: number;
  /** 本批次已耗时（毫秒，自批次开始累计） */
  elapsed_ms: number;
}

/**
 * verthys_import_begin 返回结果
 */
export interface ImportBeginResult {
  /** 是否成功 */
  ok: boolean;
  /** 导入会话 ID（贯穿整个导入生命周期） */
  import_id: string;
  /** 已 committed 的非内容条目键列表（生产者据此续传幂等） */
  entry_keys: string[];
  /** 续传起始的累计 committed 计数（检查点） */
  total_count: number;
  /** 错误信息（ok=false 时有值；仅作展示） */
  error?: string;
  /** 结构化错误码（前端按码分支，不做文案判定） */
  error_code?: string | null;
}

/**
 * verthys_add_records_batch 返回结果
 */
export interface AddRecordsBatchResult {
  /** 是否成功 */
  ok: boolean;
  /** 本批次每条记录分配的 verthys ID（0 表示去重跳过或失败） */
  ids: number[];
  /** 本批次 ID（从 1 递增） */
  batch_id: number;
  /** 本批次失败记录的下标列表 */
  failed_indices: number[];
  /** 本批次实际处理（含去重跳过）的记录数 */
  processed_count: number;
  /** 导入会话累计已 committed 记录数（检查点） */
  total_count: number;
  /** 本批次因哈希去重跳过的记录数 */
  skipped_count: number;
  /** 错误信息（ok=false 时有值） */
  error?: string;
}

/* ================================================================== *
 * 原生照片导入类型（photo_import_start / photo_import_cancel）       *
 *                                                                    *
 * 与后端 photo_media_controller 的序列化契约严格对齐（camelCase）。   *
 * ================================================================== */

/** 单张失败照片的原因分类（与后端 reason 字符串取值一致） */
export type PhotoImportFailureReason =
  | "read-failed"
  | "file-too-large"
  | "encrypt-failed"
  | "chunk-upload-failed"
  | "server-rejected"
  | "storage-full"
  | "unsupported-codec"
  | "probe-failed"
  | "unknown";

/** 原生导入进度（Tauri Channel 流式推送） */
export interface PhotoImportProgress {
  /** 本次导入的文件总数 */
  totalFiles: number;
  /** 已处理完成（成功）的文件数 */
  doneFiles: number;
  /** 去重跳过的文件数 */
  skipped: number;
  /** 失败的文件数 */
  failed: number;
  /** 当前处理的文件名 */
  currentName: string;
  /** 当前文件已上传的块序号 */
  currentChunk: number;
  /** 当前文件的总块数 */
  totalChunks: number;
  /** 累计进度百分比（0–100） */
  percent: number;
  /** 自导入开始累计耗时（毫秒） */
  elapsedMs: number;
  /** 阶段：scanning / importing / finishing / done / cancelled */
  phase: "scanning" | "importing" | "finishing" | "done" | "cancelled";
  /** 当前文件已处理字节（按块推进；0 表示不适用） */
  bytesDone: number;
  /** 当前文件总字节（未知为 0） */
  bytesTotal: number;
  /** 当前媒体类型：image / video（空表示未进入文件） */
  mediaKind: string;
}

/** 单张成功导入的照片 */
export interface PhotoImportItem {
  /** verthys 记录 ID（metaId） */
  metaId: number;
  /** 记录名（meta_<文件名>） */
  name: string;
  /** 真实文件名（展示名） */
  displayName: string;
  /** 缩略图 base64 */
  thumbB64: string;
  /** 文件大小（字节） */
  size: number;
  /** MIME 类型 */
  mime: string;
  /** 照片明文 BLAKE3（分类恢复的内容身份） */
  fileHash: string;
  /** 动图标记（候选格式携带 true/false；其他格式缺省） */
  animated?: boolean;
  /** 媒体类型：image / video（旧后端缺省按图片处理） */
  mediaKind?: "image" | "video";
  /** 视频时长（毫秒）；图片缺省 */
  durationMs?: number;
}

/** 去重跳过但已存在的照片（分类可补到现有记录） */
export interface PhotoExistingRef {
  metaId: number;
  fileHash: string;
  displayName: string;
}

/** 单张失败照片 */
export interface PhotoImportFailure {
  /** 输入文件列表下标 */
  index: number;
  /** 文件名 */
  name: string;
  /** 失败原因分类 */
  reason: PhotoImportFailureReason;
  /** 是否可通过重试恢复 */
  retryable: boolean;
}

/** 视频播放会话（video_stream_open） */
export interface VideoStreamOpen {
  /** 播放令牌（URL 路径；不落日志） */
  token: string;
  /** 播放地址（自定义协议，Range 传输） */
  url: string;
  /** 传输类型：range */
  transport: string;
  size: number;
  mime: string;
  durationMs: number;
  width: number;
  height: number;
}

/** 预览读取结果（photo_preview_get） */
export interface PhotoPreviewResult {
  /** 预览 JPEG（base64） */
  dataB64: string;
  name: string;
  mime: string;
  size: number;
  /** true=命中已落库预览记录；false=本次懒生成 */
  cached: boolean;
  elapsedMs: number;
}

/** 网格展示元数据（photo_meta_get） */
export interface PhotoMetaItem {
  metaId: number;
  name: string;
  mime: string;
  size: number;
  fileHash: string;
  entryKey: string;
  thumbB64?: string;
  animated?: boolean;
  createdAt: number;
  slim: boolean;
  /** 媒体类型：缺省为图片 */
  mediaKind?: "image" | "video";
  /** 视频时长（毫秒） */
  durationMs?: number;
  /** 显示宽度（已按旋转矫正） */
  width?: number;
  /** 显示高度（已按旋转矫正） */
  height?: number;
  /** 视频编码标识 */
  codec?: string;
}

export interface PhotoMetaBatch {
  items: PhotoMetaItem[];
  failedIds: number[];
}

/** 元数据损坏扫描（photo_meta_probe） */
export interface PhotoDamageScan {
  checked: number;
  damaged: number[];
  inconclusive: number;
}

/** 备份清单预览（photo_parse_start） */
export interface PhotoParsePreviewResult {
  name: string;
  mime: string;
  size: number;
  fileHash: string;
  thumbB64: string;
  chunkCount: number;
  createdAt: number;
  /** 媒体类型：image / video（缺省按图片处理） */
  mediaKind?: string;
  /** 视频时长（毫秒）；图片缺省 */
  durationMs?: number;
}

/** 备份预览结果（照片清单 + 可选分类清单与指纹） */
export interface PhotoParseOutcome {
  previews: PhotoParsePreviewResult[];
  catalog?: PhotoCatalog;
  catalogHash?: string;
  catalogWarning?: string;
}

/** 原图读取 job 起始信息（photo_full_begin） */
export interface PhotoFullBegin {
  jobId: string;
  name: string;
  mime: string;
  size: number;
  chunkTotal: number;
}

/** 原生导入结果 */
export interface PhotoImportResult {
  /** 是否成功完成（无会话级错误且无失败记录） */
  ok: boolean;
  /** 成功导入的照片列表 */
  imported: PhotoImportItem[];
  /** 失败记录明细 */
  failedRecords: PhotoImportFailure[];
  /** 去重跳过的照片数 */
  skipped: number;
  /** 提交总数（输入文件数） */
  total: number;
  /** 总耗时（毫秒） */
  elapsedMs: number;
  /** 错误信息（会话级失败时有值） */
  error?: string;
  /** 结构化错误码 */
  errorCode?: string;
  /** 是否被用户取消 */
  cancelled: boolean;
  /** 去重跳过的已存在照片（仅还原返回） */
  existing?: PhotoExistingRef[];
  /** 备份分类清单（仅还原返回） */
  catalog?: PhotoCatalog;
  /** 分类清单不可用时的降级原因 */
  catalogWarning?: string;
}

/* ------------------------------------------------------------------ *
 * 原生清藏导入（file_import_start）                                   *
 *                                                                  *
 * 与照片导入完全独立的命令与进度契约：文件内容由 worker 读取、哈希与   *
 * 加密，前端只传路径/展示名/MIME 与进度 Channel。                     *
 * ------------------------------------------------------------------ */

/** 清藏导入的单文件输入 */
export interface FileImportSource {
  /** 绝对路径（来自用户对话框选择） */
  path: string;
  /** 展示名与元数据名称 */
  name: string;
  /** MIME 类型（展示用；由调用方按扩展名解析） */
  mime: string;
}

/** 清藏原生导入进度（Tauri Channel 流式推送） */
export interface FileImportProgress {
  totalFiles: number;
  doneFiles: number;
  skipped: number;
  failed: number;
  currentName: string;
  /** 当前文件已完成块数 */
  currentChunk: number;
  /** 当前文件块总数 */
  totalChunks: number;
  /** 累计进度百分比（0–100） */
  percent: number;
  elapsedMs: number;
  phase: "scanning" | "importing" | "finishing" | "done" | "cancelled";
}

/** 文件级密钥派生参数（与 module_crypto.FileKdf 同形） */
export interface FileImportKdf {
  version: number;
  saltB64: string;
  iterations: number;
}

/** 单个成功导入的清藏条目 */
export interface FileImportEntry {
  metaId: number;
  name: string;
  mime: string;
  size: number;
  totalChunks: number;
  encrypted: boolean;
  metaName: string;
  metaB64: string;
  chunkIds: number[];
  chunkHashes: string[];
  chunkSize: number;
  fileHash: string;
  entryKey: string;
  kdf?: FileImportKdf;
  passwordCheck?: string;
}

/** 单文件失败明细 */
export interface FileImportFailure {
  index: number;
  name: string;
  /** 结构化原因码（前端按既有分类表映射文案） */
  code: string;
  /** 诊断文本（不直接展示） */
  message: string;
}

/** 清藏原生导入结果 */
export interface FileImportResult {
  ok: boolean;
  entries: FileImportEntry[];
  failures: FileImportFailure[];
  /** 去重跳过的文件名 */
  skipped: string[];
  successCount: number;
  skippedCount: number;
  failCount: number;
  total: number;
  elapsedMs: number;
  cancelled: boolean;
  error?: string;
  errorCode?: string;
  sessionWarning?: string;
}

/* ------------------------------------------------------------------ *
 * 原生导出（photo_export_start）                                      *
 * ------------------------------------------------------------------ */

/** 原生导出进度（Tauri Channel 流式推送） */
export interface PhotoExportProgress {
  totalFiles: number;
  doneFiles: number;
  failed: number;
  exported: number;
  currentName: string;
  percent: number;
  elapsedMs: number;
  phase: "scanning" | "exporting" | "finishing" | "done" | "cancelled";
  /** 当前文件已处理字节（单文件模式为累计）；缺省表示未进入文件 */
  bytesDone?: number;
  /** 当前文件总字节；总长未知时缺省 */
  bytesTotal?: number;
}

/** 单张导出失败原因（与宿主/worker 契约一致） */
export type PhotoExportFailureReason =
  | "data-missing"
  | "pack-failed"
  | "decrypt-failed"
  | "write-failed"
  | "target-filesystem"
  | "unknown";

/** 单张导出失败明细 */
export interface PhotoExportFailure {
  index: number;
  name: string;
  reason: PhotoExportFailureReason;
}

/** 原生导出结果 */
export interface PhotoExportResult {
  ok: boolean;
  exported: number;
  failed: PhotoExportFailure[];
  total: number;
  elapsedMs: number;
  cancelled: boolean;
  error?: string;
  errorCode?: string;
}

/**
 * verthys_wal_recover 返回结果（断点续传条目键集）
 */
export interface WalRecoverResult {
  /** 是否成功 */
  ok: boolean;
  /** 已 committed 的非内容条目键列表（续传幂等依据） */
  entry_keys: string[];
  /** 累计 committed 计数 */
  total_count: number;
  /** 活跃的 import_id（WAL 未 end 时有值，表示上次崩溃未完成） */
  import_id?: string;
  /** 最后一个检查点的批次 ID */
  batch_id?: number;
  /** 是否有活跃会话未 end（1=有，0=已 end 或无遗留） */
  processed_count?: number;
  /** 错误信息（ok=false 时有值） */
  error?: string;
}
