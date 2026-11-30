/*
 * lib/photo/photo_category_model.ts — 拾光照片分类纯模型
 *
 * 职责边界：只做数据契约、清洗、校验与统计，不做任何 I/O、不持有状态。
 * 存储层（photo_category_store）负责加密读写，组合式层负责状态与交互。
 *
 * 设计约束：
 *   - 归属为单分类：一张照片至多一个 categoryId；未归属以“无条目”表达；
 *   - 最近集合只记录最近一次成功导入的照片 metaId，展示时与当前照片集合、
 *     当前归属求交集；
 *   - 所有计数均以当前照片集合为准，不信任记录中的历史数量；
 *   - 版本大于当前支持的快照一律只读，禁止旧版本覆盖新版本数据。
 */

/** 当前快照版本 */
export const PHOTO_CATEGORY_SCHEMA_VERSION = 1;

/** 分类数量上限 */
export const MAX_PHOTO_CATEGORIES = 100;

/** 分类名称最大字符数（按 Unicode 码点计） */
export const MAX_PHOTO_CATEGORY_NAME_CHARS = 12;

/** 归属条目上限 */
export const MAX_PHOTO_CATEGORY_ASSIGNMENTS = 500_000;

/** 最近集合条目上限 */
export const MAX_PHOTO_CATEGORY_RECENT_IDS = 500_000;

/** 明文快照字节上限（序列化后的 JSON 长度上限按 UTF-8 字节估算） */
export const MAX_PHOTO_CATEGORY_SNAPSHOT_BYTES = 6 * 1024 * 1024;

/** 分类名称禁止使用的分隔符（与导航栏分隔符冲突） */
const FORBIDDEN_NAME_CHARS = ["·", "・"];

/** 控制字符（含换行、制表） */
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;

/** 分类定义 */
export interface PhotoCategory {
  /** 不可变标识（重命名不迁移归属） */
  id: string;
  /** 展示名称（已规范化去首尾空白） */
  name: string;
  /** 创建时间（毫秒） */
  createdAt: number;
}

/**
 * 分类索引快照（单条记录载荷）。
 *
 * assignments 使用紧凑二元组，避免对象键名在数万条归属下膨胀记录体积。
 */
export interface PhotoCategorySnapshot {
  v: 1;
  categories: PhotoCategory[];
  assignments: Array<[number, string]>;
  recentIds: number[];
  updatedAt: number;
}

/** 统计结果 */
export interface PhotoCategoryStats {
  /** 每个自定义分类在当前照片集合中的数量 */
  counts: ReadonlyMap<string, number>;
  /** 最近集合中仍存在于照片集合且未归类的数量 */
  recentCount: number;
  /** 当前照片集合总数 */
  allCount: number;
}

/** 快照解析结果 */
export type PhotoCategorySnapshotParse =
  | {
      ok: true;
      snapshot: PhotoCategorySnapshot;
      /** 存在被丢弃/去重/截断的条目（读取侧可据此提示，但不影响可用性） */
      degraded: boolean;
    }
  | { ok: false; kind: "unsupported" | "invalid" };

/** 名称校验结果 */
export type PhotoCategoryNameValidation =
  | { ok: true; name: string }
  | { ok: false; reason: string };

/** 判断普通对象（排除 null、数组） */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** 规范化名称：NFKC + 去首尾空白 */
export function normalizePhotoCategoryName(raw: string): string {
  return raw.normalize("NFKC").trim();
}

/** 查重键：规范化后再折叠大小写 */
export function photoCategoryNameKey(raw: string): string {
  return normalizePhotoCategoryName(raw).toLowerCase();
}

/** 名称字符数（Unicode 码点） */
function charCount(value: string): number {
  return Array.from(value).length;
}

/**
 * 校验分类名称。
 *
 * @param raw 用户输入
 * @param others 其余分类（重命名时传排除自身的集合）
 * @returns 合法时返回规范化名称；非法时返回可直接展示的原因
 */
export function validatePhotoCategoryName(
  raw: unknown,
  others: readonly PhotoCategory[],
): PhotoCategoryNameValidation {
  if (typeof raw !== "string") return { ok: false, reason: "名称不能为空" };
  const name = normalizePhotoCategoryName(raw);
  if (name.length === 0) return { ok: false, reason: "名称不能为空" };
  if (CONTROL_CHARS_RE.test(name)) return { ok: false, reason: "名称包含非法字符" };
  if (FORBIDDEN_NAME_CHARS.some((ch) => name.includes(ch))) {
    return { ok: false, reason: "名称不能包含 ·" };
  }
  if (charCount(name) > MAX_PHOTO_CATEGORY_NAME_CHARS) {
    return { ok: false, reason: `名称最多 ${MAX_PHOTO_CATEGORY_NAME_CHARS} 个字符` };
  }
  const key = photoCategoryNameKey(name);
  if (others.some((item) => photoCategoryNameKey(item.name) === key)) {
    return { ok: false, reason: "名称重复" };
  }
  return { ok: true, name };
}

/** 分类 id 合法性（不可变标识，只需非空、无控制字符且长度受控） */
function isValidCategoryId(value: unknown): value is string {
  return typeof value === "string"
    && value.length > 0
    && value.length <= 64
    && !CONTROL_CHARS_RE.test(value);
}

/** 正整数 metaId */
function isPositiveMetaId(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

/** 空快照 */
export function createEmptyPhotoCategorySnapshot(): PhotoCategorySnapshot {
  return {
    v: PHOTO_CATEGORY_SCHEMA_VERSION,
    categories: [],
    assignments: [],
    recentIds: [],
    updatedAt: 0,
  };
}

/**
 * 清洗分类定义数组：逐条降级 + 按 id/名称去重 + 数量上限。
 *
 * 名称非法（空、超长、控制字符、分隔符冲突、重复）的分类整条丢弃；
 * 一条定义异常不影响其余定义。
 */
function sanitizeCategories(raw: unknown): { categories: PhotoCategory[]; degraded: boolean } {
  if (!Array.isArray(raw)) return { categories: [], degraded: raw !== undefined };
  const out: PhotoCategory[] = [];
  const seenIds = new Set<string>();
  const seenNames = new Set<string>();
  let degraded = false;

  for (const item of raw) {
    if (out.length >= MAX_PHOTO_CATEGORIES) {
      degraded = true;
      break;
    }
    if (!isPlainObject(item)) {
      degraded = true;
      continue;
    }
    const id = item.id;
    const name = typeof item.name === "string" ? normalizePhotoCategoryName(item.name) : "";
    if (!isValidCategoryId(id) || seenIds.has(id) || name.length === 0
      || CONTROL_CHARS_RE.test(name)
      || FORBIDDEN_NAME_CHARS.some((ch) => name.includes(ch))
      || charCount(name) > MAX_PHOTO_CATEGORY_NAME_CHARS) {
      degraded = true;
      continue;
    }
    const nameKey = photoCategoryNameKey(name);
    if (seenNames.has(nameKey)) {
      degraded = true;
      continue;
    }
    seenIds.add(id);
    seenNames.add(nameKey);
    out.push({
      id,
      name,
      createdAt: typeof item.createdAt === "number" && Number.isFinite(item.createdAt)
        ? Math.max(0, item.createdAt)
        : 0,
    });
  }
  return { categories: out, degraded };
}

/** 清洗归属：只接受 [metaId, categoryId] 二元组，未知分类丢弃，末条覆盖 */
function sanitizeAssignments(
  raw: unknown,
  categoryIds: ReadonlySet<string>,
): { assignments: Array<[number, string]>; degraded: boolean } {
  if (!Array.isArray(raw)) return { assignments: [], degraded: raw !== undefined };
  const merged = new Map<number, string>();
  let degraded = false;

  for (const item of raw) {
    if (!Array.isArray(item) || item.length < 2) {
      degraded = true;
      continue;
    }
    const metaId = item[0];
    const categoryId = item[1];
    if (!isPositiveMetaId(metaId) || typeof categoryId !== "string"
      || !categoryIds.has(categoryId)) {
      degraded = true;
      continue;
    }
    if (merged.has(metaId) && merged.get(metaId) !== categoryId) {
      degraded = true;
    }
    merged.set(metaId, categoryId);
    if (merged.size >= MAX_PHOTO_CATEGORY_ASSIGNMENTS) {
      degraded = true;
      break;
    }
  }
  return { assignments: Array.from(merged.entries()), degraded };
}

/** 清洗最近集合：正整数、去重、上限 */
function sanitizeRecentIds(raw: unknown): { recentIds: number[]; degraded: boolean } {
  if (!Array.isArray(raw)) return { recentIds: [], degraded: raw !== undefined };
  const out: number[] = [];
  const seen = new Set<number>();
  let degraded = false;
  for (const item of raw) {
    if (!isPositiveMetaId(item) || seen.has(item)) {
      degraded = true;
      continue;
    }
    if (out.length >= MAX_PHOTO_CATEGORY_RECENT_IDS) {
      degraded = true;
      break;
    }
    seen.add(item);
    out.push(item);
  }
  return { recentIds: out, degraded };
}

/**
 * 解析并清洗快照。
 *
 * 版本判定优先于清洗：
 *   - v 大于当前版本 → unsupported（调用方必须禁止写入，避免覆盖新版本数据）；
 *   - v 非数字/小于 1 → invalid；
 *   - 缺省 v 按 1 处理（仅当前版本存在，容忍早期缺字段）。
 */
export function parsePhotoCategorySnapshot(raw: unknown): PhotoCategorySnapshotParse {
  if (!isPlainObject(raw)) return { ok: false, kind: "invalid" };

  const version = raw.v === undefined ? PHOTO_CATEGORY_SCHEMA_VERSION : raw.v;
  if (typeof version !== "number" || !Number.isFinite(version) || version < 1) {
    return { ok: false, kind: "invalid" };
  }
  if (version > PHOTO_CATEGORY_SCHEMA_VERSION) {
    return { ok: false, kind: "unsupported" };
  }

  const categoriesResult = sanitizeCategories(raw.categories);
  const categoryIds = new Set(categoriesResult.categories.map((item) => item.id));
  const assignmentsResult = sanitizeAssignments(raw.assignments, categoryIds);
  const recentResult = sanitizeRecentIds(raw.recentIds);

  return {
    ok: true,
    snapshot: {
      v: PHOTO_CATEGORY_SCHEMA_VERSION,
      categories: categoriesResult.categories,
      assignments: assignmentsResult.assignments,
      recentIds: recentResult.recentIds,
      updatedAt: typeof raw.updatedAt === "number" && Number.isFinite(raw.updatedAt)
        ? Math.max(0, raw.updatedAt)
        : 0,
    },
    degraded: categoriesResult.degraded
      || assignmentsResult.degraded
      || recentResult.degraded,
  };
}

/**
 * 统计分类数量、最近数量与全部数量。
 *
 * 单次遍历当前照片集合；未知分类视为未归属，从而与“移出分类”语义一致。
 */
export function computePhotoCategoryStats(
  photoMetaIds: ReadonlySet<number>,
  assignments: ReadonlyMap<number, string>,
  recentIds: ReadonlySet<number>,
  categoryIds: ReadonlySet<string>,
): PhotoCategoryStats {
  const counts = new Map<string, number>();
  let recentCount = 0;

  for (const metaId of photoMetaIds) {
    const assigned = assignments.get(metaId);
    const validCategoryId = assigned !== undefined && categoryIds.has(assigned)
      ? assigned
      : undefined;
    if (validCategoryId !== undefined) {
      counts.set(validCategoryId, (counts.get(validCategoryId) ?? 0) + 1);
      continue;
    }
    if (recentIds.has(metaId)) recentCount++;
  }

  return { counts, recentCount, allCount: photoMetaIds.size };
}

/** 由分类、归属与最近集合构造快照（写入前调用；调用方保证内容已校验） */
export function buildPhotoCategorySnapshot(
  categories: readonly PhotoCategory[],
  assignments: ReadonlyMap<number, string>,
  recentIds: ReadonlySet<number>,
  now: number = Date.now(),
): PhotoCategorySnapshot {
  return {
    v: PHOTO_CATEGORY_SCHEMA_VERSION,
    categories: [...categories],
    assignments: Array.from(assignments.entries()),
    recentIds: Array.from(recentIds),
    updatedAt: now,
  };
}
