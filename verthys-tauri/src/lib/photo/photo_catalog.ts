/*
 * lib/photo/photo_catalog.ts — 加密备份内的照片分类清单
 *
 * 职责边界：纯数据契约、校验、导出构建与合并规划；不做 I/O、不持有状态、
 * 不弹提示。存储层只消费规划结果，传输层只消费构建结果。
 *
 * 身份约定：
 *   - 导出输入按 metaId 指向本次选中照片（本地身份）；
 *   - 容器清单与合并按 fileHash 指向照片（跨库内容身份）；
 *   - 分类不携带本地 ID，名称是跨库合并身份。
 */
import {
  MAX_PHOTO_CATEGORIES,
  normalizePhotoCategoryName,
  photoCategoryNameKey,
  validatePhotoCategoryName,
  type PhotoCategory,
} from "./photo_category_model";

/** 清单版本（与 worker 分类帧一致） */
export const PHOTO_CATALOG_VERSION = 1;
/** 传输层分类上限 */
export const MAX_PHOTO_CATALOG_CATEGORIES = 256;
/** 传输层归属上限（与单次导出照片数同阶） */
export const MAX_PHOTO_CATALOG_ASSIGNMENTS = 10_000;
/** 分类名传输上限（按 Unicode 码点） */
const MAX_CATALOG_NAME_CHARS = 64;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const FILE_HASH_RE = /^[0-9a-f]{64}$/;

export interface PhotoCatalogCategory {
  name: string;
  createdAt: number;
}

/** 容器内/还原返回的分类清单：assignments 以内容哈希为键 */
export interface PhotoCatalog {
  v: typeof PHOTO_CATALOG_VERSION;
  categories: PhotoCatalogCategory[];
  assignments: Array<[string, number]>;
}

/** 导出输入：assignments 以本地 metaId 为键 */
export interface PhotoCatalogInput {
  v: typeof PHOTO_CATALOG_VERSION;
  categories: PhotoCatalogCategory[];
  assignments: Array<[number, number]>;
}

export interface PhotoCatalogParseResult {
  ok: boolean;
  catalog?: PhotoCatalog;
  /** 存在被丢弃/去重/截断的条目 */
  degraded: boolean;
}

export interface PhotoRef {
  metaId: number;
  fileHash: string;
}

export interface CatalogMergeStats {
  createdCategories: number;
  mergedCategories: number;
  skippedCategories: number;
  appliedAssignments: number;
  conflicts: number;
  unmatched: number;
  skippedAssignments: number;
}

export interface CatalogMergePlan {
  categories: PhotoCategory[];
  assignments: Map<number, string>;
  stats: CatalogMergeStats;
  changed: boolean;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPositiveMetaId(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function isValidCategoryName(name: string): boolean {
  const trimmed = name.trim();
  return trimmed.length > 0
    && Array.from(name).length <= MAX_CATALOG_NAME_CHARS
    && !CONTROL_CHARS_RE.test(name);
}

/** 解析并清洗容器清单；版本不符或结构不可用返回失败。 */
export function parsePhotoCatalog(raw: unknown): PhotoCatalogParseResult {
  if (!isPlainObject(raw)) return { ok: false, degraded: false };
  if (raw.v !== PHOTO_CATALOG_VERSION) return { ok: false, degraded: false };

  let degraded = false;
  if (!Array.isArray(raw.categories) || raw.categories.length === 0
    || raw.categories.length > MAX_PHOTO_CATALOG_CATEGORIES) {
    return { ok: false, degraded: false };
  }
  const categories: PhotoCatalogCategory[] = [];
  const seenNames = new Set<string>();
  for (const item of raw.categories) {
    if (!isPlainObject(item) || typeof item.name !== "string") {
      degraded = true;
      continue;
    }
    if (!isValidCategoryName(item.name)) {
      degraded = true;
      continue;
    }
    const key = photoCategoryNameKey(item.name);
    if (seenNames.has(key)) {
      degraded = true;
      continue;
    }
    seenNames.add(key);
    const createdAt = typeof item.createdAt === "number" && Number.isFinite(item.createdAt)
      ? Math.max(0, item.createdAt)
      : 0;
    categories.push({ name: item.name, createdAt });
  }
  if (categories.length === 0) return { ok: false, degraded };

  if (!Array.isArray(raw.assignments)
    || raw.assignments.length > MAX_PHOTO_CATALOG_ASSIGNMENTS) {
    return { ok: false, degraded };
  }
  const merged = new Map<string, number>();
  for (const item of raw.assignments) {
    if (!Array.isArray(item) || item.length < 2) {
      degraded = true;
      continue;
    }
    const hash = typeof item[0] === "string" ? item[0].toLowerCase() : "";
    const index = item[1];
    if (!FILE_HASH_RE.test(hash) || typeof index !== "number"
      || !Number.isInteger(index) || index < 0 || index >= categories.length) {
      degraded = true;
      continue;
    }
    merged.set(hash, index);
  }

  return {
    ok: true,
    catalog: {
      v: PHOTO_CATALOG_VERSION,
      categories,
      assignments: Array.from(merged.entries()),
    },
    degraded,
  };
}

export interface BuildPhotoCatalogInput {
  categories: readonly PhotoCategory[];
  selectedMetaIds: readonly number[];
  categoryOf: (metaId: number) => string | undefined;
  /** 全选 + single：保留全部分类定义（含空分类） */
  includeAllCategories: boolean;
}

/** 由分类状态构建导出清单；无任何分类数据时返回 null。 */
export function buildPhotoCatalog(
  input: BuildPhotoCatalogInput,
): PhotoCatalogInput | null {
  const used = new Set<string>();
  const pairs: Array<[number, string]> = [];
  for (const metaId of input.selectedMetaIds) {
    if (!isPositiveMetaId(metaId)) continue;
    const categoryId = input.categoryOf(metaId);
    if (!categoryId) continue;
    if (!input.categories.some((item) => item.id === categoryId)) continue;
    used.add(categoryId);
    pairs.push([metaId, categoryId]);
  }
  if (used.size === 0 && !input.includeAllCategories) return null;

  const chosen = (input.includeAllCategories
    ? input.categories
    : input.categories.filter((item) => used.has(item.id)))
    .slice(0, MAX_PHOTO_CATALOG_CATEGORIES);
  if (chosen.length === 0) return null;

  const indexById = new Map<string, number>();
  const categories: PhotoCatalogCategory[] = [];
  for (const item of chosen) {
    const name = normalizePhotoCategoryName(item.name);
    if (!isValidCategoryName(name) || indexById.has(item.id)) continue;
    indexById.set(item.id, categories.length);
    categories.push({ name, createdAt: Math.max(0, item.createdAt || 0) });
  }
  if (categories.length === 0) return null;

  const assignments: Array<[number, number]> = [];
  for (const [metaId, categoryId] of pairs) {
    const index = indexById.get(categoryId);
    if (index === undefined) continue;
    assignments.push([metaId, index]);
    if (assignments.length >= MAX_PHOTO_CATALOG_ASSIGNMENTS) break;
  }
  if (assignments.length === 0 && !input.includeAllCategories) return null;

  return { v: PHOTO_CATALOG_VERSION, categories, assignments };
}

export interface PlanCatalogMergeInput {
  catalog: PhotoCatalog;
  categories: readonly PhotoCategory[];
  assignments: ReadonlyMap<number, string>;
  refs: readonly PhotoRef[];
  createId: () => string;
  now?: number;
}

/**
 * 非破坏性合并规划：同名分类复用，缺失分类新建；已有归属不覆盖。
 * 返回新分类列表与新归属表，调用方一次性提交。
 */
export function planCatalogMerge(input: PlanCatalogMergeInput): CatalogMergePlan {
  const now = input.now ?? Date.now();
  const nextCategories: PhotoCategory[] = input.categories.map((item) => ({ ...item }));
  const nextAssignments = new Map<number, string>(input.assignments);
  const stats: CatalogMergeStats = {
    createdCategories: 0,
    mergedCategories: 0,
    skippedCategories: 0,
    appliedAssignments: 0,
    conflicts: 0,
    unmatched: 0,
    skippedAssignments: 0,
  };

  const byName = new Map<string, PhotoCategory>();
  for (const item of nextCategories) byName.set(photoCategoryNameKey(item.name), item);
  const availableIds: Array<string | undefined> = [];

  for (const category of input.catalog.categories) {
    /* 同名分类直接复用；先查重再校验，否则"名称重复"会把自己排除。 */
    const key = photoCategoryNameKey(category.name);
    const existing = byName.get(key);
    if (existing) {
      stats.mergedCategories++;
      availableIds.push(existing.id);
      continue;
    }
    const validation = validatePhotoCategoryName(category.name, nextCategories);
    if (!validation.ok) {
      stats.skippedCategories++;
      availableIds.push(undefined);
      continue;
    }
    if (nextCategories.length >= MAX_PHOTO_CATEGORIES) {
      stats.skippedCategories++;
      availableIds.push(undefined);
      continue;
    }
    const created: PhotoCategory = {
      id: input.createId(),
      name: validation.name,
      createdAt: Number.isFinite(category.createdAt) && category.createdAt > 0
        ? category.createdAt
        : now,
    };
    nextCategories.push(created);
    byName.set(key, created);
    stats.createdCategories++;
    availableIds.push(created.id);
  }

  const hashToMetaId = new Map<string, number>();
  for (const ref of input.refs) {
    if (!isPositiveMetaId(ref.metaId)) continue;
    const hash = typeof ref.fileHash === "string" ? ref.fileHash.toLowerCase() : "";
    if (!FILE_HASH_RE.test(hash)) continue;
    if (!hashToMetaId.has(hash)) hashToMetaId.set(hash, ref.metaId);
  }

  for (const [rawHash, index] of input.catalog.assignments) {
    const hash = rawHash.toLowerCase();
    const metaId = hashToMetaId.get(hash);
    if (!metaId) {
      stats.unmatched++;
      continue;
    }
    const categoryId = availableIds[index];
    if (!categoryId) {
      stats.skippedAssignments++;
      continue;
    }
    const current = nextAssignments.get(metaId);
    if (current !== undefined) {
      if (current !== categoryId) stats.conflicts++;
      continue;
    }
    nextAssignments.set(metaId, categoryId);
    stats.appliedAssignments++;
  }

  return {
    categories: nextCategories,
    assignments: nextAssignments,
    stats,
    changed: stats.createdCategories > 0 || stats.appliedAssignments > 0,
  };
}
