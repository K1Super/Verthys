/*
 * lib/photo/photo_category_store.ts — 拾光照片分类索引的容器读写
 *
 * 用途：把分类定义、照片归属与最近导入批次作为**单条设置记录**持久化
 * （记录 type = TYPE_PHOTO_CATEGORY，内容 kind = catalog），并对外提供
 * 读取与写入两件事。
 *
 * 安全边界：
 *   - 内容先用照片模块密钥封装（sealRecord），再由容器层加密落库；
 *   - 分类名、归属、最近集合不以明文落盘，不进入日志；
 *   - 模块密钥未就绪时拒绝读写，不产生任何空记录。
 *
 * 一致性约束：
 *   1. 先写新记录，成功后再删除被替换的旧记录；删除失败不阻断新状态；
 *   2. 写入后同步三层缓存与模块缓存，保证同会话读到的内容与落盘一致；
 *   3. 读取任一记录失败时不得回写空缓存，避免把“读取失败”伪装成“没有分类”；
 *   4. 新版本快照（v > 当前版本）只读，禁止旧版本覆盖。
 */
import { TYPE_PHOTO_CATEGORY } from "../../constants/record_types";
import {
  addFullRecord,
  getModuleCache,
  getRecordsDataB64Batch,
  invalidateFullRecord,
  invalidateScannedRecord,
  invalidateSummaryRecord,
  persistVerthysDetailed,
  resolveTypeIds,
  setModuleCache,
} from "../../cache/composition/verthys-cache";
import { verthysAddRecord, verthysDeleteRecord } from "../verthys";
import {
  MODULE_ERR_LOCKED,
  ModuleCryptoError,
  openRecord,
  sealRecord,
} from "../util/module_crypto";
import { deserializeFromJsonB64, serializeToJsonB64 } from "../../utils/codec/json_codec";
import { createLogger } from "../../utils/logging/logger";
import {
  MAX_PHOTO_CATEGORY_SNAPSHOT_BYTES,
  createEmptyPhotoCategorySnapshot,
  parsePhotoCategorySnapshot,
  type PhotoCategorySnapshot,
} from "./photo_category_model";

const log = createLogger("photo-category-store");

/** 分类快照在模块缓存中的键 */
export const PHOTO_CATEGORY_CACHE_KEY = "photo_categories";

/** 分类索引记录的显示名 */
const PHOTO_CATEGORY_RECORD_NAME = "photo-catalog";

/** 内容层布局种类（与 worker 种类码 catalog 对齐） */
const PHOTO_CATEGORY_CONTENT_KIND = "catalog";

/** 明文 JSON base64 长度上限（按 UTF-8 字节上限换算，留出 base64 膨胀） */
const MAX_JSON_B64_CHARS = Math.ceil(MAX_PHOTO_CATEGORY_SNAPSHOT_BYTES / 3) * 4;

/** 封装后 base64 长度上限：低于宿主单条 IPC 载荷上限，留出 JSON 帧余量 */
const MAX_SEALED_B64_CHARS = 9 * 1024 * 1024;

/** 读取结果（判别式：失败不得伪装成空分类） */
export interface PhotoCategoryLoadResult {
  snapshot: PhotoCategorySnapshot;
  recordId: number | null;
  state: "ready" | "error" | "unsupported";
  error?: string;
  /** 模块密钥未就绪/已失效（调用方沿用照片模块的锁定提示） */
  locked?: boolean;
  /** 较新记录不可用，已回退到较旧记录 */
  recoveredFromOlder?: boolean;
  /** 读取时清理了非法/重复条目 */
  degraded?: boolean;
}

/** 写入结果 */
export interface PhotoCategorySaveResult {
  /** 新记录是否已成功写入容器（写入后即为权威状态） */
  ok: boolean;
  /** 是否已完成落盘校验 */
  persisted: boolean;
  recordId?: number;
  error?: string;
  /** 模块密钥未就绪/已失效 */
  locked?: boolean;
  /** 新记录已写入，但落盘校验未通过 */
  writtenNotPersisted?: boolean;
}

type OpenOutcome =
  | {
      kind: "ok";
      snapshot: PhotoCategorySnapshot;
      degraded: boolean;
    }
  | { kind: "unsupported" }
  | { kind: "locked" }
  | { kind: "skip" };

/** 解封并解析单条分类记录；失败按类型分流，不吞掉锁定语义 */
async function openAndParse(sealedB64: string): Promise<OpenOutcome> {
  try {
    const opened = await openRecord("photo", PHOTO_CATEGORY_CONTENT_KIND, sealedB64);
    if (!opened.dataB64) return { kind: "skip" };
    const raw = deserializeFromJsonB64<unknown>(opened.dataB64);
    const parsed = parsePhotoCategorySnapshot(raw);
    if (!parsed.ok) {
      return parsed.kind === "unsupported" ? { kind: "unsupported" } : { kind: "skip" };
    }
    return { kind: "ok", snapshot: parsed.snapshot, degraded: parsed.degraded };
  } catch (e) {
    if (e instanceof ModuleCryptoError && e.code === MODULE_ERR_LOCKED) {
      return { kind: "locked" };
    }
    log.warn("分类记录解密/解析失败，尝试更早记录", e);
    return { kind: "skip" };
  }
}

/**
 * 读取分类快照。
 *
 * 顺序：模块缓存 → 类型索引记录 id（从新到旧）→ 首个可用记录。
 * 无记录返回空快照；全部记录不可用返回 error；任一新记录为未来版本
 * 立即返回 unsupported，禁止旧版本覆盖。
 */
export async function loadPhotoCategories(): Promise<PhotoCategoryLoadResult> {
  const cached = getModuleCache<PhotoCategorySnapshot>(PHOTO_CATEGORY_CACHE_KEY);
  if (cached.data) {
    return {
      snapshot: cached.data,
      recordId: cached.recordId,
      state: "ready",
    };
  }

  let ids: number[];
  try {
    ids = await resolveTypeIds(TYPE_PHOTO_CATEGORY);
  } catch (e) {
    log.warn("分类记录 id 收集失败，按读取失败返回且不写缓存", e);
    return {
      snapshot: createEmptyPhotoCategorySnapshot(),
      recordId: null,
      state: "error",
      error: "分类索引读取失败",
    };
  }

  if (ids.length === 0) {
    const empty = createEmptyPhotoCategorySnapshot();
    setModuleCache(PHOTO_CATEGORY_CACHE_KEY, empty, null);
    return { snapshot: empty, recordId: null, state: "ready" };
  }

  let dataB64Map: Map<number, string>;
  try {
    dataB64Map = await getRecordsDataB64Batch(ids);
  } catch (e) {
    log.warn("分类记录批量取数失败，按读取失败返回且不写缓存", e);
    return {
      snapshot: createEmptyPhotoCategorySnapshot(),
      recordId: null,
      state: "error",
      error: "分类记录读取失败",
    };
  }

  let recoveredFromOlder = false;
  for (let i = ids.length - 1; i >= 0; i--) {
    const id = ids[i];
    const sealed = dataB64Map.get(id);
    if (!sealed) continue;
    const outcome = await openAndParse(sealed);
    if (outcome.kind === "unsupported") {
      return {
        snapshot: createEmptyPhotoCategorySnapshot(),
        recordId: null,
        state: "unsupported",
        error: "分类版本不受支持",
      };
    }
    if (outcome.kind === "locked") {
      return {
        snapshot: createEmptyPhotoCategorySnapshot(),
        recordId: null,
        state: "error",
        error: "模块密钥已失效",
        locked: true,
      };
    }
    if (outcome.kind === "ok") {
      setModuleCache(PHOTO_CATEGORY_CACHE_KEY, outcome.snapshot, id);
      return {
        snapshot: outcome.snapshot,
        recordId: id,
        state: "ready",
        recoveredFromOlder,
        degraded: outcome.degraded,
      };
    }
    recoveredFromOlder = true;
  }

  log.error("分类记录全部不可用", { recordCount: ids.length });
  return {
    snapshot: createEmptyPhotoCategorySnapshot(),
    recordId: null,
    state: "error",
    error: "分类记录无法读取",
  };
}

/** 收集需要清理的旧记录 id（模块缓存 + 类型索引，去重） */
async function collectStaleRecordIds(): Promise<Set<number>> {
  const stale = new Set<number>();
  const cached = getModuleCache<PhotoCategorySnapshot>(PHOTO_CATEGORY_CACHE_KEY);
  if (cached.recordId !== null) stale.add(cached.recordId);
  try {
    for (const id of await resolveTypeIds(TYPE_PHOTO_CATEGORY)) stale.add(id);
  } catch (e) {
    log.warn("旧分类记录 id 收集失败（跳过清理，下次保存重试）", e);
  }
  return stale;
}

/**
 * 保存分类快照（先写新记录，再删除旧记录）。
 *
 * 返回 ok=true 表示新记录已写入容器；persisted 表示落盘校验是否通过。
 * 写入失败不删除旧记录；旧记录删除失败不阻断新状态生效。
 */
export async function savePhotoCategories(
  snapshot: PhotoCategorySnapshot,
): Promise<PhotoCategorySaveResult> {
  const jsonB64 = serializeToJsonB64(snapshot);
  if (jsonB64.length > MAX_JSON_B64_CHARS) {
    return { ok: false, persisted: false, error: "分类数据超出单条记录上限" };
  }

  let sealedB64: string;
  try {
    sealedB64 = await sealRecord("photo", PHOTO_CATEGORY_CONTENT_KIND, jsonB64);
  } catch (e) {
    if (e instanceof ModuleCryptoError && e.code === MODULE_ERR_LOCKED) {
      return { ok: false, persisted: false, error: "模块密钥已失效", locked: true };
    }
    log.error("分类记录加密失败", e);
    return { ok: false, persisted: false, error: "分类记录加密失败" };
  }
  if (sealedB64.length > MAX_SEALED_B64_CHARS) {
    return { ok: false, persisted: false, error: "分类数据超出单条记录上限" };
  }

  const newId = await verthysAddRecord(TYPE_PHOTO_CATEGORY, PHOTO_CATEGORY_RECORD_NAME, sealedB64);
  if (newId === null) {
    log.error("分类记录写入失败：新增记录未返回 id");
    return { ok: false, persisted: false, error: "分类记录写入失败" };
  }

  addFullRecord(newId, TYPE_PHOTO_CATEGORY, PHOTO_CATEGORY_RECORD_NAME, sealedB64, sealedB64.length);

  const staleIds = await collectStaleRecordIds();
  for (const staleId of staleIds) {
    if (staleId === newId) continue;
    try {
      await verthysDeleteRecord(staleId);
    } catch (e) {
      log.warn(`被替换的分类记录删除失败（id=${staleId}）`, e);
    }
    invalidateSummaryRecord(staleId);
    invalidateFullRecord(staleId);
    invalidateScannedRecord(staleId);
  }

  setModuleCache(PHOTO_CATEGORY_CACHE_KEY, snapshot, newId);

  let persisted = true;
  try {
    const outcome = await persistVerthysDetailed();
    if (outcome.kind === "not_persisted") {
      persisted = false;
      log.warn("分类记录已写入但落盘校验失败", outcome.reason);
    }
  } catch (e) {
    persisted = false;
    log.warn("分类记录落盘异常", e);
  }

  const result: PhotoCategorySaveResult = { ok: true, persisted, recordId: newId };
  if (!persisted) {
    result.writtenNotPersisted = true;
    result.error = "分类已更新，但落盘校验未通过";
  }
  return result;
}
