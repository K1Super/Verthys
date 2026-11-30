/**
 * photo-album/usePhotoListSource.ts — 照片列表索引装载与取消/重试
 *
 * 单一职责：类型盲索引优先装载、记录扫描回退、占位合并、取消/恢复/重试入口。
 * 不负责：虚拟滚动布局、视图筛选、按需解密队列与失败计数实现。
 */
import type { Ref, ShallowRef } from "vue";
import {
  getModuleCache, setModuleCache,
  ensureRecordScan, cancelRecordScan,
  getSummaryRecord, getRecordIdsByType,
  ensureTypeIds, clearTypeIdCache,
  refreshSummaryNames,
} from "../../lib/util/keyManager";
import { TYPE_PHOTO_META } from "../../lib/crypto";
import type { LoadStage, PhotoEntry } from "./types";
import {
  rehydrateEntries, diffNewIds, sortByMetaId,
  stripMetaRecordPrefix, makeThumbCssValue,
  inferMediaKind, toPhotoCacheEntries, refineEntryKinds,
} from "./utils";
import {
  pushShallowItems, replaceShallowArray, clearShallowArray,
} from "../../utils/codec/shallow-array";

/** 列表装载依赖：状态、密钥闸门与编排层回调由 usePhotoData 注入 */
export interface PhotoListSourceDeps {
  photos: ShallowRef<PhotoEntry[]>;
  photosLoading: Ref<boolean>;
  loadError: Ref<string>;
  failedCount: Ref<number>;
  decryptPaused: Ref<boolean>;
  loadStage: Ref<LoadStage>;
  isTauri: boolean;
  ensurePhotoKey: () => boolean;
  markViewStructureChanged: () => void;
  recountFailures: () => void;
  resetDecryptState: () => void;
  releaseThumbUrls: () => void;
  /** 恢复入口重新驱动可视区解密（由编排层注入） */
  resumeDecrypt: () => Promise<void>;
}

/** 列表 ID 来源：权威类型盲索引优先，失败回退增量记录扫描 */
type IdListSource = "typed" | "record";
interface IdListResult {
  ok: boolean;
  ids: number[];
  source: IdListSource;
  /** true 表示走了回退路径，列表可能不含全部元数据 */
  degraded: boolean;
  error?: string;
}

export function usePhotoListSource(deps: PhotoListSourceDeps) {
  const {
    photos, photosLoading, loadError, failedCount, decryptPaused, loadStage,
    isTauri, ensurePhotoKey, markViewStructureChanged, recountFailures,
    resetDecryptState, releaseThumbUrls, resumeDecrypt,
  } = deps;

  /** 用户已请求取消本轮装载：阻止其后继阶段（更重的回退扫描等）继续启动 */
  let loadAbortRequested = false;

  /** 获取照片 meta 记录 ID 列表。
   *  权威路径：类型盲索引（ensureTypeIds），不读记录密文、跨重启稳定；
   *  不可用时回退增量记录扫描并标记降级。摘要缓存不参与 ID 过滤。
   *
   *  回退扫描的增量回调仅作为协作式取消的批次检查点
   *  （取消入口据此停止更重的后续阶段）。 */
  const loadIdList = async (): Promise<IdListResult> => {
    loadStage.value = "index";
    try {
      const ids = await ensureTypeIds(TYPE_PHOTO_META);
      return { ok: true, ids, source: "typed", degraded: false };
    } catch (e) {
      // 用户取消会令类型枚举代际失效：这是主动取消，不是索引故障，
      // 不得再启动更重的全量扫描。
      if (loadAbortRequested) {
        return {
          ok: true,
          ids: getRecordIdsByType(TYPE_PHOTO_META),
          source: "record",
          degraded: true,
        };
      }
      console.warn("[loadPhotos] 类型盲索引枚举失败，回退记录索引扫描", e);
    }
    // 用户已请求取消：回退扫描（更重）不得再启动，
    //   以当前缓存内容呈现列表（可能为空），由重试入口继续。
    if (loadAbortRequested) {
      return { ok: true, ids: getRecordIdsByType(TYPE_PHOTO_META), source: "record", degraded: false };
    }
    try {
      loadStage.value = "records";
      await ensureRecordScan(() => { /* 扫描批次仅作为协作式取消的检查点 */ });
      if (loadAbortRequested) {
        // 取消发生在记录扫描期间：已装载批次保留，不宣告"就绪"
        return { ok: true, ids: getRecordIdsByType(TYPE_PHOTO_META), source: "record", degraded: false };
      }
      return { ok: true, ids: getRecordIdsByType(TYPE_PHOTO_META), source: "record", degraded: true };
    } catch (e) {
      console.error("[loadPhotos] 记录索引扫描失败", e);
      return {
        ok: false,
        ids: [],
        source: "record",
        degraded: false,
        error: "照片列表加载失败：索引扫描未能完成，请重试",
      };
    }
  };

  /** 占位项构造：摘要缓存有名称则优先展示，解密后由真实名称覆盖 */
  const buildPlaceholder = (metaId: number): PhotoEntry => {
    const recordName = getSummaryRecord(metaId)?.name ?? "";
    return {
      id: metaId,
      metaId,
      name: recordName ? stripMetaRecordPrefix(recordName) : "",
      thumb: "",
      size: "",
      height: 0,
      loaded: false,
      failed: false,
      /* 预解密筛选提示：记录名保留原扩展名；解密后由元数据权威值覆盖。 */
      mediaKind: inferMediaKind(recordName),
    };
  };

  /** 把最新 ID 列表合并进当前列表（集合差集，不依赖 ID 单调分配） */
  const mergeIds = (ids: number[]): void => {
    const known = new Set<number>();
    for (const p of photos.value) {
      if (p.metaId) known.add(p.metaId);
    }
    const newIds = diffNewIds(ids, known);
    if (newIds.length > 0) {
      pushShallowItems(photos, newIds.map(id => buildPlaceholder(id)));
      // 保持按记录 ID 升序（增量项可能插入到中间：ID 复用场景）
      replaceShallowArray(photos, sortByMetaId(photos.value));
      markViewStructureChanged();
    }
  };

  /** 摘要名称回填后纠正未解密条目的名称与媒体类型（已解密条目以元数据为准） */
  const refineKinds = (): void => {
    const { entries, changed } = refineEntryKinds(
      photos.value,
      (metaId) => getSummaryRecord(metaId)?.name ?? "",
    );
    if (!changed) return;
    replaceShallowArray(photos, entries);
  };

  const loadPhotos = async () => {
    if (!isTauri) return; // 浏览器模式从内存 photos 列表直接展示
    if (!ensurePhotoKey()) {
      photosLoading.value = false;
      loadError.value = "模块密钥不可用，请返回安全管理验证后进入拾光";
      return;
    }
    /* 模块密钥已就绪：回填解锁阶段因模块未解锁而缺失的摘要名称。
     * 名称决定未解密条目的媒体类型推断，缺失会让视频被当作图片、
     * 媒体筛选在按需解密前显示为空。失败不阻断列表，解密后仍可收敛。 */
    try {
      await refreshSummaryNames();
    } catch (e) {
      console.warn("[loadPhotos] 摘要名称回填失败，媒体筛选可能不完整", e);
    }
    loadError.value = "";
    decryptPaused.value = false;
    loadAbortRequested = false;

    // 缓存优先：先用已解密缓存即时渲染，消除切回时的空白
    const cached = getModuleCache<PhotoEntry[]>("photos");
    if (cached.data && cached.data.length > 0) {
      // 回灌只认"已解密"：未解密占位项保持待解密态，由可视区自动补齐；
      // 缩略图按 meta 内的数据重建（上一会话的 Blob URL 已在卸载时释放）。
      releaseThumbUrls();
      replaceShallowArray(photos, rehydrateEntries(cached.data, makeThumbCssValue));
      refineKinds();
      markViewStructureChanged();
      photosLoading.value = false;
    } else {
      clearShallowArray(photos);
      markViewStructureChanged();
      photosLoading.value = true;
    }

    try {
      const list = await loadIdList();
      if (!list.ok) {
        loadStage.value = "cancelled";
        loadError.value = list.error ?? "照片列表加载失败，请重试";
        return;
      }
      mergeIds(list.ids);
      if (list.degraded && !loadAbortRequested) {
        // 取消场景保留取消提示（不得被降级提示覆盖）
        loadError.value = "类型索引不可用，已降级加载：列表可能不含完整信息";
      }
      recountFailures();
    } finally {
      photosLoading.value = false;
      // 阶段收口：扫描阶段结束即转为"待解密"阶段（取消入口据此区分语义）
      if (loadStage.value === "index" || loadStage.value === "records") {
        loadStage.value = "decrypt";
      }
      // 不在此处全量解密，由 watch(visiblePhotos) 按需解密可视区
      if (photos.value.length > 0) {
        setModuleCache("photos", toPhotoCacheEntries(photos.value));
      }
    }
  };

  /**
   * 取消加载（用户入口）。
   *
   * 分两种在途状态分别处理：
   * - 索引/记录扫描：请求协作式取消（批次边界生效，已装载批次保留可续扫），
   *   列表以当前缓存内容呈现并标记降级，重试入口可继续；
   * - 首批解密：置暂停标志，已解密结果保留，自动解密停摆（含滚动触发），
   *   由 resumeLoad 重新驱动。
   *
   * 取消不删除任何已装载内容，也不宣告完成。
   */
  const cancelLoad = (): void => {
    loadAbortRequested = true;
    if (loadStage.value === "index") {
      // 类型盲索引枚举的分页循环由代际令牌中止；缓存下次进入时重建。
      clearTypeIdCache(TYPE_PHOTO_META);
    }
    if (loadStage.value === "index" || loadStage.value === "records") {
      cancelRecordScan();
      loadStage.value = "cancelled";
      loadError.value = "加载已取消：列表可能不完整，可点击重试继续";
      return;
    }
    if (loadStage.value === "decrypt") {
      loadAbortRequested = false;   // 解密暂停不属于"取消装载"，重试入口无需复位
      decryptPaused.value = true;
      loadStage.value = "cancelled";
    }
  };

  /** 恢复加载（取消后的继续入口）：清暂停标志并重新驱动可视区解密 */
  const resumeLoad = (): void => {
    if (!decryptPaused.value) return;
    decryptPaused.value = false;
    loadStage.value = "idle";
    loadError.value = "";
    void resumeDecrypt().catch((e) => {
      console.warn("[photo] 恢复解密批次异常", e);
    });
  };

  /** 重试：清空失败标记与在途去重，重新装载列表并触发可视区解密 */
  const retryLoad = (): void => {
    loadError.value = "";
    failedCount.value = 0;
    resetDecryptState();
    decryptPaused.value = false;
    removeFailedFlags();
    void loadPhotos().catch((e) => {
      console.warn("[photo] 重试装载异常", e);
      loadError.value = "照片列表加载失败，请重试";
    });
  };

  /** 清除失败标记（保留占位项，等待下一轮解密尝试）
   *  整体替换一次数组（单次 triggerRef），避免逐项 updateShallowItem 触发 N 次重渲染。 */
  const removeFailedFlags = () => {
    let changed = false;
    const next = photos.value.map((p) => {
      if (!p.failed) return p;
      changed = true;
      return { ...p, failed: false };
    });
    if (!changed) return;
    replaceShallowArray(photos, next);
    setModuleCache("photos", toPhotoCacheEntries(photos.value));
  };

  return {
    loadPhotos,
    cancelLoad,
    resumeLoad,
    retryLoad,
  };
}
