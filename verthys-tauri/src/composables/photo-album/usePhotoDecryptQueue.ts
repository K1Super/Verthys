/**
 * photo-album/usePhotoDecryptQueue.ts — 照片展示元数据按需解密队列
 *
 * 单一职责：维护解密去重集合、可视区批次、方向感知预取批次与失败计数。
 * 不负责：列表索引装载、虚拟滚动布局、视图筛选、加载取消/重试入口。
 */
import { watch } from "vue";
import type { ComputedRef, Ref, ShallowRef } from "vue";
import { moduleKeyReadyRef } from "../../lib/util/keyManager";
import { photoMetaGet } from "../../lib/verthys";
import type { DecryptedPhotoMeta, LoadStage, PhotoEntry, VisiblePhoto } from "./types";
import {
  formatSize, makeThumbCssValue, prefetchRowIndices, revokeThumbUrl,
  mediaKindChangeAffectsView,
} from "./utils";
import {
  updateShallowItem, replaceShallowArray,
} from "../../utils/codec/shallow-array";

/** 可视区解密并发上限（限制同时进行的 IPC/解密数量，避免通道与主线程拥塞） */
const DECRYPT_CONCURRENCY = 4;

/** 滚动解密批次去抖窗口：合并连续滚动产生的重复批次收集 */
const SCROLL_DECRYPT_DEBOUNCE_MS = 80;

/** 运动方向预取行数与反方向兜底行数（方向感知预取，前多后少） */
const PREFETCH_AHEAD_ROWS = 2;
const PREFETCH_TRAIL_ROWS = 1;

/** 解密队列依赖：列表、阶段标志与虚拟滚动派生的预取窗口由编排层注入 */
export interface PhotoDecryptQueueDeps {
  photos: ShallowRef<PhotoEntry[]>;
  failedCount: Ref<number>;
  decryptPaused: Ref<boolean>;
  scrollQuiet: Ref<boolean>;
  isTauri: boolean;
  visiblePhotos: ComputedRef<VisiblePhoto[]>;
  loadStage: Ref<LoadStage>;
  /** 虚拟滚动行窗口与方向（方向感知预取目标由本队列收集） */
  columns: Ref<number>;
  winStart: Ref<number>;
  winEnd: Ref<number>;
  totalRows: ComputedRef<number>;
  scrollDir: Ref<"down" | "up">;
  ensureViewIndices: () => number[];
  /** 条目媒体类型发生跨类变化（涉及视频）时通知视图索引失效 */
  onMediaKindChanged: () => void;
}

export function usePhotoDecryptQueue(deps: PhotoDecryptQueueDeps) {
  const {
    photos, failedCount, decryptPaused, scrollQuiet, isTauri,
    visiblePhotos, loadStage, columns, winStart, winEnd, totalRows,
    scrollDir, ensureViewIndices, onMediaKindChanged,
  } = deps;

  /* ===== 列表项定位索引（metaId → 数组下标） =====
   * 按需解密逐批更新条目，若每条都做 findIndex（O(n)），
   * 万张相册下大批量解密会退化为 O(n²)。此处以数组引用为失效键惰性重建。 */
  let indexSource: PhotoEntry[] | null = null;
  let indexByMetaId = new Map<number, number>();

  const entryIndexOf = (metaId: number): number => {
    if (indexSource !== photos.value) {
      const map = new Map<number, number>();
      const arr = photos.value;
      for (let i = 0; i < arr.length; i++) {
        const mid = arr[i].metaId;
        if (mid) map.set(mid, i);
      }
      indexByMetaId = map;
      indexSource = arr;
    }
    return indexByMetaId.get(metaId) ?? -1;
  };

  /* ===== 按需解密（完整元数据与缩略图严格按需加载） =====
   *
   * 架构：三阶段加载
   *   阶段1（loadPhotos）：列表 ID 来自类型盲索引（不解密记录），创建占位项
   *                        （id/metaId，名称由摘要缓存可选补齐），立即渲染列表骨架。
   *   阶段2（ensureVisiblePhotosDecrypted）：watch(visiblePhotos) 监听可视区变化，
   *                        先 getRecordsDataB64Batch 批量预取可视区 meta dataB64
   *                        （扫描缓存命中零 IPC，未命中并行 IPC 回退），再并发解密。
   *   阶段3（方向感知预取）：可视区批次完成后，按滚动方向提前解密即将进入的行。
   *
   * 性能收益：进入模块不再触发全量数据扫描（避免 8 MiB 扫描窗口承载 MB 级记录时整批失败），
   *           首屏仅需索引；缩略图并发上限 4，滚动时仅解密新进入可视区的项。
   */

  /** 按需解密中标记集合（防止同一 vid 重复解密） */
  const decryptingMetaIds = new Set<number>();

  /** 读取单张照片展示元数据：worker 内解密索引与缩略图记录，只回传展示字段。
   *
   * 列表渲染不再接触记录密文；缩略图以 Blob URL 呈现，释放点见
   * releaseThumbUrls。chunkIds 不在此预取：查看/导出/删除均走原生命令。 */
  const decryptPhotoMeta = async (vid: number): Promise<DecryptedPhotoMeta | null> => {
    if (!moduleKeyReadyRef.value.photo) return null;
    try {
      const batch = await photoMetaGet([vid]);
      const item = batch.items.find((it) => it.metaId === vid);
      if (!item) {
        console.warn("[decryptPhotoMeta] 元数据缺失或解密失败", { metaId: vid });
        return null;
      }
      const mediaKind: "image" | "video" =
        item.mediaKind === "video" ? "video" : "image";
      const meta = {
        name: item.name,
        mime: item.mime,
        size: item.size,
        thumbB64: item.thumbB64 ?? "",
        chunkIds: [] as number[],
        entryKey: item.entryKey,
        fileHash: item.fileHash,
        createdAt: item.createdAt,
        animated: item.animated,
        mediaKind,
        durationMs: item.durationMs ?? 0,
        width: item.width ?? 0,
        height: item.height ?? 0,
        ...(item.codec ? { codec: item.codec } : {}),
        ...(item.slim ? { fmt: 2 } : {}),
      };
      return {
        name: meta.name,
        thumb: makeThumbCssValue(meta.thumbB64),
        size: formatSize(meta.size),
        meta,
        animated: meta.animated,
        mediaKind,
        durationMs: meta.durationMs,
      };
    } catch (e) {
      console.warn("[decryptPhotoMeta] 元数据读取失败", { metaId: vid, reason: e instanceof Error ? e.message : "unknown" });
      return null;
    }
  };

  /** 批量解密给定 metaId 列表（并发上限 4），就地更新列表项。
   *  解密失败保留占位并标记 failed，由上层聚合提示与重试入口处理。 */
  const decryptBatch = async (metaIds: number[]): Promise<void> => {
    if (metaIds.length === 0) return;
    for (const vid of metaIds) decryptingMetaIds.add(vid);
    try {
      let cursor = 0;
      const runNext = async (): Promise<void> => {
        while (cursor < metaIds.length) {
          // 暂停（用户取消首批解密）或滚动静默态：在项边界停止取新项，已解密结果保留。
          //   去重标记由 finally 统一释放，恢复时这些项可重新参与解密。
          //   静默态冻结的是"滚动期间新启动的解密片"，满足滚动性能第 3 铁律；
          //   滚动停止后由 exitScrollQuiet 的追帧脉冲重新驱动。
          if (decryptPaused.value || scrollQuiet.value) return;
          const vid = metaIds[cursor++];
          try {
            const data = await decryptPhotoMeta(vid);
            const pidx = entryIndexOf(vid);
            if (pidx >= 0) {
              if (data) {
                // 覆盖前释放旧缩略图 Blob URL（重试/重进模块都会走到这里）
                const old = photos.value[pidx];
                if (old?.thumb) revokeThumbUrl(old.thumb);
                /* 占位项类型可能来自名称推断或未判定：权威值落定后若改变
                 * 筛选成员关系（涉及视频），必须让视图索引失效重建。 */
                if (mediaKindChangeAffectsView(old?.mediaKind, data.mediaKind)) {
                  onMediaKindChanged();
                }
                // shallowRef 下整体替换元素需用 updateShallowItem 触发 triggerRef
                updateShallowItem(photos, pidx, { ...data, loaded: true, failed: false });
              } else {
                // 解密失败保留占位（临时原因可能是预取未命中、IPC 超时、密钥时序），
                // 标记 failed 供聚合提示与重试；绝不删除照片（删除是不可逆的 UI 操作）。
                updateShallowItem(photos, pidx, { failed: true });
              }
            }
          } catch (e) {
            // 单项异常不中断整批，但同样落失败占位（不静默）：由 recountFailures 聚合提示
            const pidx = entryIndexOf(vid);
            if (pidx >= 0 && !photos.value[pidx].loaded) {
              updateShallowItem(photos, pidx, { failed: true });
            }
            console.warn("[decryptBatch] 单项解密异常", { metaId: vid, reason: e instanceof Error ? e.message : "unknown" });
          }
        }
      };
      await Promise.all(
        Array.from({ length: Math.min(DECRYPT_CONCURRENCY, metaIds.length) }, runNext),
      );
    } finally {
      // 任何异常路径都必须释放去重标记：残留会使这些照片永不参与后续自动解密
      for (const vid of metaIds) decryptingMetaIds.delete(vid);
      recountFailures();
    }
  };

  /** 重新统计解密失败条目数（保留占位且未成功解密的项） */
  const recountFailures = () => {
    let n = 0;
    for (const p of photos.value) {
      if (p.failed && !p.loaded) n++;
    }
    failedCount.value = n;
  };

  /** 收集方向感知预取目标：含 buffer 窗口之外、运动方向优先的行内待解密项 */
  const collectPrefetchMetaIds = (): number[] => {
    const cols = columns.value;
    if (cols <= 0 || winStart.value < 0) return [];
    const rows = prefetchRowIndices(
      { startRow: winStart.value, endRow: winEnd.value },
      totalRows.value, scrollDir.value,
      PREFETCH_AHEAD_ROWS, PREFETCH_TRAIL_ROWS,
    );
    const ids: number[] = [];
    const indices = ensureViewIndices();
    const total = indices.length;
    for (const r of rows) {
      for (let c = 0; c < cols; c++) {
        const idx = r * cols + c;
        if (idx >= total) break;
        const ph = photos.value[indices[idx]];
        if (ph?.metaId && !ph.loaded && !decryptingMetaIds.has(ph.metaId)) ids.push(ph.metaId);
      }
    }
    return ids;
  };

  /** 可视区按需解密：对未 loaded 的占位项触发解密，并发上限 4 避免 IPC 风暴。
   *
   * 用户取消后 decryptPaused 置位，本函数与滚动触发的批次一并停摆，
   * 由恢复入口重新驱动。
   * 滚动静默态（scrollQuiet）期间入口直接拒绝：滚动期不改动解密并发面，
   * 滚动停止后由 exitScrollQuiet 追帧脉冲补齐。 */
  const ensureVisiblePhotosDecrypted = async (visible: VisiblePhoto[]) => {
    if (!isTauri || !moduleKeyReadyRef.value.photo || decryptPaused.value || scrollQuiet.value) return;
    const toDecrypt: number[] = [];
    for (const vph of visible) {
      if (vph.loaded || !vph.metaId) continue;
      if (decryptingMetaIds.has(vph.metaId)) continue;
      toDecrypt.push(vph.metaId);
    }
    if (toDecrypt.length > 0) {
      loadStage.value = "decrypt";
      await decryptBatch(toDecrypt);
    }
    if (decryptPaused.value) return;
    // 可视区完成后按滚动方向补齐即将进入的行（额度复用同一并发池）
    if (!moduleKeyReadyRef.value.photo) return;
    const ahead = collectPrefetchMetaIds();
    if (ahead.length > 0) await decryptBatch(ahead);
  };

  /* ===== 媒体类型权威识别（未判定项批量分类） =====
   *
   * 只读元数据、跳过缩略图：分类不需要展示数据，读取缩略图会让大库在
   * 筛选切换时产生无谓的对象存储与传输开销。分类结果不把条目标记为
   * loaded，缩略图仍由可视区按需解密补齐。
   *
   * @returns 本批成功取得权威类型的条目数（供调用方判断是否继续推进）
   */
  const KIND_RESOLVE_BATCH = 32;
  const resolveMediaKinds = async (
    metaIds: number[],
    shouldAbort?: () => boolean,
  ): Promise<number> => {
    if (!isTauri || !moduleKeyReadyRef.value.photo || metaIds.length === 0) return 0;
    let classified = 0;
    for (let i = 0; i < metaIds.length; i += KIND_RESOLVE_BATCH) {
      if (!moduleKeyReadyRef.value.photo || shouldAbort?.()) break;
      const batch = metaIds.slice(i, i + KIND_RESOLVE_BATCH);
      let items: Awaited<ReturnType<typeof photoMetaGet>>["items"];
      try {
        items = (await photoMetaGet(batch, { skipThumb: true })).items;
      } catch (e) {
        // 识别是筛选准确性的兜底：单批失败不阻断其余批次，也不标记条目失败
        console.warn("[resolveMediaKinds] 元数据读取失败", e);
        continue;
      }
      const kinds = new Map<number, { kind: "image" | "video"; durationMs: number }>();
      for (const item of items) {
        kinds.set(item.metaId, {
          kind: item.mediaKind === "video" ? "video" : "image",
          durationMs: item.durationMs ?? 0,
        });
      }
      if (kinds.size === 0) continue;
      let changed = false;
      let affectsView = false;
      const next = photos.value.map((entry) => {
        const metaId = entry.metaId;
        if (typeof metaId !== "number") return entry;
        const info = kinds.get(metaId);
        if (!info || entry.loaded || entry.mediaKind === info.kind) return entry;
        if (mediaKindChangeAffectsView(entry.mediaKind, info.kind)) affectsView = true;
        changed = true;
        return info.kind === "video"
          ? { ...entry, mediaKind: "video" as const, durationMs: info.durationMs }
          : { ...entry, mediaKind: "image" as const };
      });
      classified += kinds.size;
      if (changed) {
        replaceShallowArray(photos, next);
        if (affectsView) onMediaKindChanged();
      }
    }
    return classified;
  };

  /** 滚动触发的解密去抖：连续滚动期间合并批次收集，避免逐帧重复建批 */
  let decryptDebounceTimer: ReturnType<typeof setTimeout> | null = null;
  const scheduleVisibleDecrypt = (v: VisiblePhoto[]) => {
    if (decryptDebounceTimer !== null) clearTimeout(decryptDebounceTimer);
    decryptDebounceTimer = setTimeout(() => {
      decryptDebounceTimer = null;
      void ensureVisiblePhotosDecrypted(v).catch((e) => {
        console.warn("[photo] 滚动解密批次异常", e);
      });
    }, SCROLL_DECRYPT_DEBOUNCE_MS);
  };

  /** 卸载时取消未触发的解密批次（防止卸载后写状态） */
  const cancelPendingDecrypt = () => {
    if (decryptDebounceTimer !== null) {
      clearTimeout(decryptDebounceTimer);
      decryptDebounceTimer = null;
    }
  };

  /** 重置去重集合（重试/密钥失效后允许全部条目重新参与解密） */
  const resetDecryptState = () => {
    decryptingMetaIds.clear();
  };

  // 可视区渲染数组变化 → 去抖后触发按需解密。
  //    行窗口模型下数组引用保持稳定：只在"跨行 / 内容变化 / 布局变化"时触发，
  //    滚动帧绝大多数不再空跑本 watch（滚动性能第 1 铁律）。
  //    flush:'post' 确保 DOM 更新后执行，避免与响应式更新竞争。
  //    函数内部有 decryptingMetaIds 去重 + loaded 检查，重复触发安全。
  watch(visiblePhotos, (v) => {
    scheduleVisibleDecrypt(v);
  }, { flush: 'post' });

  return {
    decryptPhotoMeta,
    ensureVisiblePhotosDecrypted,
    cancelPendingDecrypt,
    recountFailures,
    resetDecryptState,
    /** 未判定媒体类型的权威识别（媒体筛选兜底） */
    resolveMediaKinds,
  };
}
