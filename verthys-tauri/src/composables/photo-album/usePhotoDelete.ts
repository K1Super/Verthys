/**
 * photo-album/usePhotoDelete.ts — 拾光模块删除层 composable
 *
 * 职责：管理批量删除与选择模式。
 *
 * 设计要点：
 * - 接收 usePhotoData 返回值中的 photos/isTauri + 全局 Toast 中心的 showError/showToast（依赖注入）
 * - onView 由外部传入（来自 usePhotoViewer），选择模式下拦截点击改为切换选中
 * - showToast 由外部传入，用于删除成功提示
 * - 删除一律走 metaId（非 meta），重启后占位项也能正确级联删除 verthys 记录
 * - toggleSelectMode（顶栏选择键）仅切换选择模式，不承担删除动作；
 *   真实删除由选择栏 onDeleteSelected 拉起二次确认，confirmDelete → executeBatchDelete 执行
 * - 批量删除合并为单次 flush（deleteAndPersistBatch + persistVerthys）
 * - shallowRef 下 filter 需用 removeShallowItems 触发 triggerRef
 */
import { ref, computed, getCurrentScope, onScopeDispose, type ShallowRef } from "vue";
import { verthysForgetImportKeys, verthysGcOrphanChunks } from "../../lib/verthys";
import {
  persistVerthysDetailed, deleteAndPersistBatch, setModuleCache,
  invalidateSummaryRecord, invalidateFullRecord, invalidateScannedRecord,
} from "../../lib/util/keyManager";
import { removeShallowItems, replaceShallowArray } from "../../utils/codec/shallow-array";
import type { PhotoEntry } from "./types";
import { revokeThumbUrl, sortByMetaId, toPhotoCacheEntries } from "./utils";
import {
  photoViewerCache,
  previewCacheKey,
  fullCacheKey,
} from "./photoBlobCache";

/** usePhotoDelete 参数接口 */
export interface UsePhotoDeleteParams {
  /** 照片列表（shallowRef，避免深度代理） */
  photos: ShallowRef<PhotoEntry[]>;
  /** 是否处于 Tauri 环境 */
  isTauri: boolean;
  /** 打开查看器回调（非选择模式下点击照片时调用，来自 usePhotoViewer） */
  onView: (ph: PhotoEntry) => void;
  /** 显示错误提示（来自全局 Toast 中心） */
  showError: (msg: string) => void;
  /** 成功提示回调（来自全局 Toast 中心，用于删除完成提示） */
  showToast: (msg: string) => void;
  /** 当前视图条目 id（分类/最近筛选后；全选与计数按视图收敛） */
  viewIds: () => readonly number[];
  /** 当前视图照片数 */
  viewCount: () => number;
  /** 照片结构变化（乐观移除/失败恢复）后通知数据层重建视图索引 */
  onViewStructureChanged?: () => void;
  /** 删除成功后的分类归属清理（后台执行，不阻断删除结果） */
  onPhotosDeleted?: (metaIds: number[]) => void | Promise<void>;
}

export function usePhotoDelete(params: UsePhotoDeleteParams) {
  const {
    photos, isTauri, onView, showError, showToast,
    viewIds, viewCount, onViewStructureChanged, onPhotosDeleted,
  } = params;

  /* ===== 删除进行中（防重入 + 相册忙碌态） ===== */
  const deleting = ref(false);

  /* ===== 选择模式（归类与删除共用的前置） ===== */
  const selectMode = ref(false);
  const selectedPhotoIds = ref(new Set<number>());

  /* ===== 鼠标滑动选择 =====
   * 选择模式下按下照片后跨卡片滑动：以按下时的选中态为目标态，批量选中/取消。
   * 未跨卡片移动时保留原生点击切换，避免与单击冲突；仅响应鼠标左键，
   * 触控仍走点击路径，避免与滚动抢手势。 */
  interface DragSelectionState {
    originId: number;
    targetSelected: boolean;
    /** 是否已跨卡片生效（决定是否需要抑制随后的 click） */
    painting: boolean;
  }
  const DRAG_CLICK_SUPPRESS_MS = 80;
  let dragSelection: DragSelectionState | null = null;
  let suppressClickUntil = 0;

  const setPhotoSelected = (id: number, selected: boolean): void => {
    const current = selectedPhotoIds.value;
    if (current.has(id) === selected) return;
    const next = new Set(current);
    if (selected) next.add(id);
    else next.delete(id);
    selectedPhotoIds.value = next;
  };

  const removeWindowDragListeners = (): void => {
    if (typeof window === "undefined") return;
    window.removeEventListener("pointerup", finishDragSelection, true);
    window.removeEventListener("pointercancel", finishDragSelection, true);
    window.removeEventListener("blur", finishDragSelection);
  };

  const resetDragSelection = (): void => {
    dragSelection = null;
    suppressClickUntil = 0;
    removeWindowDragListeners();
  };

  const finishDragSelection = (): void => {
    if (dragSelection?.painting) {
      suppressClickUntil = performance.now() + DRAG_CLICK_SUPPRESS_MS;
    }
    dragSelection = null;
    removeWindowDragListeners();
  };

  /** 选择模式下按下照片：记录起点与目标态，不立即改选中 */
  const onPhotoPointerDown = (ph: PhotoEntry, event: PointerEvent): void => {
    if (!selectMode.value || deleting.value) return;
    if (event.pointerType !== "mouse" || event.button !== 0) return;
    removeWindowDragListeners();
    dragSelection = {
      originId: ph.id,
      targetSelected: !selectedPhotoIds.value.has(ph.id),
      painting: false,
    };
    if (typeof window !== "undefined") {
      window.addEventListener("pointerup", finishDragSelection, true);
      window.addEventListener("pointercancel", finishDragSelection, true);
      window.addEventListener("blur", finishDragSelection);
    }
  };

  /** 选择模式下滑入另一张照片：首次进入时把起点一并纳入，随后逐张涂选/涂消 */
  const onPhotoPointerEnter = (ph: PhotoEntry, event: PointerEvent): void => {
    const drag = dragSelection;
    if (!drag || !selectMode.value || deleting.value) return;
    if (event.pointerType !== "mouse") return;
    if ((event.buttons & 1) === 0) return;
    if (ph.id === drag.originId && !drag.painting) return;
    if (!drag.painting) {
      drag.painting = true;
      setPhotoSelected(drag.originId, drag.targetSelected);
    }
    setPhotoSelected(ph.id, drag.targetSelected);
  };

  // 组件卸载时释放可能仍挂载的 window 监听；测试无 scope 时不注册。
  if (getCurrentScope()) {
    onScopeDispose(() => resetDragSelection());
  }

  /* ===== 删除二次确认（复用 ConfirmDelete 弹窗） ===== */
  const showDeleteConfirm = ref(false);

  /** 是否全选（按当前视图收敛，不跨分类误选） */
  const allSelected = computed(() => {
    const total = viewCount();
    return total > 0 && selectedPhotoIds.value.size === total;
  });

  /** 全选 / 取消全选（只选当前视图内照片） */
  const toggleSelectAll = () => {
    if (allSelected.value) {
      selectedPhotoIds.value = new Set();
    } else {
      selectedPhotoIds.value = new Set(viewIds());
    }
  };

  /** 取消选择模式 */
  const cancelSelectMode = () => {
    resetDragSelection();
    selectMode.value = false;
    selectedPhotoIds.value = new Set();
  };

  /** 顶栏选择键：仅切换选择模式，不承担任何删除动作
   *
   * 职责拆分：本键只负责调出/收起选择模式与下方操作栏；
   * 归类与删除流程由选择栏对应按钮各自拉起。
   */
  const toggleSelectMode = () => {
    if (deleting.value) return;
    // 感知：当前视图无照片时不进入框选模式，直接给出响应提示
    //    避免空状态下点击选择键无反馈，用户无法感知
    if (viewCount() === 0) {
      showError("暂无照片可选择");
      return;
    }
    if (!selectMode.value) {
      // 进入选择模式
      resetDragSelection();
      selectMode.value = true;
      selectedPhotoIds.value = new Set();
      return;
    }
    // 已在选择模式：退出并清空选中（与「取消」按钮行为一致）
    cancelSelectMode();
  };

  /** 选择栏「删除选中」按钮：拉起删除确认窗口（不直接删除）
   *
   * 误触防御：批量删除不可撤销，必须经 ConfirmDelete 二次确认后
   * 由 confirmDelete → executeBatchDelete 执行。
   */
  const onDeleteSelected = () => {
    if (deleting.value) return;
    // 空选时按钮处于禁用态，此处为事件兜底
    if (selectedPhotoIds.value.size === 0) return;
    showDeleteConfirm.value = true;
  };

  /** 取消删除确认：仅关闭确认窗口，保持选择模式与已选状态不变 */
  const cancelDeleteConfirm = () => {
    showDeleteConfirm.value = false;
  };

  /** 确认删除：关闭确认窗口后执行批量删除 */
  const confirmDelete = async () => {
    if (deleting.value) return;
    showDeleteConfirm.value = false;
    await executeBatchDelete();
  };

  /**
   * 按 metaId 批量删除（选择删除与损坏清理共用）。
   *
   * 响应链路：
   *   1. 同步启动删除（deleteAndPersistBatch 同步登记 pendingDeletionIds 与
   *      快照，杜绝扫描窗口把待删记录回填进缓存）；
   *   2. 立即从相册移除卡片并同步模块缓存——用户操作下一帧即得到响应；
   *   3. 后台等待单次批量删除 IPC（后端按台账展开外置块，前端不逐条解密
   *      meta）+ 落盘确认 + 续传幂等锁释放；
   *   4. 删除未发生（false/异常）时恢复卡片与缓存，绝不出现「界面已删、
   *      磁盘仍在」的隐形丢失。
   *
   * 级联权威来源：外置块台账（chunk id → owner meta id）。前端只提交
   * metaId，后端单次事务删除 meta + 其全部外置块（含瘦身缩略图/块集）。
   *
   * @returns true=删除已提交；false=删除未发生（卡片与缓存已恢复）
   */
  const deleteByMetaIds = async (
    metaIdsInput: number[],
    successMessage: (count: number) => string,
  ): Promise<boolean> => {
    if (deleting.value) return false;
    const metaIds = [...new Set(
      metaIdsInput.filter((id): id is number => typeof id === "number" && id > 0),
    )];
    if (metaIds.length === 0) return true;

    const metaIdSet = new Set(metaIds);
    const photosToRemove = photos.value.filter(
      (p) => typeof p.metaId === "number" && metaIdSet.has(p.metaId),
    );

    deleting.value = true;

    // 先启动删除再移除卡片：异步函数同步段会立即登记待删过滤集合与快照
    const deletePromise: Promise<boolean> = isTauri && metaIds.length > 0
      ? deleteAndPersistBatch(metaIds)
      : Promise.resolve(true);

    // 即刻响应：卡片立即消失，缓存同步为当前视图
    removeShallowItems(photos, p => typeof p.metaId === "number" && metaIdSet.has(p.metaId));
    onViewStructureChanged?.();
    setModuleCache("photos", toPhotoCacheEntries(photos.value));

    try {
      let deleted = false;
      let failure = "";
      try {
        deleted = await deletePromise;
      } catch (e) {
        failure = e instanceof Error ? e.message : String(e);
        console.warn("[deleteByMetaIds] deleteAndPersistBatch 失败", e);
      }
      if (!deleted) {
        // 删除未发生：恢复卡片与缓存（保持记录 ID 升序）
        replaceShallowArray(photos, sortByMetaId([...photos.value, ...photosToRemove]));
        onViewStructureChanged?.();
        setModuleCache("photos", toPhotoCacheEntries(photos.value));
        /* 后端给出的“模块未解锁/台账不可用”等状态可直接指导用户；
         * 仅在无具体原因时回退通用重试提示。 */
        showError(failure || "删除未生效（数据仍保留），请重试");
        return false;
      }

      // 删除已在 worker 单事务内提交并落盘；此处确认缓存落盘并释放续传锁。
      let outcome: Awaited<ReturnType<typeof persistVerthysDetailed>> = { kind: "ok" };
      if (isTauri && metaIds.length > 0) {
        try {
          outcome = await persistVerthysDetailed();
        } catch (e) {
          console.error("[deleteByMetaIds] persistVerthysDetailed 异常", e);
          outcome = { kind: "not_persisted", reason: String(e) };
        }

        // 释放续传幂等锁：优先使用已解密 meta 携带的条目键，并附带记录 ID
        // 由后端按 WAL committed 映射反查（历史 WAL 缺 ID 时两侧互补，
        // meta 未解密/不可解密时也不会阻塞删除）。
        const forgetKeys = photosToRemove
          .map((ph) => ph.meta?.entryKey)
          .filter((key): key is string => typeof key === "string" && key.length > 0);
        try {
          await verthysForgetImportKeys(forgetKeys, metaIds);
        } catch (e) {
          console.warn("[deleteByMetaIds] 续传幂等锁释放失败（不影响删除结果）", e);
        }

        // 失效三层缓存（摘要 + 全量 + 扫描回退），杜绝删除复活
        for (const rid of metaIds) {
          invalidateSummaryRecord(rid);
          invalidateFullRecord(rid);
          invalidateScannedRecord(rid);
        }

        // 孤儿块 GC 为后台收尾：不阻塞删除完成反馈（失败仅推迟到下次时机）
        verthysGcOrphanChunks()
          .then((collected) => {
            if (collected > 0) {
              console.info(`[deleteByMetaIds] 孤儿块 GC 清理 ${collected} 条残留块记录`);
            }
          })
          .catch((e) => console.warn("[deleteByMetaIds] 孤儿块 GC 失败（可下次再触发）", e));
      }

      // 删除成功后才回收缩略图/预览 Blob URL；失败恢复时 URL 仍然有效
      for (const ph of photosToRemove) {
        if (ph.blobUrl) URL.revokeObjectURL(ph.blobUrl);
        if (ph.thumb) revokeThumbUrl(ph.thumb);
        if (typeof ph.metaId === "number" && ph.metaId > 0) {
          photoViewerCache.delete(previewCacheKey(ph.metaId));
          photoViewerCache.delete(fullCacheKey(ph.metaId));
        }
      }

      if (outcome.kind === "not_persisted") {
        showError("删除已执行但落盘校验失败，重启后照片可能恢复。请重试。");
      } else if (outcome.kind === "partial_persisted") {
        showToast(`${successMessage(metaIds.length)}（落盘校验警告）：${outcome.reason}`);
      } else {
        showToast(successMessage(metaIds.length));
      }

      /* 分类归属清理属于删除后的收尾：删除已提交，清理耗时或失败
       * 都不改变删除结果；失败由分类层给出可见告警。 */
      if (onPhotosDeleted) {
        // 微任务隔离：清理回调异常不得反向影响已提交的删除结果
        void Promise.resolve()
          .then(() => onPhotosDeleted(metaIds))
          .catch((e) => {
            console.warn("[deleteByMetaIds] 分类归属清理失败", e);
          });
      }
      return true;
    } finally {
      deleting.value = false;
    }
  };

  /** 执行批量删除（不含确认交互，由 confirmDelete 调用） */
  const executeBatchDelete = async () => {
    if (deleting.value) return;
    const photoIds = Array.from(selectedPhotoIds.value);
    if (photoIds.length === 0) return;
    // 集合命中代替 includes：万张相册全选时避免 O(n·m)
    const idSet = new Set(photoIds);
    const metaIds = photos.value
      .filter((p) => idSet.has(p.id))
      .map((p) => p.metaId)
      .filter((id): id is number => typeof id === "number" && id > 0);

    resetDragSelection();
    selectedPhotoIds.value = new Set();
    selectMode.value = false;

    await deleteByMetaIds(metaIds, (count) => `已删除 ${count} 张照片`);
  };

  /**
   * 清理确定损坏（内容层认证失败）的照片记录。
   *
   * 仅接受调用方经扫描确认的 metaId；删除走与手动删除相同的台账级联、
   * 落盘校验与孤儿块回收链路。调用方必须先取得用户显式确认。
   */
  const cleanupDamaged = async (metaIds: number[]): Promise<boolean> =>
    deleteByMetaIds(metaIds, (count) => `已清理 ${count} 条无法解密的记录`);

  /** 照片点击：选择模式下切换选中，非选择模式下打开查看器 */
  const onPhotoClick = (ph: PhotoEntry, event?: MouseEvent) => {
    // 滑动选择已跨卡片生效：随后的兼容 click 不得再次反转选中
    if (event && performance.now() < suppressClickUntil) return;
    if (selectMode.value) {
      const s = new Set(selectedPhotoIds.value);
      if (s.has(ph.id)) s.delete(ph.id);
      else s.add(ph.id);
      selectedPhotoIds.value = s;
    } else {
      onView(ph);
    }
  };

  return {
    selectMode,
    selectedPhotoIds,
    allSelected,
    deleting,
    toggleSelectAll,
    cancelSelectMode,
    toggleSelectMode,
    onDeleteSelected,
    showDeleteConfirm,
    confirmDelete,
    cancelDeleteConfirm,
    onPhotoClick,
    onPhotoPointerDown,
    onPhotoPointerEnter,
    /** 损坏清理：按扫描确认的 metaId 删除（不可逆，调用方先取用户确认） */
    cleanupDamaged,
  };
}
