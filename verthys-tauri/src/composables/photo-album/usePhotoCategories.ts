/*
 * photo-album/usePhotoCategories.ts — 拾光照片分类状态层
 *
 * 职责：分类定义、照片归属、最近导入批次、统计、筛选谓词与保存队列。
 *
 * 设计要点：
 *   - 分类数据为单条加密记录，所有变更合并为最新快照后串行保存；
 *   - 归属/最近集合使用普通 Map/Set，以版本号驱动响应式，避免逐条代理；
 *   - 统计只依赖照片 metaId 集合（结构变化时替换），不跟随逐张解密；
 *   - 保存失败回滚到最近一次已验证快照；新记录已写入但落盘校验失败时
 *     保留状态并明确告警，不伪装成已保存；
 *   - 模块密钥失效时立即清空明文状态与模块缓存，不删除任何记录。
 */
import { computed, shallowRef, watch, type ShallowRef } from "vue";
import { clearModuleCache, moduleKeyReadyRef } from "../../lib/util/keyManager";
import {
  PHOTO_CATEGORY_CACHE_KEY,
  loadPhotoCategories,
  savePhotoCategories,
  type PhotoCategorySaveResult,
} from "../../lib/photo/photo_category_store";
import {
  MAX_PHOTO_CATEGORIES,
  buildPhotoCategorySnapshot,
  computePhotoCategoryStats,
  validatePhotoCategoryName,
  type PhotoCategory,
  type PhotoCategorySnapshot,
} from "../../lib/photo/photo_category_model";
import {
  planCatalogMerge,
  type CatalogMergeStats,
  type PhotoCatalog,
  type PhotoRef,
} from "../../lib/photo/photo_catalog";

/** 分类筛选值：全部 / 最近 / 自定义分类 id */
export type PhotoCategoryFilter = "all" | "recent" | string;

/** 分类加载状态 */
export type PhotoCategoryLoadState = "idle" | "loading" | "ready" | "error" | "unsupported";

/** 导入/还原结算输入：新导入照片、已存在照片与可选分类清单 */
export interface PhotoImportOutcomeInput {
  imported: readonly PhotoRef[];
  existing: readonly PhotoRef[];
  catalog: PhotoCatalog | null;
}

/** 导入/还原结算结果 */
export interface PhotoImportOutcomeResult {
  ok: boolean;
  stats?: CatalogMergeStats;
}

/** 依赖注入接口 */
export interface UsePhotoCategoriesDeps {
  /** 是否 Tauri 环境（浏览器演示模式不启用分类） */
  isTauri: boolean;
  /** 当前照片 metaId 集合（由数据层在结构变化时整体替换） */
  photoMetaIds: ShallowRef<ReadonlySet<number>>;
  /** 显示错误提示 */
  showError: (msg: string) => void;
  /** 显示非错误状态提示 */
  showToast: (msg: string) => void;
}

/** 生成不可变分类 id（无需密码学强度，只需会话内唯一） */
function createCategoryId(): string {
  const cryptoObj = globalThis.crypto;
  if (cryptoObj && typeof cryptoObj.randomUUID === "function") {
    return `c_${cryptoObj.randomUUID()}`;
  }
  return `c_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}

export function usePhotoCategories(deps: UsePhotoCategoriesDeps) {
  const { isTauri, photoMetaIds, showError, showToast } = deps;

  /* ===== 状态 ===== */
  const categories = shallowRef<PhotoCategory[]>([]);
  /** 照片 metaId → categoryId（普通 Map，版本号驱动响应式） */
  const assignments = new Map<number, string>();
  /** 最近一次成功导入的照片 metaId */
  const recentSet = new Set<number>();

  const activeFilter = shallowRef<PhotoCategoryFilter>("all");
  const loadState = shallowRef<PhotoCategoryLoadState>("idle");
  const loadError = shallowRef("");

  const categoryVersion = shallowRef(0);
  const assignmentVersion = shallowRef(0);
  const recentVersion = shallowRef(0);
  /** 任一分类数据变化（供视图谓词重算） */
  const dataVersion = shallowRef(0);

  /* ===== 统计 ===== */
  const stats = computed(() => {
    // 显式读取版本号：Map/Set 为普通容器，需要版本驱动重算
    categoryVersion.value;
    assignmentVersion.value;
    recentVersion.value;
    const ids = new Set(categories.value.map((item) => item.id));
    return computePhotoCategoryStats(photoMetaIds.value, assignments, recentSet, ids);
  });

  /** 每个分类的当前照片数（缺失分类按 0 处理） */
  const counts = computed<ReadonlyMap<string, number>>(() => stats.value.counts);
  /** 最近集合中仍存在且未归类的照片数 */
  const recentCount = computed(() => stats.value.recentCount);
  /** 当前库内照片总数 */
  const allCount = computed(() => stats.value.allCount);

  /** 「最近」剩余数归零：当前停留「最近」时立即回落「全部」。
   *
   * 归类、删除照片、快照回滚都会改变剩余数；筛选值必须与标签可见性
   * 守住同一不变量，否则会停在标签已隐藏、无法再经界面进入的视图。 */
  watch(recentCount, (count) => {
    if (count === 0 && activeFilter.value === "recent") activeFilter.value = "all";
  }, { flush: "sync" });

  /* ===== 保存队列 ===== */
  let lastPersisted: PhotoCategorySnapshot | null = null;
  let saving = false;
  let dirty = false;
  let activeSave: Promise<PhotoCategorySaveResult> | null = null;
  let generation = 0;
  let disposed = false;

  /** 当前状态构造快照 */
  const buildSnapshot = (): PhotoCategorySnapshot =>
    buildPhotoCategorySnapshot(categories.value, assignments, recentSet);

  /** 应用快照到内存状态（加载/回滚共用；不触发保存） */
  const applySnapshot = (snapshot: PhotoCategorySnapshot): void => {
    categories.value = snapshot.categories.map((item) => ({ ...item }));
    assignments.clear();
    for (const [metaId, categoryId] of snapshot.assignments) {
      assignments.set(metaId, categoryId);
    }
    recentSet.clear();
    for (const metaId of snapshot.recentIds) recentSet.add(metaId);

    categoryVersion.value++;
    assignmentVersion.value++;
    recentVersion.value++;
    dataVersion.value++;
    ensureActiveFilterValid();
  };

  /** 当前筛选值失效时回落到“全部”（标签已隐藏的视图不得成为当前筛选） */
  const ensureActiveFilterValid = (): void => {
    const current = activeFilter.value;
    if (current === "all") return;
    if (current === "recent") {
      if (recentCount.value === 0) activeFilter.value = "all";
      return;
    }
    if (!categories.value.some((item) => item.id === current)) {
      activeFilter.value = "all";
    }
  };

  /** 回滚到最近一次已验证快照（仅在保存失败且无可确认写入时调用） */
  const revertToLastPersisted = (): void => {
    if (!lastPersisted) return;
    applySnapshot(lastPersisted);
  };

  /** 保存循环：单飞行；期间新变更合并为下一轮最新快照 */
  const runSaveLoop = async (): Promise<PhotoCategorySaveResult> => {
    saving = true;
    const gen = generation;
    let result: PhotoCategorySaveResult = {
      ok: false,
      persisted: false,
      error: "分类保存失败",
    };
    try {
      for (;;) {
        dirty = false;
        const snapshot = buildSnapshot();
        result = await savePhotoCategories(snapshot);
        if (gen !== generation) {
          // 会话已重置：结果不再回写状态，避免锁定后出现“保存成功”提示
          return { ok: false, persisted: false, error: "会话已重置" };
        }
        if (result.ok) {
          lastPersisted = snapshot;
        } else {
          break;
        }
        if (!dirty) break;
      }
      return result;
    } catch (e) {
      return {
        ok: false,
        persisted: false,
        error: e instanceof Error ? e.message : "分类保存失败",
      };
    } finally {
      saving = false;
      activeSave = null;
    }
  };

  /** 请求保存（合并连续变更） */
  const flush = (): Promise<PhotoCategorySaveResult> => {
    if (saving && activeSave) {
      dirty = true;
      return activeSave;
    }
    activeSave = runSaveLoop();
    return activeSave;
  };

  /**
   * 提交一次已作用到内存的变更并等待保存。
   *
   * - 保存失败（新记录未写入）：回滚到最近已验证快照并红字提示；
   * - 新记录已写入、落盘校验失败：保留状态并提示，不回滚；
   * - 成功后按需提示。
   */
  const commit = async (successMessage?: string): Promise<boolean> => {
    if (loadState.value !== "ready" || !moduleKeyReadyRef.value.photo) {
      showError("分类当前不可用，请重新验证模块密钥");
      return false;
    }
    const gen = generation;
    const result = await flush();
    if (disposed || gen !== generation) return false;

    if (!result.ok) {
      revertToLastPersisted();
      showError(result.error ?? "分类保存失败，请重试");
      return false;
    }
    if (!result.persisted) {
      showError(result.error ?? "分类已更新，但落盘校验未通过");
      return true;
    }
    if (successMessage) showToast(successMessage);
    return true;
  };

  /* ===== 加载 ===== */
  const load = async (): Promise<void> => {
    if (!isTauri) return;
    if (!moduleKeyReadyRef.value.photo) {
      loadState.value = "error";
      loadError.value = "分类不可用";
      return;
    }
    loadState.value = "loading";
    loadError.value = "";
    try {
      const result = await loadPhotoCategories();
      if (disposed) return;
      if (result.state === "unsupported") {
        loadState.value = "unsupported";
        loadError.value = result.error ?? "分类版本不受支持";
        return;
      }
      if (result.state === "error") {
        loadState.value = "error";
        loadError.value = result.locked ? "分类不可用" : (result.error ?? "分类记录读取失败");
        return;
      }

      applySnapshot(result.snapshot);
      lastPersisted = buildPhotoCategorySnapshot(
        result.snapshot.categories,
        new Map(result.snapshot.assignments),
        new Set(result.snapshot.recentIds),
        result.snapshot.updatedAt,
      );
      activeFilter.value = "all";
      loadState.value = "ready";
      loadError.value = "";

      if (result.recoveredFromOlder) {
        showError("分类记录已回退到较早版本，请检查分类是否完整");
      } else if (result.degraded) {
        showToast("分类记录包含异常条目，已自动跳过");
      }
    } catch (e) {
      if (disposed) return;
      loadState.value = "error";
      loadError.value = "分类记录读取失败";
      console.warn("[usePhotoCategories] 加载异常", e);
    }
  };

  /** 重试加载（版本不支持时重试无意义，保持只读） */
  const retryLoad = async (): Promise<void> => {
    if (loadState.value === "unsupported") return;
    await load();
  };

  /* ===== 筛选 ===== */
  /** 设置当前筛选（不改变照片数据；视图层监听 activeFilter 重建索引）
   *
   * 「最近」的进入条件与标签可见性同源：剩余未归类数为 0 时不可进入，
   * 请求一律回落「全部」，避免筛选值指向已隐藏的标签。 */
  const setActiveFilter = (next: PhotoCategoryFilter): void => {
    if (next === "all" || next === "recent") {
      activeFilter.value = next === "recent" && recentCount.value === 0 ? "all" : next;
      return;
    }
    if (categories.value.some((item) => item.id === next)) {
      activeFilter.value = next;
    }
  };

  /**
   * 指定筛选值下的成员判定。
   *
   * 视图谓词必须捕获创建时的筛选值，不能回调时再读 activeFilter：
   * 否则筛选切换与索引重建之间存在一个“旧索引 + 新筛选”的瞬时错配窗口。
   */
  const matchesFilter = (filter: PhotoCategoryFilter, metaId: number): boolean => {
    if (filter === "all") return true;
    if (filter === "recent") {
      return recentSet.has(metaId) && !assignments.has(metaId);
    }
    return assignments.get(metaId) === filter;
  };

  /** 当前筛选谓词（供视图索引；读实时 Map/Set） */
  const matchesActiveFilter = (metaId: number): boolean =>
    matchesFilter(activeFilter.value, metaId);

  /** 照片当前归属分类 id（未知分类按未归属处理） */
  const categoryOf = (metaId: number): string | undefined => {
    const id = assignments.get(metaId);
    if (!id) return undefined;
    return categories.value.some((item) => item.id === id) ? id : undefined;
  };

  /* ===== 分类 CRUD ===== */
  const createCategory = async (rawName: string): Promise<boolean> => {
    if (loadState.value !== "ready") {
      showError("分类当前不可用");
      return false;
    }
    if (categories.value.length >= MAX_PHOTO_CATEGORIES) {
      showError("分类数量已达上限");
      return false;
    }
    const validation = validatePhotoCategoryName(rawName, categories.value);
    if (!validation.ok) {
      showError(validation.reason);
      return false;
    }
    const next: PhotoCategory = {
      id: createCategoryId(),
      name: validation.name,
      createdAt: Date.now(),
    };
    categories.value = [...categories.value, next];
    categoryVersion.value++;
    dataVersion.value++;
    return commit();
  };

  const renameCategory = async (categoryId: string, rawName: string): Promise<boolean> => {
    if (loadState.value !== "ready") return false;
    const target = categories.value.find((item) => item.id === categoryId);
    if (!target) {
      showError("分类不存在");
      return false;
    }
    const validation = validatePhotoCategoryName(
      rawName,
      categories.value.filter((item) => item.id !== categoryId),
    );
    if (!validation.ok) {
      showError(validation.reason);
      return false;
    }
    if (validation.name === target.name) return true;
    categories.value = categories.value.map((item) =>
      item.id === categoryId ? { ...item, name: validation.name } : item,
    );
    categoryVersion.value++;
    dataVersion.value++;
    return commit();
  };

  const deleteCategory = async (categoryId: string): Promise<boolean> => {
    if (loadState.value !== "ready") return false;
    const target = categories.value.find((item) => item.id === categoryId);
    if (!target) return true;

    categories.value = categories.value.filter((item) => item.id !== categoryId);
    let removedAssignments = 0;
    for (const [metaId, assignedId] of assignments) {
      if (assignedId === categoryId) {
        assignments.delete(metaId);
        removedAssignments++;
      }
    }
    categoryVersion.value++;
    if (removedAssignments > 0) assignmentVersion.value++;
    dataVersion.value++;
    if (activeFilter.value === categoryId) activeFilter.value = "all";

    return commit(`已删除分类「${target.name}」`);
  };

  /* ===== 归属 ===== */
  /**
   * 批量设置归属。
   *
   * @param metaIds 目标照片 metaId
   * @param categoryId 目标分类；null 表示移出分类
   */
  const assign = async (
    metaIdsInput: readonly number[],
    categoryId: string | null,
  ): Promise<boolean> => {
    if (loadState.value !== "ready") {
      showError("分类当前不可用");
      return false;
    }
    if (categoryId !== null && !categories.value.some((item) => item.id === categoryId)) {
      showError("分类不存在");
      return false;
    }

    const metaIds = [...new Set(
      metaIdsInput.filter(
        (id): id is number => typeof id === "number" && Number.isSafeInteger(id) && id > 0,
      ),
    )];
    if (metaIds.length === 0) return true;

    let changed = 0;
    for (const metaId of metaIds) {
      const current = assignments.get(metaId);
      if (categoryId === null) {
        if (current !== undefined) {
          assignments.delete(metaId);
          changed++;
        }
        continue;
      }
      if (current !== categoryId) {
        assignments.set(metaId, categoryId);
        changed++;
      }
    }
    if (changed === 0) return true;

    assignmentVersion.value++;
    dataVersion.value++;
    const targetName = categoryId === null
      ? ""
      : (categories.value.find((item) => item.id === categoryId)?.name ?? "");
    return commit(
      categoryId === null
        ? `已移出分类 ${changed} 张`
        : `已归类 ${changed} 张${targetName ? ` · ${targetName}` : ""}`,
    );
  };

  /**
   * 导入/还原结算：最近批次与备份分类合并为一次快照提交。
   *
   * 非破坏性：照片已有归属时不覆盖，只补齐未归类照片；分类不可用时
   * 不触碰任何状态并明确报错。照片本身已落盘，本方法失败不回滚照片。
   */
  const applyImportOutcome = async (
    input: PhotoImportOutcomeInput,
  ): Promise<PhotoImportOutcomeResult> => {
    if (loadState.value !== "ready" || !moduleKeyReadyRef.value.photo) {
      if (input.catalog) {
        showError("照片已导入，但分类不可用，标签未恢复");
      }
      return { ok: false };
    }

    const plan = input.catalog
      ? planCatalogMerge({
          catalog: input.catalog,
          categories: categories.value,
          assignments,
          refs: [...input.imported, ...input.existing],
          createId: createCategoryId,
        })
      : null;

    const importedIds = input.imported
      .map((ref) => ref.metaId)
      .filter((id): id is number => typeof id === "number" && Number.isSafeInteger(id) && id > 0);
    const recentChanged = importedIds.length > 0;
    if (!plan?.changed && !recentChanged) {
      const stats = plan?.stats;
      if (stats && (stats.conflicts > 0 || stats.unmatched > 0
        || stats.skippedAssignments > 0 || stats.skippedCategories > 0)) {
        showToast(
          `标签未变更：冲突 ${stats.conflicts} · 未匹配 ${stats.unmatched} · 跳过 ${stats.skippedAssignments + stats.skippedCategories}`,
        );
      }
      return { ok: true, stats };
    }

    if (plan?.changed) {
      categories.value = plan.categories;
      const nextAssignments = plan.assignments;
      const currentIds = new Set(categories.value.map((item) => item.id));
      let assignmentChanged = false;
      for (const [metaId, categoryId] of nextAssignments) {
        if (assignments.get(metaId) !== categoryId && currentIds.has(categoryId)) {
          assignments.set(metaId, categoryId);
          assignmentChanged = true;
        }
      }
      categoryVersion.value++;
      if (assignmentChanged) assignmentVersion.value++;
      dataVersion.value++;
    }

    if (recentChanged) {
      recentSet.clear();
      for (const metaId of importedIds) recentSet.add(metaId);
      recentVersion.value++;
      dataVersion.value++;
    }

    const stats = plan?.stats;
    const summary = stats
      ? [
          stats.createdCategories > 0 ? `新增分类 ${stats.createdCategories}` : "",
          stats.appliedAssignments > 0 ? `归类 ${stats.appliedAssignments} 张` : "",
          stats.conflicts > 0 ? `跳过冲突 ${stats.conflicts} 张` : "",
        ].filter(Boolean).join(" · ")
      : "";
    const ok = await commit(summary || undefined);
    return { ok, stats };
  };

  /** 设置最近导入批次（整体替换；由导入成功回调调用） */
  const setRecentBatch = async (metaIdsInput: readonly number[]): Promise<boolean> => {
    if (loadState.value !== "ready") return false;
    const next = new Set<number>();
    for (const id of metaIdsInput) {
      if (typeof id === "number" && Number.isSafeInteger(id) && id > 0) next.add(id);
    }
    if (next.size === 0) return true;

    let same = next.size === recentSet.size;
    if (same) {
      for (const id of next) {
        if (!recentSet.has(id)) {
          same = false;
          break;
        }
      }
    }
    if (same) return true;

    recentSet.clear();
    for (const id of next) recentSet.add(id);
    recentVersion.value++;
    dataVersion.value++;
    return commit();
  };

  /** 删除照片后清理其归属（照片已删除；失败只告警，不阻断删除结果） */
  const removeAssignmentsForDeletedPhotos = async (
    metaIds: readonly number[],
  ): Promise<void> => {
    if (loadState.value !== "ready") return;
    let removed = 0;
    for (const metaId of metaIds) {
      if (assignments.delete(metaId)) removed++;
    }
    if (removed === 0) return;
    assignmentVersion.value++;
    dataVersion.value++;
    const ok = await commit();
    if (!ok) showError("照片已删除，但分类归属清理未完成");
  };

  /* ===== 锁定联动 ===== */
  watch(() => moduleKeyReadyRef.value.photo, (ready) => {
    if (ready) return;
    generation++;
    categories.value = [];
    assignments.clear();
    recentSet.clear();
    activeFilter.value = "all";
    categoryVersion.value++;
    assignmentVersion.value++;
    recentVersion.value++;
    dataVersion.value++;
    loadState.value = "error";
    loadError.value = "分类不可用";
    lastPersisted = null;
    clearModuleCache(PHOTO_CATEGORY_CACHE_KEY);
  });

  /** 作用域销毁：停止提示回写（在途保存仍由存储层完成落盘） */
  const dispose = (): void => {
    disposed = true;
    generation++;
  };

  return {
    // 状态
    categories,
    activeFilter,
    loadState,
    loadError,
    dataVersion,
    // 统计
    counts,
    recentCount,
    allCount,
    // 生命周期
    load,
    retryLoad,
    dispose,
    // 筛选
    setActiveFilter,
    matchesFilter,
    matchesActiveFilter,
    categoryOf,
    // 分类
    createCategory,
    renameCategory,
    deleteCategory,
    // 归属与最近
    assign,
    applyImportOutcome,
    setRecentBatch,
    removeAssignmentsForDeletedPhotos,
  };
}
