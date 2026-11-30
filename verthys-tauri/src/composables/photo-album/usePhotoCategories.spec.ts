/*
 * usePhotoCategories.spec.ts — 分类状态层回归
 *
 * 锁定：加载/统计、单分类归属、最近批次整体替换、删除分类回流、
 * 保存失败回滚、落盘失败保留、模块锁定清空与筛选谓词。
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { nextTick, shallowRef } from "vue";

vi.mock("../../lib/photo/photo_category_store", () => ({
  PHOTO_CATEGORY_CACHE_KEY: "photo_categories",
  loadPhotoCategories: vi.fn(),
  savePhotoCategories: vi.fn(),
}));

vi.mock("../../lib/util/keyManager", async () => {
  const { ref } = await import("vue");
  return {
    moduleKeyReadyRef: ref({ photo: true }),
    clearModuleCache: vi.fn(),
  };
});

import {
  loadPhotoCategories,
  savePhotoCategories,
} from "../../lib/photo/photo_category_store";
import { clearModuleCache, moduleKeyReadyRef } from "../../lib/util/keyManager";
import {
  buildPhotoCategorySnapshot,
  createEmptyPhotoCategorySnapshot,
  type PhotoCategorySnapshot,
} from "../../lib/photo/photo_category_model";
import { usePhotoCategories } from "./usePhotoCategories";

const loadMock = vi.mocked(loadPhotoCategories);
const saveMock = vi.mocked(savePhotoCategories);
const clearCacheMock = vi.mocked(clearModuleCache);

const ready = (snapshot: PhotoCategorySnapshot = createEmptyPhotoCategorySnapshot()) => ({
  snapshot,
  recordId: null,
  state: "ready" as const,
});

function setup(ids: number[] = [11, 12, 13]) {
  const photoMetaIds = shallowRef<ReadonlySet<number>>(new Set(ids));
  const showError = vi.fn();
  const showToast = vi.fn();
  const api = usePhotoCategories({
    isTauri: true,
    photoMetaIds,
    showError,
    showToast,
  });
  return { photoMetaIds, showError, showToast, ...api };
}

describe("usePhotoCategories", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    moduleKeyReadyRef.value.photo = true;
    loadMock.mockResolvedValue(ready());
    saveMock.mockResolvedValue({ ok: true, persisted: true, recordId: 1 });
  });

  it("加载空快照后全部计数来自照片集合", async () => {
    const api = setup([11, 12, 13]);
    await api.load();
    expect(api.loadState.value).toBe("ready");
    expect(api.allCount.value).toBe(3);
    expect(api.recentCount.value).toBe(0);
  });

  it("新建、重命名与单分类归属", async () => {
    const api = setup();
    await api.load();

    const created = await api.createCategory("分类A");
    expect(created).toBe(true);
    expect(api.categories.value).toHaveLength(1);
    const id = api.categories.value[0].id;

    const renamed = await api.renameCategory(id, "分类乙");
    expect(renamed).toBe(true);
    expect(api.categories.value[0].name).toBe("分类乙");

    const assigned = await api.assign([11, 12], id);
    expect(assigned).toBe(true);
    expect(api.counts.value.get(id)).toBe(2);
    expect(api.categoryOf(11)).toBe(id);

    // 单分类：改派后旧分类不再计数
    const second = await api.createCategory("分类丙");
    expect(second).toBe(true);
    const secondId = api.categories.value[1].id;
    await api.assign([11], secondId);
    expect(api.counts.value.get(id)).toBe(1);
    expect(api.counts.value.get(secondId)).toBe(1);
  });

  it("最近集合整体替换；归类离开最近，移出后回归", async () => {
    const api = setup();
    await api.load();
    await api.createCategory("分类A");
    const id = api.categories.value[0].id;

    await api.setRecentBatch([11, 12, 13]);
    expect(api.recentCount.value).toBe(3);

    await api.assign([11], id);
    expect(api.recentCount.value).toBe(2);
    expect(api.matchesActiveFilter(11)).toBe(true); // all

    await api.setActiveFilter("recent");
    expect(api.matchesActiveFilter(11)).toBe(false);
    expect(api.matchesActiveFilter(12)).toBe(true);

    await api.assign([11], null);
    expect(api.recentCount.value).toBe(3);

    // 新导入整体替换：旧批次的未归类照片不再进入最近
    await api.setRecentBatch([13]);
    expect(api.recentCount.value).toBe(1);
    expect(api.matchesActiveFilter(11)).toBe(false);
  });

  it("最近剩余数归零：筛选回落全部，且不可再进入最近", async () => {
    const api = setup();
    await api.load();
    await api.createCategory("分类A");
    const id = api.categories.value[0].id;
    await api.setRecentBatch([11, 12]);

    await api.setActiveFilter("recent");
    expect(api.activeFilter.value).toBe("recent");

    await api.assign([11, 12], id);
    expect(api.recentCount.value).toBe(0);
    expect(api.activeFilter.value).toBe("all");

    // 批次仍保留，但剩余数为 0：进入最近与标签可见性遵循同一条件
    api.setActiveFilter("recent");
    expect(api.activeFilter.value).toBe("all");
  });

  it("照片集合缩小使最近剩余数归零时同样回落全部", async () => {
    const api = setup();
    await api.load();
    await api.setRecentBatch([11, 12]);
    await api.setActiveFilter("recent");
    expect(api.activeFilter.value).toBe("recent");

    api.photoMetaIds.value = new Set([13]);
    await nextTick();
    expect(api.recentCount.value).toBe(0);
    expect(api.activeFilter.value).toBe("all");
  });

  it("删除分类会移除归属；当前筛选回到全部", async () => {
    const api = setup();
    await api.load();
    await api.createCategory("分类A");
    const id = api.categories.value[0].id;
    await api.assign([11], id);
    api.setActiveFilter(id);
    expect(api.activeFilter.value).toBe(id);

    await api.deleteCategory(id);
    expect(api.categories.value).toHaveLength(0);
    expect(api.categoryOf(11)).toBeUndefined();
    expect(api.activeFilter.value).toBe("all");
    expect(api.counts.value.size).toBe(0);
  });

  it("保存失败回滚到最近一次已验证快照", async () => {
    const api = setup();
    await api.load();
    await api.createCategory("分类A");
    const id = api.categories.value[0].id;

    saveMock.mockResolvedValueOnce({ ok: false, persisted: false, error: "write failed" });
    const ok = await api.assign([11], id);

    expect(ok).toBe(false);
    expect(api.categoryOf(11)).toBeUndefined();
    expect(api.showError).toHaveBeenCalledWith("write failed");
  });

  it("新记录已写入但落盘失败时保留状态并告警", async () => {
    const api = setup();
    await api.load();
    await api.createCategory("分类A");
    const id = api.categories.value[0].id;

    saveMock.mockResolvedValueOnce({
      ok: true,
      persisted: false,
      recordId: 2,
      writtenNotPersisted: true,
      error: "分类已更新，但落盘校验未通过",
    });
    const ok = await api.assign([11], id);

    expect(ok).toBe(true);
    expect(api.categoryOf(11)).toBe(id);
    expect(api.showError).toHaveBeenCalledWith("分类已更新，但落盘校验未通过");
  });

  it("最近批次不参与自动归类；导入只设置最近集合", async () => {
    const api = setup();
    await api.load();
    await api.setRecentBatch([11, 12]);
    expect(api.categories.value).toHaveLength(0);
    expect(api.recentCount.value).toBe(2);
    expect(api.categoryOf(11)).toBeUndefined();
  });

  it("删除照片后清理归属且计数随之收敛", async () => {
    const api = setup();
    await api.load();
    await api.createCategory("分类A");
    const id = api.categories.value[0].id;
    await api.assign([11, 12], id);

    api.photoMetaIds.value = new Set([11, 13]);
    await nextTick();
    expect(api.counts.value.get(id)).toBe(1);

    await api.removeAssignmentsForDeletedPhotos([12]);
    expect(api.counts.value.get(id)).toBe(1);
    expect(api.categoryOf(12)).toBeUndefined();
  });

  it("无效筛选值不生效", async () => {
    const api = setup();
    await api.load();
    api.setActiveFilter("missing");
    expect(api.activeFilter.value).toBe("all");
  });

  it("模块锁定后清空明文状态与模块缓存", async () => {
    const api = setup();
    await api.load();
    await api.createCategory("分类A");
    expect(api.categories.value).toHaveLength(1);

    moduleKeyReadyRef.value.photo = false;
    await nextTick();

    expect(api.categories.value).toHaveLength(0);
    expect(api.loadState.value).toBe("error");
    expect(clearCacheMock).toHaveBeenCalledWith("photo_categories");
  });

  it("读取记录中的归属与最近集合后统计正确", async () => {
    const snapshot = buildPhotoCategorySnapshot(
      [{ id: "c1", name: "分类A", createdAt: 1 }],
      new Map([[11, "c1"], [99, "c1"]]),
      new Set([12, 13, 99]),
    );
    loadMock.mockResolvedValue({ snapshot, recordId: 9, state: "ready" });
    const api = setup();
    await api.load();

    expect(api.allCount.value).toBe(3);
    expect(api.counts.value.get("c1")).toBe(1); // 99 不在当前照片集合
    expect(api.recentCount.value).toBe(2);       // 12、13；99 不在集合
  });

  it("还原分类：同名复用、未归类补齐、一次提交", async () => {
    const snapshot = buildPhotoCategorySnapshot(
      [{ id: "c1", name: "旅行", createdAt: 1 }],
      new Map(),
      new Set(),
    );
    loadMock.mockResolvedValue({ snapshot, recordId: 9, state: "ready" });
    const api = setup();
    await api.load();

    const result = await api.applyImportOutcome({
      imported: [{ metaId: 11, fileHash: "a".repeat(64) }],
      existing: [],
      catalog: {
        v: 1,
        categories: [{ name: "旅行", createdAt: 1 }],
        assignments: [["a".repeat(64), 0]],
      },
    });

    expect(result.ok).toBe(true);
    expect(api.categoryOf(11)).toBe("c1");
    expect(api.recentCount.value).toBe(0);
    expect(saveMock).toHaveBeenCalledTimes(1);
  });

  it("还原分类：已有归属不覆盖且不触发写入", async () => {
    const snapshot = buildPhotoCategorySnapshot(
      [
        { id: "c1", name: "旅行", createdAt: 1 },
        { id: "c2", name: "工作", createdAt: 2 },
      ],
      new Map([[11, "c2"]]),
      new Set(),
    );
    loadMock.mockResolvedValue({ snapshot, recordId: 9, state: "ready" });
    const api = setup();
    await api.load();

    const result = await api.applyImportOutcome({
      imported: [],
      existing: [{ metaId: 11, fileHash: "a".repeat(64) }],
      catalog: {
        v: 1,
        categories: [{ name: "旅行", createdAt: 1 }],
        assignments: [["a".repeat(64), 0]],
      },
    });

    expect(result.ok).toBe(true);
    expect(result.stats?.conflicts).toBe(1);
    expect(api.categoryOf(11)).toBe("c2");
    expect(saveMock).not.toHaveBeenCalled();
  });
});
