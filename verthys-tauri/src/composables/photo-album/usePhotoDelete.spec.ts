// @vitest-environment happy-dom
/**
 * usePhotoDelete.spec.ts — 批量删除链路回归
 *
 * 锁定三条核心契约：
 *   1. 确认删除后卡片当帧移除（用户即刻看到响应），不等待后端 IPC；
 *   2. 前端只提交 metaId，外置块由后端台账展开，不再逐条解密 meta；
 *   3. 删除未发生时恢复卡片与缓存，并给出错误提示（不允许界面已删、磁盘仍在）。
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { shallowRef } from "vue";
import type { PhotoEntry } from "./types";

vi.mock("../../lib/util/keyManager", () => ({
  deleteAndPersistBatch: vi.fn(),
  persistVerthysDetailed: vi.fn(),
  setModuleCache: vi.fn(),
  invalidateSummaryRecord: vi.fn(),
  invalidateFullRecord: vi.fn(),
  invalidateScannedRecord: vi.fn(),
}));

vi.mock("../../lib/verthys", () => ({
  verthysForgetImportKeys: vi.fn(),
  verthysGcOrphanChunks: vi.fn(),
}));

import {
  deleteAndPersistBatch,
  persistVerthysDetailed,
  setModuleCache,
} from "../../lib/util/keyManager";
import { verthysForgetImportKeys, verthysGcOrphanChunks } from "../../lib/verthys";
import { usePhotoDelete } from "./usePhotoDelete";

const deleteMock = vi.mocked(deleteAndPersistBatch);
const persistMock = vi.mocked(persistVerthysDetailed);
const forgetMock = vi.mocked(verthysForgetImportKeys);
const gcMock = vi.mocked(verthysGcOrphanChunks);

function makePhoto(id: number, metaId: number): PhotoEntry {
  return {
    id,
    metaId,
    name: `photo-${id}.jpg`,
    thumb: "",
    size: "1 KB",
    height: 180,
  };
}

function setup() {
  const photos = shallowRef<PhotoEntry[]>([
    makePhoto(101, 11),
    makePhoto(102, 12),
    makePhoto(103, 13),
  ]);
  const showError = vi.fn();
  const showToast = vi.fn();
  const onPhotosDeleted = vi.fn();
  const api = usePhotoDelete({
    photos,
    isTauri: true,
    onView: vi.fn(),
    showError,
    showToast,
    viewIds: () => photos.value.map((p) => p.id),
    viewCount: () => photos.value.length,
    onViewStructureChanged: vi.fn(),
    onPhotosDeleted,
  });
  return { photos, showError, showToast, onPhotosDeleted, ...api };
}

describe("usePhotoDelete 批量删除", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    persistMock.mockResolvedValue({ kind: "ok" });
    forgetMock.mockResolvedValue(undefined);
    gcMock.mockResolvedValue(0);
  });

  it("确认后卡片当帧移除，只提交 metaId，并在成功后释放续传锁", async () => {
    let resolveDelete: (ok: boolean) => void = () => {};
    deleteMock.mockReturnValue(
      new Promise<boolean>((resolve) => {
        resolveDelete = resolve;
      }),
    );

    const { photos, selectedPhotoIds, confirmDelete, deleting, showError, showToast } = setup();
    selectedPhotoIds.value = new Set([101, 102]);

    const running = confirmDelete();

    // 同步断言：后端删除尚未返回，卡片已经消失（即刻响应）
    expect(deleteMock).toHaveBeenCalledTimes(1);
    expect(deleteMock).toHaveBeenCalledWith([11, 12]);
    expect(photos.value.map((p) => p.id)).toEqual([103]);
    expect(deleting.value).toBe(true);
    expect(setModuleCache).toHaveBeenCalled();

    resolveDelete(true);
    await running;

    expect(photos.value.map((p) => p.id)).toEqual([103]);
    expect(forgetMock).toHaveBeenCalledWith([], [11, 12]);
    expect(showError).not.toHaveBeenCalled();
    expect(showToast).toHaveBeenCalledWith("已删除 2 张照片");
    expect(deleting.value).toBe(false);
  });

  it("删除未发生时恢复卡片与缓存，并提示失败", async () => {
    deleteMock.mockResolvedValue(false);

    const { photos, selectedPhotoIds, confirmDelete, deleting, showError } = setup();
    selectedPhotoIds.value = new Set([101, 102]);

    await confirmDelete();

    expect(photos.value.map((p) => p.id)).toEqual([101, 102, 103]);
    expect(setModuleCache).toHaveBeenCalledTimes(2);
    expect(showError).toHaveBeenCalledWith("删除未生效（数据仍保留），请重试");
    expect(forgetMock).not.toHaveBeenCalled();
    expect(deleting.value).toBe(false);
  });

  it("全选只选当前视图，删除成功后触发分类归属清理", async () => {
    deleteMock.mockResolvedValue(true);

    const photos = shallowRef<PhotoEntry[]>([
      makePhoto(101, 11),
      makePhoto(102, 12),
      makePhoto(103, 13),
    ]);
    const onPhotosDeleted = vi.fn();
    const api = usePhotoDelete({
      photos,
      isTauri: true,
      onView: vi.fn(),
      showError: vi.fn(),
      showToast: vi.fn(),
      viewIds: () => [102],
      viewCount: () => 1,
      onPhotosDeleted,
    });

    api.toggleSelectAll();
    expect([...api.selectedPhotoIds.value]).toEqual([102]);

    api.onDeleteSelected();
    await api.confirmDelete();

    expect(deleteMock).toHaveBeenCalledWith([12]);
    expect(onPhotosDeleted).toHaveBeenCalledWith([12]);
  });

  it("损坏清理按 metaId 删除并复用台账级联链路", async () => {
    deleteMock.mockResolvedValue(true);

    const { photos, cleanupDamaged, showToast } = setup();

    const ok = await cleanupDamaged([11, 12]);

    expect(ok).toBe(true);
    expect(deleteMock).toHaveBeenCalledWith([11, 12]);
    expect(photos.value.map((p) => p.id)).toEqual([103]);
    expect(forgetMock).toHaveBeenCalledWith([], [11, 12]);
    expect(showToast).toHaveBeenCalledWith("已清理 2 条无法解密的记录");
  });

  it("空 metaId 列表直接视为成功且不触发后端删除", async () => {
    const { cleanupDamaged } = setup();

    const ok = await cleanupDamaged([]);

    expect(ok).toBe(true);
    expect(deleteMock).not.toHaveBeenCalled();
  });
});

describe("usePhotoDelete 鼠标滑动选择", () => {
  const pointer = (overrides: Partial<PointerEvent> = {}): PointerEvent => ({
    pointerType: "mouse",
    button: 0,
    buttons: 1,
    ...overrides,
  } as unknown as PointerEvent);

  afterEach(() => {
    // 拖拽监听挂在 window 上：每个用例结束必须释放，避免跨用例残留状态
    window.dispatchEvent(new Event("pointerup"));
  });

  it("从空白卡片起滑，批量选中起点与经过项", () => {
    const api = setup();
    api.toggleSelectMode();
    const [a, b, c] = api.photos.value;

    api.onPhotoPointerDown(a, pointer());
    api.onPhotoPointerEnter(b, pointer());
    api.onPhotoPointerEnter(c, pointer());

    expect([...api.selectedPhotoIds.value].sort((x, y) => x - y)).toEqual([101, 102, 103]);
  });

  it("从已选中卡片起滑，批量取消经过项", () => {
    const api = setup();
    api.toggleSelectMode();
    const [a, b, c] = api.photos.value;
    api.selectedPhotoIds.value = new Set([101, 102, 103]);

    api.onPhotoPointerDown(a, pointer());
    api.onPhotoPointerEnter(b, pointer());
    api.onPhotoPointerEnter(c, pointer());

    expect(api.selectedPhotoIds.value.size).toBe(0);
  });

  it("未跨卡片时保留单击切换", () => {
    const api = setup();
    api.toggleSelectMode();
    const [a] = api.photos.value;

    api.onPhotoPointerDown(a, pointer());
    window.dispatchEvent(new Event("pointerup"));
    api.onPhotoClick(a, { detail: 1 } as MouseEvent);

    expect(api.selectedPhotoIds.value.has(101)).toBe(true);
  });

  it("滑动结束后随后的兼容 click 不反转选中", () => {
    const api = setup();
    api.toggleSelectMode();
    const [a, b] = api.photos.value;

    api.onPhotoPointerDown(a, pointer());
    api.onPhotoPointerEnter(b, pointer());
    window.dispatchEvent(new Event("pointerup"));
    const afterDrag = new Set(api.selectedPhotoIds.value);

    api.onPhotoClick(a, { detail: 1 } as MouseEvent);

    expect(api.selectedPhotoIds.value).toEqual(afterDrag);
  });

  it("非选择模式与触控指针不启动滑动选择", () => {
    const api = setup();
    const [a, b] = api.photos.value;

    api.onPhotoPointerDown(a, pointer());
    api.onPhotoPointerEnter(b, pointer());
    expect(api.selectedPhotoIds.value.size).toBe(0);

    api.toggleSelectMode();
    api.onPhotoPointerDown(a, pointer({ pointerType: "touch", buttons: 0 }));
    api.onPhotoPointerEnter(b, pointer({ pointerType: "touch", buttons: 0 }));
    expect(api.selectedPhotoIds.value.size).toBe(0);
  });
});
