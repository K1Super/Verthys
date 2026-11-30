/*
 * photo_category_store.spec.ts — 分类索引记录读写回归
 *
 * 锁定：缓存优先、最新可解析记录、旧记录回退、未来版本只读、
 * 读取失败不写空缓存、先写后删、落盘失败语义与锁定透传。
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../cache/composition/verthys-cache", () => ({
  getModuleCache: vi.fn(),
  setModuleCache: vi.fn(),
  getRecordsDataB64Batch: vi.fn(),
  addFullRecord: vi.fn(),
  invalidateSummaryRecord: vi.fn(),
  invalidateFullRecord: vi.fn(),
  invalidateScannedRecord: vi.fn(),
  persistVerthysDetailed: vi.fn(),
  resolveTypeIds: vi.fn(),
}));

vi.mock("../verthys", () => ({
  verthysAddRecord: vi.fn(),
  verthysDeleteRecord: vi.fn(),
}));

vi.mock("../util/module_crypto", () => ({
  MODULE_ERR_LOCKED: "ERR_00000007",
  ModuleCryptoError: class ModuleCryptoError extends Error {
    readonly code: string;
    constructor(message: string, code: string) {
      super(message);
      this.name = "ModuleCryptoError";
      this.code = code;
    }
  },
  openRecord: vi.fn(),
  sealRecord: vi.fn(),
}));

import {
  addFullRecord,
  getModuleCache,
  getRecordsDataB64Batch,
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
import { serializeToJsonB64 } from "../../utils/codec/json_codec";
import { TYPE_PHOTO_CATEGORY } from "../../constants/record_types";
import {
  PHOTO_CATEGORY_CACHE_KEY,
  loadPhotoCategories,
  savePhotoCategories,
} from "./photo_category_store";
import {
  buildPhotoCategorySnapshot,
  createEmptyPhotoCategorySnapshot,
  type PhotoCategorySnapshot,
} from "./photo_category_model";

const getModuleCacheMock = vi.mocked(getModuleCache);
const setModuleCacheMock = vi.mocked(setModuleCache);
const getRecordsMock = vi.mocked(getRecordsDataB64Batch);
const addFullRecordMock = vi.mocked(addFullRecord);
const persistMock = vi.mocked(persistVerthysDetailed);
const resolveTypeIdsMock = vi.mocked(resolveTypeIds);
const addRecordMock = vi.mocked(verthysAddRecord);
const deleteRecordMock = vi.mocked(verthysDeleteRecord);
const openRecordMock = vi.mocked(openRecord);
const sealRecordMock = vi.mocked(sealRecord);

const validSnapshot: PhotoCategorySnapshot = {
  v: 1,
  categories: [{ id: "c1", name: "分类A", createdAt: 1 }],
  assignments: [[11, "c1"]],
  recentIds: [11],
  updatedAt: 2,
};

describe("loadPhotoCategories", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getModuleCacheMock.mockReturnValue({ data: null, recordId: null });
    resolveTypeIdsMock.mockResolvedValue([]);
  });

  it("模块缓存命中直接返回，不发起记录读取", async () => {
    getModuleCacheMock.mockReturnValue({ data: validSnapshot, recordId: 7 });
    const result = await loadPhotoCategories();
    expect(result.state).toBe("ready");
    expect(result.snapshot).toBe(validSnapshot);
    expect(result.recordId).toBe(7);
    expect(resolveTypeIdsMock).not.toHaveBeenCalled();
  });

  it("无分类记录返回空快照并写入空缓存", async () => {
    const result = await loadPhotoCategories();
    expect(result.state).toBe("ready");
    expect(result.snapshot).toEqual(createEmptyPhotoCategorySnapshot());
    expect(setModuleCacheMock).toHaveBeenCalledWith(
      PHOTO_CATEGORY_CACHE_KEY,
      createEmptyPhotoCategorySnapshot(),
      null,
    );
  });

  it("最新记录可用时以照片模块密钥与 catalog 种类解封", async () => {
    resolveTypeIdsMock.mockResolvedValue([1, 2]);
    getRecordsMock.mockResolvedValue(new Map([[1, "old"], [2, "new"]]));
    openRecordMock.mockImplementation(async (_module, _kind, sealed) => {
      if (sealed !== "new") throw new Error("should not open old");
      return { dataB64: serializeToJsonB64(validSnapshot) };
    });

    const result = await loadPhotoCategories();
    expect(result.state).toBe("ready");
    expect(result.recordId).toBe(2);
    expect(result.snapshot).toEqual(validSnapshot);
    expect(openRecordMock).toHaveBeenCalledWith("photo", "catalog", "new");
    expect(setModuleCacheMock).toHaveBeenCalledWith(PHOTO_CATEGORY_CACHE_KEY, validSnapshot, 2);
  });

  it("最新记录损坏时回退到较旧可用记录", async () => {
    resolveTypeIdsMock.mockResolvedValue([1, 2]);
    getRecordsMock.mockResolvedValue(new Map([[1, "old"], [2, "new"]]));
    openRecordMock.mockImplementation(async (_module, _kind, sealed) => {
      if (sealed === "new") return { dataB64: serializeToJsonB64({ v: 0 }) };
      return { dataB64: serializeToJsonB64(validSnapshot) };
    });

    const result = await loadPhotoCategories();
    expect(result.state).toBe("ready");
    expect(result.recordId).toBe(1);
    expect(result.recoveredFromOlder).toBe(true);
  });

  it("未来版本立即返回 unsupported，不继续回退", async () => {
    resolveTypeIdsMock.mockResolvedValue([1, 2]);
    getRecordsMock.mockResolvedValue(new Map([[1, "old"], [2, "new"]]));
    openRecordMock.mockImplementation(async (_module, _kind, sealed) => {
      if (sealed === "new") return { dataB64: serializeToJsonB64({ v: 2 }) };
      return { dataB64: serializeToJsonB64(validSnapshot) };
    });

    const result = await loadPhotoCategories();
    expect(result.state).toBe("unsupported");
    expect(result.recordId).toBeNull();
    expect(openRecordMock).toHaveBeenCalledTimes(1);
  });

  it("全部记录不可用时返回错误且不写空缓存", async () => {
    resolveTypeIdsMock.mockResolvedValue([1]);
    getRecordsMock.mockResolvedValue(new Map([[1, "bad"]]));
    openRecordMock.mockResolvedValue({ dataB64: serializeToJsonB64({ v: 0 }) });

    const result = await loadPhotoCategories();
    expect(result.state).toBe("error");
    expect(setModuleCacheMock).not.toHaveBeenCalled();
  });

  it("批量取数失败时返回错误且不写空缓存", async () => {
    resolveTypeIdsMock.mockResolvedValue([1]);
    getRecordsMock.mockRejectedValue(new Error("ipc"));

    const result = await loadPhotoCategories();
    expect(result.state).toBe("error");
    expect(setModuleCacheMock).not.toHaveBeenCalled();
  });

  it("模块锁定时透传 locked 且不写空缓存", async () => {
    resolveTypeIdsMock.mockResolvedValue([1]);
    getRecordsMock.mockResolvedValue(new Map([[1, "sealed"]]));
    openRecordMock.mockRejectedValue(new ModuleCryptoError("locked", MODULE_ERR_LOCKED));

    const result = await loadPhotoCategories();
    expect(result.state).toBe("error");
    expect(result.locked).toBe(true);
    expect(setModuleCacheMock).not.toHaveBeenCalled();
  });
});

describe("savePhotoCategories", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getModuleCacheMock.mockReturnValue({ data: null, recordId: 3 });
    resolveTypeIdsMock.mockResolvedValue([3]);
    sealRecordMock.mockResolvedValue("sealed");
    addRecordMock.mockResolvedValue(5);
    deleteRecordMock.mockResolvedValue(true);
    persistMock.mockResolvedValue({ kind: "ok" });
  });

  it("先写新记录，再删除旧记录并同步缓存", async () => {
    const result = await savePhotoCategories(validSnapshot);

    expect(result).toEqual({ ok: true, persisted: true, recordId: 5 });
    expect(sealRecordMock).toHaveBeenCalledWith(
      "photo",
      "catalog",
      serializeToJsonB64(validSnapshot),
    );
    expect(addRecordMock).toHaveBeenCalledWith(
      TYPE_PHOTO_CATEGORY,
      "photo-catalog",
      "sealed",
    );
    expect(addFullRecordMock).toHaveBeenCalledWith(
      5,
      TYPE_PHOTO_CATEGORY,
      "photo-catalog",
      "sealed",
      "sealed".length,
    );
    expect(deleteRecordMock).toHaveBeenCalledWith(3);
    expect(setModuleCacheMock).toHaveBeenCalledWith(PHOTO_CATEGORY_CACHE_KEY, validSnapshot, 5);
    expect(persistMock).toHaveBeenCalledTimes(1);
  });

  it("新记录写入失败时不删除旧记录", async () => {
    addRecordMock.mockResolvedValue(null);
    const result = await savePhotoCategories(validSnapshot);
    expect(result.ok).toBe(false);
    expect(deleteRecordMock).not.toHaveBeenCalled();
    expect(setModuleCacheMock).not.toHaveBeenCalled();
  });

  it("模块锁定透传 locked", async () => {
    sealRecordMock.mockRejectedValue(new ModuleCryptoError("locked", MODULE_ERR_LOCKED));
    const result = await savePhotoCategories(validSnapshot);
    expect(result.ok).toBe(false);
    expect(result.locked).toBe(true);
    expect(addRecordMock).not.toHaveBeenCalled();
  });

  it("封装长度超限时拒绝写入", async () => {
    sealRecordMock.mockResolvedValue("x".repeat(9 * 1024 * 1024 + 1));
    const result = await savePhotoCategories(validSnapshot);
    expect(result.ok).toBe(false);
    expect(addRecordMock).not.toHaveBeenCalled();
  });

  it("落盘校验失败时保留已写入状态并标记", async () => {
    persistMock.mockResolvedValue({ kind: "not_persisted", reason: "io" });
    const result = await savePhotoCategories(validSnapshot);
    expect(result.ok).toBe(true);
    expect(result.persisted).toBe(false);
    expect(result.writtenNotPersisted).toBe(true);
    expect(setModuleCacheMock).toHaveBeenCalled();
  });

  it("空快照也能正常保存", async () => {
    const result = await savePhotoCategories(buildPhotoCategorySnapshot([], new Map(), new Set()));
    expect(result.ok).toBe(true);
    expect(addRecordMock).toHaveBeenCalled();
  });
});
