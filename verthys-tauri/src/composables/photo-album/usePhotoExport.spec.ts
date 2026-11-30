/**
 * usePhotoExport.spec.ts — 桌面原生导出回归
 *
 * 覆盖：三种格式映射、错误码文案与取消路径。
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { effectScope, shallowRef, type EffectScope } from "vue";

const { exportStartMock, saveMock, openMock } = vi.hoisted(() => ({
  exportStartMock: vi.fn(),
  saveMock: vi.fn(),
  openMock: vi.fn(),
}));

vi.mock("../../lib/verthys", () => ({
  photoExportStart: exportStartMock,
}));
vi.mock("@tauri-apps/plugin-dialog", () => ({
  open: openMock,
  save: saveMock,
}));
vi.mock("./utils", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./utils")>();
  return {
    ...actual,
    downloadBlob: vi.fn(),
  };
});

import { usePhotoExport } from "./usePhotoExport";
import type { PhotoEntry } from "./types";

const photo = (id: number): PhotoEntry => ({
  id,
  metaId: id,
  name: `p${id}.jpg`,
  thumb: "",
  size: "3B",
  height: 180,
  loaded: true,
});

function makeExport(photos: PhotoEntry[], isTauri = true): {
  api: ReturnType<typeof usePhotoExport>;
  scope: EffectScope;
} {
  const scope = effectScope();
  const api = scope.run(() =>
    usePhotoExport({
      photos: shallowRef(photos),
      isTauri,
      ensurePhotoKey: () => true,
      showError: vi.fn(),
      showExportDone: vi.fn(),
      showCopied: vi.fn(),
    }),
  )!;
  api.showExportDialog.value = true;
  api.exportPath.value = isTauri ? "C:/out" : "browser_download";
  api.exportToken.value = "token-12345678";
  return { api, scope };
}

const nativeOk = (exported: number) => ({
  ok: true,
  exported,
  failed: [],
  total: exported,
  elapsedMs: 1,
  cancelled: false,
});

describe("usePhotoExport — 桌面原生链路", () => {
  let scope: EffectScope;

  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    scope?.stop();
    vi.useRealTimers();
  });

  it.each([
    ["single", "venc-single"],
    ["multiple", "venc-multiple"],
    ["original", "original"],
  ] as const)("格式 %s 映射到原生 %s", async (uiFormat, nativeFormat) => {
    exportStartMock.mockResolvedValue(nativeOk(1));
    const ctx = makeExport([photo(1)]);
    scope = ctx.scope;
    ctx.api.exportFormat.value = uiFormat;
    ctx.api.exportSelectedIds.value = new Set([1]);

    await ctx.api.doExport();

    expect(exportStartMock).toHaveBeenCalledTimes(1);
    expect(exportStartMock.mock.calls[0][1]).toBe(nativeFormat);
    expect(exportStartMock.mock.calls[0][0]).toEqual([1]);
  });

  it("E_EXPORT_TOO_LARGE 给出多文件模式提示", async () => {
    exportStartMock.mockResolvedValue({
      ok: false, exported: 0, failed: [], total: 1, elapsedMs: 1,
      cancelled: false,
      errorCode: "E_EXPORT_TOO_LARGE",
      error: "预计容器体积超过单文件上限，请改用多文件导出",
    });
    const ctx = makeExport([photo(1)]);
    scope = ctx.scope;
    ctx.api.exportFormat.value = "single";
    ctx.api.exportSelectedIds.value = new Set([1]);

    await ctx.api.doExport();

    /* 原生链路已按容器版本给出准确原因，前端必须原样呈现而不是
     * 套用旧版 2 GB 常量读数。 */
    expect(ctx.api.exportStatus.value).toContain("超过单文件上限");
    expect(ctx.api.exportStatus.value).toContain("多文件导出");
  });

  it("取消时状态如实显示已导出数量", async () => {
    exportStartMock.mockResolvedValue({
      ok: false, exported: 2, failed: [], total: 3, elapsedMs: 1,
      cancelled: true,
    });
    const ctx = makeExport([photo(1), photo(2), photo(3)]);
    scope = ctx.scope;
    ctx.api.exportFormat.value = "multiple";
    ctx.api.exportSelectedIds.value = new Set([1, 2, 3]);

    await ctx.api.doExport();

    expect(ctx.api.exportStatus.value).toContain("已导出 2 个");
  });

  it("原生失败明细按原因分类计入结果", async () => {
    /* 保留最小失败路径回归：失败计数与状态文案由结果派生 */
    exportStartMock.mockResolvedValue({
      ok: false, exported: 1, total: 2, elapsedMs: 1, cancelled: false,
      failed: [{ index: 1, name: "p2.jpg", reason: "decrypt-failed" }],
    });
    const ctx = makeExport([photo(1), photo(2)]);
    scope = ctx.scope;
    ctx.api.exportFormat.value = "multiple";
    ctx.api.exportSelectedIds.value = new Set([1, 2]);

    await ctx.api.doExport();

    expect(ctx.api.exportStatus.value).toContain("失败 1 个");
  });
});

