/*
 * photo-album/usePhotoCatalogTransfer.ts — 分类随加密备份迁移的编排层
 *
 * 职责边界：
 *   - 导出：把分类状态构建为导出清单（仅 venc 格式）；
 *   - 还原：把还原结果（新照片/已存在照片/分类清单）交给分类状态层，
 *     由后者一次提交。
 *
 * 本层不解析容器、不读写记录、不直接操作分类 Map。
 */
import type { ShallowRef } from "vue";
import {
  buildPhotoCatalog,
  parsePhotoCatalog,
  type PhotoCatalog,
  type PhotoCatalogInput,
} from "../../lib/photo/photo_catalog";
import type { PhotoCategory } from "../../lib/photo/photo_category_model";
import type {
  PhotoCategoryLoadState,
  PhotoImportOutcomeInput,
  PhotoImportOutcomeResult,
} from "./usePhotoCategories";
import type { PhotoExistingRef, PhotoImportItem } from "../../types/verthys";

export interface ExportCatalogBuild {
  catalog: PhotoCatalogInput | null;
  warning?: string;
}

export interface RestoreCatalogOutcome {
  imported: readonly PhotoImportItem[];
  existing: readonly PhotoExistingRef[];
  catalog?: PhotoCatalog;
  catalogWarning?: string;
}

export interface UsePhotoCatalogTransferDeps {
  categories: ShallowRef<PhotoCategory[]>;
  loadState: ShallowRef<PhotoCategoryLoadState>;
  categoryOf: (metaId: number) => string | undefined;
  applyImportOutcome: (
    input: PhotoImportOutcomeInput,
  ) => Promise<PhotoImportOutcomeResult>;
  showToast: (message: string) => void;
}

export function usePhotoCatalogTransfer(deps: UsePhotoCatalogTransferDeps) {
  const { categories, loadState, categoryOf, applyImportOutcome, showToast } = deps;

  /** 构建导出清单；original 与分类不可用时返回 null。 */
  const buildExportCatalog = (
    metaIds: readonly number[],
    format: "original" | "venc-single" | "venc-multiple",
    includeAllCategories: boolean,
  ): ExportCatalogBuild => {
    if (format === "original") return { catalog: null };
    if (loadState.value !== "ready") {
      return { catalog: null, warning: "分类不可用，本次备份未包含分类" };
    }
    const catalog = buildPhotoCatalog({
      categories: categories.value,
      selectedMetaIds: metaIds,
      categoryOf,
      includeAllCategories,
    });
    return { catalog };
  };

  /** 还原结算：新照片与已存在照片一起参与分类合并。 */
  const applyRestoreOutcome = async (
    outcome: RestoreCatalogOutcome,
  ): Promise<PhotoImportOutcomeResult> => {
    const imported = outcome.imported
      .filter((item) => item.metaId > 0 && typeof item.fileHash === "string")
      .map((item) => ({ metaId: item.metaId, fileHash: item.fileHash }));
    const existing = outcome.existing
      .filter((item) => item.metaId > 0 && typeof item.fileHash === "string")
      .map((item) => ({ metaId: item.metaId, fileHash: item.fileHash }));

    let catalog: PhotoCatalog | null = null;
    if (outcome.catalog) {
      const parsed = parsePhotoCatalog(outcome.catalog);
      if (parsed.ok && parsed.catalog) {
        catalog = parsed.catalog;
        if (parsed.degraded && !outcome.catalogWarning) {
          showToast("部分分类条目异常，已跳过");
        }
      } else if (!outcome.catalogWarning) {
        showToast("分类清单不可用，已跳过分类恢复");
      }
    }
    if (outcome.catalogWarning) {
      showToast(outcome.catalogWarning);
    }
    if (!catalog && imported.length === 0 && existing.length === 0) {
      return { ok: true };
    }

    return applyImportOutcome({
      imported,
      existing,
      catalog,
    });
  };

  return { buildExportCatalog, applyRestoreOutcome };
}
