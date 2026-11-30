/**
 * photo-album/useRestoreImport.ts — 备份还原与分类合并
 *
 * 单一职责：还原流水线、持久化、列表提交、分类结算与对话框内导入进度。
 * 不负责：文件选择、预览解析、解析 Worker 与预览进度。
 */
import { onScopeDispose, type ShallowRef } from "vue";
import { photoRestoreStart, userFileStat } from "../../lib/verthys";
import { unpackVenc } from "../../lib/crypto";
import {
  persistVerthysDetailed, setModuleCache, appendTypeIds, TYPE_PHOTO_META,
} from "../../lib/util/keyManager";
import { pushShallowItems, replaceShallowArray } from "../../utils/codec/shallow-array";
import type { ParseSessionState, PhotoEntry } from "./types";
import type { RestoreCatalogOutcome } from "./usePhotoCatalogTransfer";
import {
  formatSize, importedToPhotoEntries, nextMemoryPhotoId, sortByMetaId, toPhotoCacheEntries,
} from "./utils";
import { useSingleTimer } from "./utils/timer";
import { MAX_PARSE_CONTAINER_BYTES, containerLimitText } from "./venc_parse_constants";

/** 还原依赖：共享会话状态、列表与 toast 通道由编排层注入 */
export interface UseRestoreImportDeps {
  state: ParseSessionState;
  photos: ShallowRef<PhotoEntry[]>;
  isTauri: boolean;
  ensurePhotoKey: () => boolean;
  showError: (msg: string) => void;
  showToast: (msg: string) => void;
  /** 还原结算：新照片、已存在照片与备份分类清单 */
  onRestoreSettled?: (outcome: RestoreCatalogOutcome) => void | Promise<unknown>;
}

export function useRestoreImport(deps: UseRestoreImportDeps) {
  const { state, photos, isTauri, ensurePhotoKey, showError, showToast, onRestoreSettled } = deps;
  const {
    showParseDialog, parseFileName, parseFileData, parseFilePath, parseToken,
    parsedPhotos, parseCatalogHash, importingParsed,
    importProgress, importStatus, importElapsed, importCurrent, importTotal,
  } = state;

  /* 导入完成后的清理定时器（句柄纳管统一工具）
     用于在打开/关闭解析对话框时清除残留定时器，防止旧回调污染新状态 */
  const importDoneTimer = useSingleTimer("photo-parse-done");

  /** 作用域已销毁：异步任务返回后不得再写界面状态或弹提示 */
  let disposed = false;

  onScopeDispose(() => {
    disposed = true;
    importDoneTimer.dispose();
  });

  /** 取消在途的还原完成收尾（打开/关闭对话框时由编排层调用） */
  const cancelImportCompletion = (): void => {
    importDoneTimer.cancel();
  };

  const importParsedPhotos = async () => {
    // 重入守卫：作用域已销毁或解析导入进行中时禁止再次触发（连点/双击防护）
    if (disposed || importingParsed.value) return;

    // 模块密钥超时锁定后提示用户返回重新解锁
    if (!ensurePhotoKey()) {
      showError("拾光模块已锁定，请返回重新解锁");
      return;
    }

    // 清除上一次可能残留的导入完成定时器
    importDoneTimer.cancel();

    // 保持解析对话框开启，在对话框内复用 QuantumProgressFlow 显示导入进度
    importingParsed.value = true;
    importCurrent.value = 0;
    importTotal.value = 0;

    if (isTauri) {
      // ===== Tauri 模式：按原路径重读容器，交给导入 Worker + 三阶段流水线 =====

      const path = parseFilePath.value;
      if (!path) {
        importingParsed.value = false;
        showError("请重新选择备份文件");
        return;
      }

      // 重读前体积预检：预览后文件可能被替换，超限文件不得整包读入内存
      try {
        const stat = await userFileStat(path);
        if (stat.size > MAX_PARSE_CONTAINER_BYTES) {
          importingParsed.value = false;
          importProgress.value = 0;
          importStatus.value = "";
          importElapsed.value = 0;
          importCurrent.value = 0;
          importTotal.value = 0;
          showError(`容器超过解析上限（${containerLimitText()}），无法导入`);
          return;
        }
      } catch (e) {
        console.warn("[importParsedPhotos] 文件长度预检失败，按读取/解包层兜底", e);
      }
      if (disposed) return;

      // ----- 阶段 1：worker 流式解析、逐块重封装，宿主单写者落库 -----
      let result: Awaited<ReturnType<typeof photoRestoreStart>>;
      try {
        result = await photoRestoreStart(
          path,
          parseToken.value.trim(),
          parsedPhotos.value.map((p) => p.fileHash),
          parseCatalogHash.value ?? undefined,
          (p) => {
            if (disposed) return;
            importProgress.value = p.percent;
            importElapsed.value = p.elapsedMs;
            if (p.phase === "scanning") {
              importCurrent.value = 0;
              importTotal.value = 0;
              importStatus.value = "正在读取并还原备份";
            } else if (p.phase === "importing") {
              importTotal.value = p.totalFiles;
              importCurrent.value =
                p.totalFiles > 0 ? Math.min(p.doneFiles + 1, p.totalFiles) : 0;
              importStatus.value = "正在还原";
            } else if (p.phase === "finishing") {
              importCurrent.value = importTotal.value;
              importStatus.value = "正在写入剩余记录";
            }
          },
        );
      } catch (e) {
        // 异常路径：重置导入状态，保留 parsedPhotos 供重试，不关闭对话框
        importingParsed.value = false;
        importProgress.value = 0;
        importStatus.value = "";
        importElapsed.value = 0;
        importCurrent.value = 0;
        importTotal.value = 0;

        console.error("[importParsedPhotos] 流水线异常", e);
        if (!disposed) showError("导入失败，请重试");
        return;
      }

      // ----- 阶段 2：先落盘（部分成功同样必须持久化） -----
      //    ok                → 落盘且结构自查通过；
      //    partial_persisted → flush 成功（数据已 fsync）但结构自查未过，仍提交列表；
      //    not_persisted     → flush 本身失败，不提交、保留 parsedPhotos 供重试。
      let persistWarning: string | null = null;
      if (result.imported.length > 0) {
        let persistOutcome: Awaited<ReturnType<typeof persistVerthysDetailed>>;
        try {
          persistOutcome = await persistVerthysDetailed();
        } catch (e) {
          console.error("[importParsedPhotos] persistVerthysDetailed 异常", e);
          persistOutcome = { kind: "not_persisted", reason: String(e) };
        }
        if (persistOutcome.kind === "not_persisted") {
          importingParsed.value = false;
          importProgress.value = 0;
          importStatus.value = "";
          importElapsed.value = 0;
          importCurrent.value = 0;
          importTotal.value = 0;
          if (!disposed) showError("持久化失败，本次导入未生效，请重试");
          return;
        }
        persistWarning =
          persistOutcome.kind === "partial_persisted" ? persistOutcome.reason : null;
      }

      // ----- 阶段 3：提交列表与缓存（成功项已落盘，失败项保留供重试） -----
      try {
        // 作用域已销毁：数据已落盘，界面不再回写（列表已被卸载清理）
        if (disposed) return;

        if (result.imported.length > 0) {
          const newEntries = importedToPhotoEntries(result.imported);
          pushShallowItems(photos, newEntries);
          // 列表约定按记录 ID 升序：ID 复用场景下增量项需重新归位
          replaceShallowArray(photos, sortByMetaId(photos.value));
          // 同步模块缓存（落盘成功之后，避免缓存与磁盘状态脱节）
          setModuleCache("photos", toPhotoCacheEntries(photos.value));
          /* 新记录必须并入权威类型 ID 缓存：否则模块锁定清空列表缓存后，
           * 重新进入拾光会按旧 ID 集合装载，本次还原的条目整体缺失。
           * 用并入而非清空，避免打断可能仍在途的类型枚举。 */
          const restoredMetaIds = result.imported
            .map((item) => item.metaId)
            .filter((id): id is number => typeof id === "number" && id > 0);
          if (restoredMetaIds.length > 0) {
            appendTypeIds(TYPE_PHOTO_META, restoredMetaIds);
          }
        }

        /* 还原结算：新照片、已存在照片与分类清单一次交给分类状态层；
         * 分类失败不影响照片结果，但必须显式告警。 */
        const hasExisting = (result.existing?.length ?? 0) > 0;
        if (result.imported.length > 0 || hasExisting || result.catalog) {
          try {
            await onRestoreSettled?.({
              imported: result.imported,
              existing: result.existing ?? [],
              catalog: result.catalog,
              catalogWarning: result.catalogWarning,
            });
          } catch (e) {
            console.warn("[importParsedPhotos] 分类恢复失败", e);
            showToast("项目已还原，但标签恢复失败");
          }
        }

        // 落盘结构性告警（partial_persisted）：数据已落盘，用非 error 的
        // 警告 toast 提示；不阻断提交，也不使用红色 error 条。
        if (persistWarning) {
          showToast(`照片已导入（校验警告）：${persistWarning}；如重启后异常请重新导入`);
        }

        // ----- 阶段 4：失败/部分失败：成功项已入列，失败项保留供重试 -----
        if (!result.ok) {
          importingParsed.value = false;
          importProgress.value = 0;
          importStatus.value = "";
          importElapsed.value = 0;
          importCurrent.value = 0;
          importTotal.value = 0;
          if (result.error) {
            showError(`导入失败: ${result.error}`);
          } else {
            // 部分失败且无会话级错误：按失败计数提示（成功项已入账，可重试失败部分）
            showError(
              `导入 ${result.imported.length} 个项目，失败 ${result.failedRecords.length} 个，请重试`,
            );
          }
          return;
        }

        // ----- 阶段 5：成功路径 — 进度收口与对话框关闭 -----
        const totalImported = result.imported.length;

        // 关键：进度条显示 100% 完成状态，保持 importingParsed=true 1.5s
        //   让用户看到完成反馈，然后一次性清理状态并关闭对话框
        //   （避免 importingParsed=false 后 parsedPhotos 未清空导致结果复现）
        importProgress.value = 100;
        // 文案仅由成功/跳过计数派生
        if (result.skipped > 0) {
          importStatus.value = `完成：导入 ${totalImported} 个项目，去重跳过 ${result.skipped} 个`;
        } else {
          importStatus.value = `完成：导入 ${totalImported} 个项目`;
        }

        // Toast 提示（toast 层级高于对话框，立即显示）
        if (result.skipped > 0) {
          showToast(`已导入 ${totalImported} 个项目，去重跳过 ${result.skipped} 个`);
        } else {
          showToast(`已导入 ${totalImported} 个项目`);
        }

        // 1.5s 后一次性清理所有状态 + 关闭对话框（无缝衔接）
        //   顺序：清空 parsedPhotos → 重置 importingParsed → 重置进度 → 关闭对话框
        //   必须同时执行，避免中间状态导致模板回退到结果显示
        importDoneTimer.schedule(() => {
          parsedPhotos.value = [];           // 清理解析结果（避免关闭后又复现）
          parseCatalogHash.value = null;
          // 容器字节可能达 GB 级：成功后立即释放，不依赖下次打开对话框时重置
          parseFileData.value = null;
          parseFilePath.value = null;
          parseFileName.value = "";
          parseToken.value = "";
          importingParsed.value = false;      // 隐藏进度条
          importProgress.value = 0;
          importStatus.value = "";
          importElapsed.value = 0;
          importCurrent.value = 0;
          importTotal.value = 0;
          showParseDialog.value = false;      // 关闭对话框
        }, 1500);
      } catch (e) {
        // 缓存同步异常：重置导入状态，保留 parsedPhotos 供重试
        importingParsed.value = false;
        importProgress.value = 0;
        importStatus.value = "";
        importElapsed.value = 0;
        importCurrent.value = 0;
        importTotal.value = 0;
        console.error("[importParsedPhotos] 缓存同步异常", e);
        if (!disposed) showError("导入后处理失败，请重试");
      }
    } else {
      // ===== 浏览器模式：内存列表（无模块密钥、无 IPC） =====
      // 浏览器模式没有导入流水线，也没有当前模块 MDEK 可重封装；直接在本线程
      // 完整解包容器，把原始明文块拼回单张照片字节，仅本次会话可见。
      const source = parseFileData.value;
      if (!source || source.buffer.byteLength === 0) {
        importingParsed.value = false;
        showError("文件数据已释放，请重新选择文件");
        return;
      }
      let specs;
      try {
        specs = await unpackVenc(source, parseToken.value.trim());
      } catch (e) {
        importingParsed.value = false;
        console.error("[importParsedPhotos] 浏览器解包失败", e);
        if (!disposed) showError("导入失败：文件已损坏或密钥不正确");
        return;
      }
      if (disposed) return;
      const newPhotos: PhotoEntry[] = specs.map((spec, i) => {
        const rawBytes = new Uint8Array(spec.lightMeta.size);
        let offset = 0;
        for (const chunk of spec.chunkBytes) {
          rawBytes.set(chunk, offset);
          offset += chunk.length;
        }
        return {
          id: nextMemoryPhotoId(),
          name: spec.lightMeta.name,
          thumb: spec.lightMeta.thumbB64
            ? `url(data:image/jpeg;base64,${spec.lightMeta.thumbB64})`
            : "",
          size: formatSize(spec.lightMeta.size),
          height: 180 + ((i * 23) % 100),
          rawBytes,
          // 浏览器查看器以 blobUrl 为唯一入口；与内存导入保持同一形态
          blobUrl: URL.createObjectURL(
            new Blob([rawBytes], { type: spec.lightMeta.mime || "application/octet-stream" }),
          ),
        };
      });
      pushShallowItems(photos, newPhotos);
      setModuleCache("photos", toPhotoCacheEntries(photos.value));
      // 浏览器模式不持久化，需向用户明示会话级生命周期
      showToast(`已导入 ${newPhotos.length} 张照片（浏览器模式不持久化，仅本次会话可见）`);
      // 浏览器模式：立即释放容器字节并关闭
      parsedPhotos.value = [];
      parseCatalogHash.value = null;
      parseFileData.value = null;
      parseFilePath.value = null;
      parseFileName.value = "";
      parseToken.value = "";
      importingParsed.value = false;
      showParseDialog.value = false;
    }
  };

  return {
    cancelImportCompletion,
    importParsedPhotos,
  };
}
