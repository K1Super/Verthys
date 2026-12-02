/**
 * photo-album/usePhotoImport.ts — 拾光模块导入层 composable
 *
 * 职责：管理拾光导入入口（照片/视频加密入库），并把选中备份容器分流给解析层。
 * - Tauri 模式：worker 原生导入（读取/哈希/缩略图/分块封装全部在 worker
 *   内完成，宿主只拉取密文块并落库）；桌面旧 JS 流水线已删除。
 * - 浏览器模式：保留原始字节到内存（用于后续导出），不使用 IPC
 * - 备份容器（.venc）：本层不做解密，经 onContainerSelected 交给解析层
 *
 * 保持 ref 兼容：importing / importProgress / importStatus
 * 新增 ref：importElapsed（供 QuantumProgressFlow 使用）
 *
 * 设计要点：
 * - 接收 usePhotoData 返回值 + 全局 Toast 中心的 showError（依赖注入）
 * - 批量构建 importedItems 后一次性 pushShallowItems，避免循环内多次触发响应式
 * - persistVerthys + 返回值检查 + setModuleCache 更新缓存
 */
import { ref, onScopeDispose, type ShallowRef } from "vue";
import { open } from "@tauri-apps/plugin-dialog";
import {
  checkDiskSpace,
  photoImportCancel,
  photoImportStart,
  userFileStat,
  type PhotoImportProgress,
} from "../../lib/verthys";
import {
  persistVerthysDetailed, setModuleCache, appendTypeIds, TYPE_PHOTO_META,
} from "../../lib/util/keyManager";
import { pushShallowItems, replaceShallowArray } from "../../utils/codec/shallow-array";
import { yieldToMain } from "../../utils/ipc/promise_utils";
import type { PhotoEntry } from "./types";
import {
  formatSize, generateThumbnail, guessMime, importedToPhotoEntries,
  isVencFileName, isVideoLikeFileName, nextMemoryPhotoId, openBrowserFileDialog, sortByMetaId,
  toArrayBuffer, toPhotoCacheEntries,
} from "./utils";
import { useSingleTimer } from "./utils/timer";
import { MAX_PHOTO_BYTES } from "../../constants/crypto_const";
import { VIDEO_MAX_BYTES } from "../../constants/photo_budget.generated";
import { detectAnimatedImage, isAnimatedImageCandidate } from "../../utils/ui/animated-image";

/**
 * 导入流程阶段状态机：
 *   - idle：空闲，可发起新导入或收尾倒计时中接管
 *   - acquiring：已取到发起权，正在做密钥校验与文件选择（跨越 await 边界仍有效）
 *   - running：流水线执行中（epoch 区分代次）
 *   - finishing：主体已结束、视觉清理倒计时中
 */
type ImportPhase =
  | { kind: "idle" }
  | { kind: "acquiring" }
  | { kind: "running"; epoch: number }
  | { kind: "finishing"; epoch: number };

/** acquiring 阶段看门狗阈值：防止文件对话框异常挂起导致状态机永久停留在该阶段 */
const ACQUIRE_TIMEOUT_MS = 30_000;

/**
 * 文件预检并发上限。
 *
 * 无界并发（如对全部选中文件同时发起一次 stat）在 1000 张时会形成
 * 1000 个并发 IPC + 阻塞线程池任务，在“准备导入”阶段形成数秒级排队，
 * 且与总张数线性增长。控制器是有界并发：固定 16 路 worker 轮询取下标，
 * 顺序由结果数组保序，失败仍按未知大小继续。
 */
const STAT_PREFLIGHT_CONCURRENCY = 16;

/** 导入失败原因码 → 面向用户的简短说明（完整技术原因写主日志）。 */
const IMPORT_FAILURE_TEXT: Record<string, string> = {
  "read-failed": "读取失败",
  "file-too-large": "文件超过大小上限",
  "encrypt-failed": "加密失败",
  "chunk-upload-failed": "写入失败",
  "server-rejected": "记录被拒绝",
  "storage-full": "磁盘空间不足",
  "unsupported-codec": "编码或容器不受支持",
  "probe-failed": "视频解码探测失败",
  unknown: "未知错误",
};

/** usePhotoImport 依赖注入接口 */
export interface UsePhotoImportDeps {
  /** 照片列表（shallowRef，避免深度代理） */
  photos: ShallowRef<PhotoEntry[]>;
  /** 是否处于 Tauri 环境 */
  isTauri: boolean;
  /** 恢复模块密钥（从 keyManager 会话缓存） */
  ensurePhotoKey: () => boolean;
  /** 显示错误提示（来自全局 Toast 中心） */
  showError: (msg: string) => void;
  /** 显示非错误警告提示（可选；缺省回退 showError）。用于落盘结构自查告警 */
  showToast?: (msg: string) => void;
  /** 导入成功后的新照片 metaId 回调（用于“最近”批次；不参与归类） */
  onPhotosImported?: (metaIds: number[]) => void | Promise<void>;
}

/** 一次导入入口的可选接管：选中的备份容器交由解析层打开解密对话框 */
export interface UsePhotoImportOptions {
  /** 接管备份容器（桌面传路径，浏览器传 File） */
  onContainerSelected?: (source: string | File) => void | Promise<void>;
}

export function usePhotoImport(deps: UsePhotoImportDeps) {
  const {
    photos, isTauri, ensurePhotoKey, showError, showToast,
    onPhotosImported,
  } = deps;

  /* ===== 导入状态（保持 ref 兼容） ===== */
  const importing = ref(false);
  const importProgress = ref(0);
  const importStatus = ref("");
  /* ===== 新增：耗时（供 QuantumProgressFlow 使用） ===== */
  const importElapsed = ref(0);
  /** 当前正在处理的照片序号（1-based）与总数；仅导入阶段有值 */
  const importCurrent = ref(0);
  const importTotal = ref(0);

  /* ===== 导入流程阶段状态机（跨 await 边界的重入守卫权威） ===== */
  const phase = ref<ImportPhase>({ kind: "idle" });
  let epochCounter = 0;
  /** 作用域已销毁：在途导入返回后不得再写列表/缓存或弹提示 */
  let disposed = false;
  /* 原生导入进行中标记：取消走 photoImportCancel */
  let nativeActive = false;
  /** 完成清理定时器（句柄纳管：旧回调不允许污染新导入的视觉状态） */
  const importDoneTimer = useSingleTimer("photo-import-done");
  /** 文件选择阶段看门狗：对话框异常挂起时兜底回空闲态 */
  const acquireWatchdog = useSingleTimer("photo-import-acquire");

  /** 尝试取得导入发起权：仅空闲或收尾倒计时中可进入，进行中一律拒绝 */
  const tryEnterAcquiring = (): boolean => {
    const cur = phase.value;
    if (cur.kind === "acquiring" || cur.kind === "running") return false;
    // idle / finishing：作废旧收尾定时器（视觉状态由新流程接管），进入发起态
    importDoneTimer.cancel();
    phase.value = { kind: "acquiring" };
    return true;
  };

  /**
   * 统一收尾：主体结束后转入 finishing 并启动视觉清理倒计时。
   * 仅当 phase 仍归属本代次时生效（防御旧代次延迟收尾覆盖新代次）。
   */
  const finishImport = (epoch: number) => {
    if (phase.value.kind !== "running" || phase.value.epoch !== epoch) return;
    phase.value = { kind: "finishing", epoch };
    importing.value = false;
    importProgress.value = 100;
    importDoneTimer.schedule(() => {
      // finishing 期间若被新导入接管（tryEnterAcquiring 已清掉本定时器，
      // 但保持双重校验防竞态），则不得清理新导入的视觉状态
      if (phase.value.kind === "finishing") {
        phase.value = { kind: "idle" };
        importStatus.value = "";
        importProgress.value = 0;
        importElapsed.value = 0;
        importCurrent.value = 0;
        importTotal.value = 0;
      }
    }, 1500);
  };

  onScopeDispose(() => {
    disposed = true;
    if (nativeActive) {
      nativeActive = false;
      void photoImportCancel().catch((e) => console.warn("[onScopeDispose] 原生导入取消失败", e));
    }
    importDoneTimer.dispose();
    acquireWatchdog.dispose();
  });

  /* ===== 导入照片 ===== */
  const onImport = async (options?: UsePhotoImportOptions) => {
    if (disposed) return;
    // 重入守卫：入口同步取到发起权（finishing 倒计时中允许接管），
    // 跨越后续 await 边界依然有效，杜绝对话框期间连点造成并发导入
    if (!tryEnterAcquiring()) return;
    // 文件选择阶段看门狗：对话框异常挂起（永不 resolve）时兜底回空闲态
    acquireWatchdog.schedule(() => {
      if (phase.value.kind === "acquiring") {
        console.warn("[onImport] 文件选择阶段超时，回退空闲态");
        phase.value = { kind: "idle" };
      }
    }, ACQUIRE_TIMEOUT_MS);

    /**
     * 备份容器接管：一次点击不能同时分裂成"加密入库"与"解密还原"两条流程，
     * 因此混选直接拒绝；未接线入口（无解析层）也必须显式提示而不是静默失败。
     */
    const routeContainer = async (
      source: string | File,
      selectedCount: number,
    ): Promise<void> => {
      if (selectedCount > 1) {
        showError("备份容器需单独导入，请分开选择文件");
        return;
      }
      if (!options?.onContainerSelected) {
        showError("当前入口不支持备份容器导入");
        return;
      }
      try {
        await options.onContainerSelected(source);
      } catch (e) {
        console.error("[onImport] 备份容器接管失败", e);
        if (!disposed) showError("无法打开备份容器，请重试");
      }
    };

    try {
      // 模块密钥随全局空闲锁定失效后提示重新解锁（锁定前 ensurePhotoKey 直接命中缓存）
      if (!ensurePhotoKey()) {
        showError("拾光模块已锁定，请返回重新解锁");
        return;
      }

      // 获取文件列表（Tauri 或浏览器）
      let filesToProcess: Array<{
        name: string;
        mime: string;
        size: number;
        lastModified: number;
        readBytes: () => Promise<Uint8Array>;
      }> = [];
      let acceptedPaths: string[] = [];
      let browserFiles: File[] = []; // 浏览器模式保留 File 引用（用于 blobUrl）

      if (isTauri) {
        const imageExtensions = ["png", "jpg", "jpeg", "webp", "gif", "bmp", "apng"];
        const videoExtensions = ["mp4", "mov", "m4v"];
        const selected = await open({
          multiple: true,
          filters: [
            { name: "图片、视频与备份容器", extensions: [...imageExtensions, ...videoExtensions, "venc"] },
            { name: "图片", extensions: imageExtensions },
            { name: "视频", extensions: videoExtensions },
            { name: "备份容器", extensions: ["venc"] },
          ],
        });
        if (disposed) return;
        if (!selected || (Array.isArray(selected) && selected.length === 0)) return;
        const paths = Array.isArray(selected) ? selected : [selected];
        // 备份容器交由解析层打开解密对话框，不进入照片/视频导入流水线
        const containerPath = paths.find((path) => isVencFileName(path));
        if (containerPath) {
          await routeContainer(containerPath, paths.length);
          return;
        }
        // 读前预检：超限/空文件在读盘前剔除；stat 失败不影响导入（worker
        //   仍会按单文件上限拒绝）。有界并发避免 1000 张一次性压入 IPC。
        const checked: Array<{
          path: string;
          size: number | undefined;
          mtime: number | undefined;
        }> = new Array(paths.length);
        let statCursor = 0;
        const statWorker = async (): Promise<void> => {
          while (true) {
            const index = statCursor++;
            if (index >= paths.length) return;
            const path = paths[index];
            try {
              const stat = await userFileStat(path);
              checked[index] = { path, size: stat.size, mtime: stat.mtime_ms };
            } catch (e) {
              console.warn("[onImport] 文件预检失败，按未知大小继续", path, e);
              checked[index] = { path, size: undefined, mtime: undefined };
            }
          }
        };
        await Promise.all(
          Array.from(
            { length: Math.min(STAT_PREFLIGHT_CONCURRENCY, paths.length) },
            () => statWorker(),
          ),
        );
        // 空文件不可导入（无内容块，导入后也无法导出）：读取前剔除。
        // 上限按媒体类型分流：照片 100MiB、视频 16GiB；容器准入仍由 worker 决定。
        const limitOf = (path: string): number =>
          isVideoLikeFileName(path) ? VIDEO_MAX_BYTES : MAX_PHOTO_BYTES;
        const emptyCount = checked.filter((f) => f.size === 0).length;
        const overLimit = checked.filter(
          (f) => f.size !== undefined && f.size > limitOf(f.path),
        );
        const tooLargeVideos = overLimit.filter((f) => isVideoLikeFileName(f.path)).length;
        const tooLargePhotos = overLimit.length - tooLargeVideos;
        const accepted = checked.filter(
          (f) => f.size === undefined || (f.size > 0 && f.size <= limitOf(f.path)),
        );
        if (tooLargeVideos > 0) {
          showError(`${tooLargeVideos} 个视频超过单视频大小上限，已跳过`);
        }
        if (tooLargePhotos > 0) {
          showError(`${tooLargePhotos} 个文件超过单文件大小上限，已跳过`);
        }
        if (emptyCount > 0) {
          showError(`${emptyCount} 个文件为空，已跳过`);
        }
        if (accepted.length === 0) return;
        /* 容器卷空间预检：可用空间 >= 选中文件总大小 × 1.02 + 512 MiB。
         * 查询失败不阻断（worker 仍会在写入阶段失败并回滚）；不可用空间
         * 未知项按 0 计，不放大估算。 */
        const knownBytes = accepted.reduce((sum, item) => sum + (item.size ?? 0), 0);
        if (knownBytes > 0) {
          try {
            const { free_bytes: freeBytes } = await checkDiskSpace();
            const requiredBytes = Math.ceil(knownBytes * 1.02) + 512 * 1024 * 1024;
            if (freeBytes < requiredBytes) {
              showError(
                `容器所在磁盘空间不足：需要至少 ${formatSize(requiredBytes)}，`
                + `当前可用 ${formatSize(freeBytes)}，请清理磁盘空间后重试`,
              );
              return;
            }
          } catch (e) {
            console.warn("[onImport] 磁盘空间预检失败，继续导入", e);
          }
        }
        acceptedPaths = accepted.map((c) => c.path);
      } else {
        // 浏览器模式：使用 File API
        browserFiles = await openBrowserFileDialog();
        if (disposed) return;
        // 备份容器交由解析层打开解密对话框，不进入内存导入
        const containerFile = browserFiles.find((file) => isVencFileName(file.name));
        if (containerFile) {
          await routeContainer(containerFile, browserFiles.length);
          return;
        }
        if (browserFiles.length === 0) return;
        filesToProcess = browserFiles.map((f) => ({
          name: f.name,
          mime: guessMime(f.name),
          size: f.size,
          lastModified: f.lastModified,
          readBytes: () => f.arrayBuffer().then((buf) => new Uint8Array(buf)),
        }));
      }

      // 对话框期间组件已卸载：不再启动流水线
      if (disposed) return;

      // 文件确认后正式进入运行态（代次递增供收尾归属校验）
      const epoch = ++epochCounter;
      phase.value = { kind: "running", epoch };
      importing.value = true;
      importProgress.value = 0;
      importElapsed.value = 0;
      importCurrent.value = 0;
      importTotal.value = 0;
      importStatus.value = "正在准备导入";

      if (isTauri) {
        // ===== Tauri 模式：worker 原生导入 =====
        let result: Awaited<ReturnType<typeof photoImportStart>>;
        try {
          nativeActive = true;
          try {
            result = await photoImportStart(acceptedPaths, (p: PhotoImportProgress) => {
              if (disposed) return;
              importProgress.value = p.percent;
              importElapsed.value = p.elapsedMs;
              if (p.phase === "scanning") {
                importCurrent.value = 0;
                importTotal.value = 0;
                importStatus.value = "正在读取并加密项目";
              } else if (p.phase === "importing") {
                /* 当前正在处理第 done+1 张，最多到总数；计数由专属排版承载，
                 * importStatus 只保留阶段语义，避免重复拼接。 */
                importTotal.value = p.totalFiles;
                importCurrent.value =
                  p.totalFiles > 0 ? Math.min(p.doneFiles + 1, p.totalFiles) : 0;
                importStatus.value = "正在导入";
              } else if (p.phase === "finishing") {
                /* 保留最终计数（N/N），只切换阶段语义，避免布局突跳 */
                importCurrent.value = importTotal.value;
                importStatus.value = "正在写入剩余记录";
              }
            });
          } finally {
            nativeActive = false;
          }
          // 取消路径统一标记 ABORTED，复用既有取消收尾分支
          if (result.cancelled && !result.error) result.error = "ABORTED";

          /* 组件已卸载：已提交批次仍须落盘（数据安全），但不得再回写
           * 已清空的列表、缓存与全局提示。 */
          if (disposed) {
            if (result.imported.length > 0) {
              try {
                await persistVerthysDetailed();
              } catch (e) {
                console.error("[onImport] 卸载后落盘失败", e);
              }
            }
            return;
          }

          if (result.error === "ABORTED") {
            // 取消路径：静默收尾，不弹错误（组件卸载场景无 UI）；
            // 状态文案如实补记已导入数量（已提交批次已落库）
            importStatus.value = `导入已取消（已导入 ${result.imported.length} 个项目）`;
          } else if (!result.ok) {
            if (result.error) {
              showError(`导入失败: ${result.error}`);
            } else {
              // 部分失败且无会话级错误：按失败计数提示（成功项已入账，可重试失败部分）
              const firstReason = result.failedRecords[0]?.reason;
              const reasonText = firstReason
                ? (IMPORT_FAILURE_TEXT[firstReason] ?? IMPORT_FAILURE_TEXT.unknown)
                : "";
              showError(
                `导入 ${result.imported.length} 个项目，失败 ${result.failedRecords.length} 个`
                + `${reasonText ? `（${reasonText}）` : ""}，请重试`,
              );
            }
          }

          // 落盘（判别式）：partial_persisted 表示 flush 已成功（数据已 fsync），
          // 仅结构自查未过——不得再报"重启后可能丢失"，改为非错误警告文案；
          // 只有 not_persisted（flush 本身失败）才提示应保留应用。
          let persistOutcome: Awaited<ReturnType<typeof persistVerthysDetailed>> = {
            kind: "ok",
          };
          if (result.imported.length > 0) {
            try {
              persistOutcome = await persistVerthysDetailed();
            } catch (e) {
              console.error("[onImport] persistVerthysDetailed 异常", e);
              persistOutcome = { kind: "not_persisted", reason: String(e) };
            }
            if (persistOutcome.kind === "not_persisted") {
              showError(`${result.imported.length} 个项目已导入内存但持久化失败，请勿关闭应用，尝试重新导入或联系支持。`);
            } else if (persistOutcome.kind === "partial_persisted") {
              const warnMsg = `项目已导入（校验警告）：${persistOutcome.reason}；如重启后异常请重新导入`;
              (showToast ?? showError)(warnMsg);
            }
          }

          // 将导入结果转换为 PhotoEntry 并追加到照片列表
          // （取消时返回的已提交批次照常入列：记录已落库，UI 与后端保持一致）
          if (result.imported.length > 0) {
            const newEntries = importedToPhotoEntries(result.imported);
            pushShallowItems(photos, newEntries);
            // 列表约定按记录 ID 升序：ID 删除后会被复用，增量项可能落在中间
            replaceShallowArray(photos, sortByMetaId(photos.value));
            /* 新记录必须并入权威类型 ID 缓存：否则模块锁定清空列表缓存后，
             * 重新进入拾光会按旧 ID 集合装载，本次导入的条目整体缺失。
             * 用并入而非清空，避免打断可能仍在途的类型枚举。 */
            const importedMetaIds = result.imported
              .map((item) => item.metaId)
              .filter((id): id is number => typeof id === "number" && id > 0);
            if (importedMetaIds.length > 0) {
              appendTypeIds(TYPE_PHOTO_META, importedMetaIds);
            }
          }

          /* 去重跳过必须显式反馈：仅改写状态文案时用户会认为导入静默失效，
           * 无法区分“已存在”与“功能损坏”。 */
          if (result.skipped > 0 && !result.error && !result.cancelled) {
            const importedCount = result.imported.length;
            importStatus.value =
              `完成：导入 ${importedCount} 个项目，重复跳过 ${result.skipped} 个项目`;
            (showToast ?? showError)(
              importedCount > 0
                ? `导入完成：新增 ${importedCount} 个项目，${result.skipped} 个项目已在相册中（重复跳过）`
                : `未导入新项目：所选 ${result.skipped} 个项目均已在相册中（重复跳过）`,
            );
          }

          // 同步模块缓存：导入后立即更新缓存，防止切走再切回时 loadPhotos 用旧缓存覆盖
          setModuleCache("photos", toPhotoCacheEntries(photos.value));

          /* 最近批次：只记录本次真正新增的照片，不参与归类。
           * 回调失败不影响导入结果；分类层会给出可见告警。 */
          if (onPhotosImported && result.imported.length > 0) {
            const newMetaIds = result.imported
              .map((item) => item.metaId)
              .filter((id): id is number => typeof id === "number" && id > 0);
            if (newMetaIds.length > 0) {
              // 用微任务隔离：回调同步异常不得反向影响已完成的导入结果
              void Promise.resolve()
                .then(() => onPhotosImported(newMetaIds))
                .catch((e) => {
                  console.warn("[onImport] 最近批次回调失败", e);
                });
            }
          }
        } catch (e) {
          console.error("[onImport] 原生导入异常", e);
          if (!disposed) showError("导入失败，请重试");
        }
      } else {
        // ===== 浏览器模式：保留原始字节到内存（用于后续导出） =====
        // 浏览器模式不使用流水线（无 IPC）
        const importedItems: PhotoEntry[] = [];

        for (let i = 0; i < filesToProcess.length; i++) {
          if (disposed) break;
          const { name: fileName, readBytes } = filesToProcess[i];
          const file = browserFiles[i];
          importProgress.value = Math.round((i / filesToProcess.length) * 100);
          importTotal.value = filesToProcess.length;
          importCurrent.value = i + 1;
          importStatus.value = "正在导入";

          // 单文件硬上限：与 Tauri 流水线同源常量，读前按 File.size 拒绝，
          // 越限文件不进入内存读取（输入全校验，Tauri/浏览器两路径口径一致）
          if (file.size > MAX_PHOTO_BYTES) {
            showError(`「${fileName}」超过单文件大小上限，已跳过`);
            continue;
          }
          if (file.size === 0) {
            showError(`「${fileName}」为空文件，已跳过`);
            continue;
          }

          try {
            const origBytes = await readBytes();
            const mime = guessMime(fileName);
            // 浏览器模式没有加密 Worker：在原始字节仍在内存时完成动图判定
            const animated = isAnimatedImageCandidate(mime)
              ? detectAnimatedImage(mime, origBytes)
              : undefined;

            // 生成缩略图
            const dataB64 = arrayBufferToBase64(origBytes.buffer.slice(
              origBytes.byteOffset,
              origBytes.byteOffset + origBytes.byteLength,
            ) as ArrayBuffer);
            const thumbB64 = await generateThumbnail(dataB64, mime);

            // 浏览器模式：保留原始字节到内存（用于后续导出）
            const blob = new Blob([toArrayBuffer(origBytes)], { type: mime });
            const blobUrl = URL.createObjectURL(blob);
            importedItems.push({
              id: nextMemoryPhotoId(),
              name: fileName,
              thumb: `url(data:image/jpeg;base64,${thumbB64})`,
              size: formatSize(origBytes.length),
              height: 180 + ((i * 23) % 100),
              blobUrl,
              rawBytes: origBytes,
              animated,
            });
          } catch (e) {
            console.error("[importPhotos] 导入失败", e);
            showError("导入失败，请重试");
          }
          // 每处理完一张后让出主线程，避免串行 await 阻塞渲染
          await yieldToMain();
        }

        if (disposed) return;
        if (importedItems.length > 0) {
          pushShallowItems(photos, importedItems);
        }
      }

      // 所有路径统一收尾（含进度 100% + 1.5s 后视觉清理）
      if (!disposed) finishImport(epoch);
    } finally {
      acquireWatchdog.cancel();
      if (phase.value.kind === "acquiring") {
        phase.value = { kind: "idle" };
      }
    }
  };

  /** 取消进行中的导入（组件卸载时调用）：已提交批次保留 WAL 续传 */
  const abortImport = () => {
    if (nativeActive) {
      void photoImportCancel().catch((e) => console.warn("[abortImport] 原生导入取消失败", e));
    }
  };

  return {
    importing,
    importProgress,
    importStatus,
    /* 新增：耗时（供 QuantumProgressFlow 使用） */
    importElapsed,
    /* 新增：导入阶段当前序号/总数（供进度条下方遥测排版使用） */
    importCurrent,
    importTotal,
    onImport,
    abortImport,
  };
}

/** ArrayBuffer → base64（浏览器模式辅助函数，避免引入 bytesToBase64 的循环依赖） */
function arrayBufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = "";
  const chunkSize = 0x8000; // 32KB 分块，避免 call stack overflow
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, Array.from(chunk));
  }
  return btoa(binary);
}
