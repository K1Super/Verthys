/**
 * photo-album/useVencInspect.ts — 加密备份预览（inspect）
 *
 * 单一职责：解析对话框生命周期、文件选择与读取、预览 Worker、解析进度。
 * 不负责：还原导入、落盘提交、分类合并与导入进度。
 */
import { ref, onScopeDispose, type Ref } from "vue";
import { open } from "@tauri-apps/plugin-dialog";
import { photoParseStart, userFileStat } from "../../lib/verthys";
import { MIN_TOKEN_LENGTH } from "../../constants/crypto_const";
import type { ParseSessionState } from "./types";
import {
  MAX_PARSE_CONTAINER_BYTES, containerLimitText,
  MAX_NATIVE_PARSE_CONTAINER_BYTES, nativeContainerLimitText,
} from "./venc_parse_constants";
import type {
  ParseCryptoRequest,
  ParseCryptoResponse,
  ParseCryptoCompletion,
} from "../../workers/parse-crypto.worker";

/** 解析 Worker 最小接口（依赖注入：测试以伪实现替代真实 Worker） */
export interface ParseWorkerLike {
  postMessage(message: ParseCryptoRequest, transfer?: Transferable[]): void;
  onmessage: ((e: MessageEvent<ParseCryptoResponse>) => void) | null;
  onerror: ((e: ErrorEvent) => void) | null;
  terminate(): void;
}

/** 默认解析 Worker 工厂：按需冷启动（一次解析一个实例，完成即终止） */
function defaultParseWorkerFactory(): ParseWorkerLike {
  return new Worker(
    new URL("../../workers/parse-crypto.worker.ts", import.meta.url),
    { type: "module" },
  );
}

/* ===== 进度条感知参数（复用 useModuleNavigation 的 1.5s 感知模式） ===== */
/** 最小感知时长（毫秒）—— 保证用户清晰感知加载过程 */
const MIN_PERCEIVE_MS = 1500;
/** rAF 推进的目标百分比（预留 100% 给实际完成） */
const PROGRESS_RAF_TARGET = 90;

/**
 * 解析失败的用户文案。
 *
 * Why 分类：密钥错误、旧版本容器与结构损坏对应完全不同的用户动作——
 *   密钥错误需要重新输入令牌，旧版本需要换用对应版本的备份，结构损坏
 *   只能重新导出；统一报「格式无法识别」会让用户无从判断。
 */
function describeParseFailure(error: string): string {
  if (error.includes("TAG_VERIFICATION_FAILED")) {
    return "密钥不正确，或文件已损坏/被篡改";
  }
  if (error.includes("UNSUPPORTED_VERSION")) {
    return error.includes("备份格式版本")
      ? "该备份文件为旧版本格式，当前版本不再支持"
      : "备份文件使用了不支持的加密参数";
  }
  return "文件格式无法识别或已损坏";
}

/** 预览依赖：共享会话状态、密钥闸门与还原收尾取消入口由编排层注入 */
export interface UseVencInspectDeps {
  isTauri: boolean;
  ensurePhotoKey: () => boolean;
  showError: (msg: string) => void;
  showToast: (msg: string) => void;
  state: ParseSessionState;
  /** 解析 Worker 工厂（测试注入点；默认真实 Worker） */
  parseWorkerFactory?: () => ParseWorkerLike;
  /** 打开/关闭对话框时取消在途的还原完成收尾 */
  cancelImportCompletion: () => void;
}

export function useVencInspect(deps: UseVencInspectDeps) {
  const {
    isTauri, ensurePhotoKey, showError, showToast, state,
    parseWorkerFactory = defaultParseWorkerFactory,
    cancelImportCompletion,
  } = deps;

  const {
    showParseDialog, parseFileName, parseFileData, parseFilePath, parseToken,
    parsedPhotos, parseCatalogHash, importingParsed,
    importProgress, importStatus, importElapsed, importCurrent, importTotal,
  } = state;

  const parsing = ref(false);

  /* ===== 感知：进度条状态（复用中枢初始化窗口进度条样式，非量子动画） ===== */
  /** 文件读取中（chooseParseFile 阶段） */
  const fileLoading = ref(false);
  const fileLoadingPercent = ref(0);
  const fileLoadingMsg = ref("");
  /** 解析中（doParse 阶段）进度 —— parsing 控制开关，parsingPercent/parsingMsg 控制展示 */
  const parsingPercent = ref(0);
  const parsingMsg = ref("");

  /* ===== rAF 句柄（组件级闭包，chooseParseFile/doParse 各自独立） ===== */
  let fileLoadRafId: number | null = null;
  let parseRafId: number | null = null;

  /** 作用域已销毁：异步任务返回后不得再写界面状态或弹提示 */
  let disposed = false;
  /** 当前解析 Worker（组件卸载时必须终止，避免后台继续读取用户备份） */
  let activeParseWorker: ParseWorkerLike | null = null;
  /** 在途解析 Promise 的终结函数（终止 Worker 时同步收敛等待者） */
  let activeParseSettle: ((result: ParseCryptoCompletion) => void) | null = null;

  const terminateActiveParseWorker = (): void => {
    const worker = activeParseWorker;
    activeParseWorker = null;
    if (worker) {
      try {
        worker.terminate();
      } catch {
        // 终止失败仅表示实例将随引用释放回收
      }
    }
    // Worker 被终止时不会自发回消息：显式收敛等待者，避免解析 Promise 永久悬挂
    const settle = activeParseSettle;
    activeParseSettle = null;
    settle?.({
      id: 0,
      type: "failure",
      ok: false,
      error: "解析已取消",
    });
  };

  onScopeDispose(() => {
    disposed = true;
    if (fileLoadRafId !== null) {
      cancelAnimationFrame(fileLoadRafId);
      fileLoadRafId = null;
    }
    if (parseRafId !== null) {
      cancelAnimationFrame(parseRafId);
      parseRafId = null;
    }
    terminateActiveParseWorker();
  });

  /**
   * 创建单调递增进度发射器（复用 global-verthys.ts 的 lastEmittedPercent 闸门模式）
   *
   * 铁律：进度条单调递增，严禁回退（Math.max 钳制）
   *   - rAF 按耗时比例推进至 PROGRESS_RAF_TARGET（90%）
   *   - 实际操作完成后跳 100%
   *   - 1.5s 最小感知时长（无论操作多快，进度条至少跑满 1.5s）
   *
   * @param percentRef 进度百分比响应式引用（caller 传入，emitter 写入）
   */
  const createProgressEmitter = (
    percentRef: Ref<number>,
  ) => {
    let lastEmitted = 0;
    const t0 = performance.now();

    /** rAF tick：按耗时比例推进至 PROGRESS_RAF_TARGET（90%） */
    const tick = () => {
      const elapsed = performance.now() - t0;
      const ratio = Math.min(elapsed / MIN_PERCEIVE_MS, 1);
      const target = Math.round(ratio * PROGRESS_RAF_TARGET);
      // 单调递增闸门：Math.max 钳制，防止回退
      const clamped = Math.max(target, lastEmitted);
      lastEmitted = clamped;
      percentRef.value = clamped;
      if (ratio < 1) {
        return requestAnimationFrame(tick);
      }
      return null;
    };

    /** 发射任意百分比（单调递增钳制） */
    const emit = (percent: number) => {
      const clamped = Math.max(percent, lastEmitted);
      lastEmitted = clamped;
      percentRef.value = clamped;
    };

    /** 等待最小感知时长（操作完成后调用，保证 1.5s 完整感知） */
    const ensureMinDuration = async () => {
      const remaining = MIN_PERCEIVE_MS - (performance.now() - t0);
      if (remaining > 0) await new Promise((r) => setTimeout(r, remaining));
    };

    return { tick, emit, ensureMinDuration, t0 };
  };

  /** 重置解析会话的全部瞬时状态（打开对话框与导入入口带入文件共用） */
  const resetParseSession = (): void => {
    // 清除上一次可能残留的导入完成定时器（防止状态错乱）
    cancelImportCompletion();
    parseFileName.value = "";
    parseFileData.value = null;
    parseFilePath.value = null;
    parseToken.value = "";
    parsedPhotos.value = [];
    parseCatalogHash.value = null;
    // 重置进度状态（防止上次残留）
    fileLoading.value = false;
    fileLoadingPercent.value = 0;
    fileLoadingMsg.value = "";
    parsingPercent.value = 0;
    parsingMsg.value = "";
    // 重置导入状态（防止上次残留导致对话框显示错误状态）
    importingParsed.value = false;
    importProgress.value = 0;
    importStatus.value = "";
    importElapsed.value = 0;
    importCurrent.value = 0;
    importTotal.value = 0;
  };

  const openParseDialog = () => {
    resetParseSession();
    showParseDialog.value = true;
  };

  const closeParseDialog = () => {
    // 解析中禁止关闭（保护数据完整性）
    if (parsing.value) return;
    // 文件读取中也禁止关闭（保护读取流程）
    if (fileLoading.value) return;
    // 导入中禁止关闭（保护流水线数据完整性）
    if (importingParsed.value) return;
    showParseDialog.value = false;
    // 关闭即释放解析产物：容器可达 GB 级，不依赖下次打开时才重置
    cancelImportCompletion();
    parsedPhotos.value = [];
    parseCatalogHash.value = null;
    parseFileData.value = null;
    parseFilePath.value = null;
    parseFileName.value = "";
    parseToken.value = "";
  };

  /** 入口闸门：任一读取/解析/导入在途时不得再打开会话 */
  const parseEntryBlocked = (): boolean =>
    disposed || fileLoading.value || parsing.value || importingParsed.value;

  /**
   * 登记桌面端容器路径（含体积预检）。
   * 返回 false 表示文件不可用，调用方不得打开对话框。
   */
  const acceptNativeParseFile = async (path: string): Promise<boolean> => {
    // 体积预检：统计失败不阻断（读取/解包层仍会拒绝超长数据），
    //   但成功时绝不把超限文件读进内存。
    try {
      const stat = await userFileStat(path);
      /* 桌面端由 worker 流式读取：上限按媒体版本容器上限（256 GiB），
       * 具体版本上限由 worker 读头后精确校验。 */
      if (stat.size > MAX_NATIVE_PARSE_CONTAINER_BYTES) {
        showError(`容器超过解析上限（${nativeContainerLimitText()}），无法解析`);
        return false;
      }
    } catch (e) {
      console.warn("[acceptNativeParseFile] 文件长度预检失败，按读取/解包层兜底", e);
    }
    if (disposed) return false;
    /* 桌面端不读容器字节：预览与还原都由 worker 按授权路径流式读取。
     * 这里只登记路径与显示名，解析按钮直接走 photo_parse_start。 */
    parseFileData.value = null;
    parseFilePath.value = path;
    parseFileName.value = path.split(/[\\/]/).pop() || "unknown.venc";
    return true;
  };

  /** 读取浏览器端容器文件（体积预检 + 读取进度）；失败后保留对话框等待重选 */
  const readBrowserParseFile = async (file: File): Promise<void> => {
    // 体积预检：浏览器无流式落盘，整包进内存前先拒绝超限项
    if (file.size > MAX_PARSE_CONTAINER_BYTES) {
      showError(`容器超过解析上限（${containerLimitText()}），无法解析`);
      return;
    }
    // 用户已确认选择文件 → 启动真实读取进度
    fileLoading.value = true;
    fileLoadingPercent.value = 0;
    fileLoadingMsg.value = "正在读取加密文件";
    const emitter = createProgressEmitter(fileLoadingPercent);
    fileLoadRafId = requestAnimationFrame(emitter.tick);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (disposed) return;
      parseFileName.value = file.name;
      parseFileData.value = bytes;
      // 浏览器模式无路径可重读：置空以触发"请重新选择文件"的保护分支
      parseFilePath.value = null;
      await emitter.ensureMinDuration();
      if (disposed) return;
      if (fileLoadRafId !== null) { cancelAnimationFrame(fileLoadRafId); fileLoadRafId = null; }
      emitter.emit(100);
      fileLoadingMsg.value = "读取完成";
      await new Promise((r) => setTimeout(r, 200));
      if (disposed) return;
      fileLoading.value = false;
    } catch (e) {
      console.error("[readBrowserParseFile] 浏览器读取失败:", e);
      await emitter.ensureMinDuration();
      if (disposed) return;
      if (fileLoadRafId !== null) { cancelAnimationFrame(fileLoadRafId); fileLoadRafId = null; }
      showError("读取文件失败");
      fileLoading.value = false;
    }
  };

  /** 导入入口带入容器路径（桌面）：预检通过后直接打开对话框，免二次选择 */
  const openParseDialogWithPath = async (path: string): Promise<void> => {
    if (parseEntryBlocked()) return;
    resetParseSession();
    if (!(await acceptNativeParseFile(path))) return;
    showParseDialog.value = true;
  };

  /** 导入入口带入容器文件（浏览器）：读取字节后打开对话框 */
  const openParseDialogWithFile = async (file: File): Promise<void> => {
    if (parseEntryBlocked()) return;
    resetParseSession();
    if (file.size > MAX_PARSE_CONTAINER_BYTES) {
      showError(`容器超过解析上限（${containerLimitText()}），无法解析`);
      return;
    }
    showParseDialog.value = true;
    await readBrowserParseFile(file);
  };

  const chooseParseFile = async () => {
    // 重入守卫：读取/解析/导入任一在途时不得再弹文件选择框
    if (parseEntryBlocked()) return;

    if (isTauri) {
      // 先打开文件选择对话框，不启动进度条；用户取消选择时静默返回
      const path = await open({ filters: [{ name: "VENC Files", extensions: ["venc"] }] });
      if (disposed) return;
      if (!path || typeof path !== "string") return;
      await acceptNativeParseFile(path);
      return;
    }

    // 浏览器模式：使用 File API（先弹选择框，用户选择后启动进度条）
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".venc";
    input.onchange = async () => {
      if (disposed) return;
      if (!(input.files && input.files[0])) {
        // 用户取消选择 → 静默返回，不显示任何进度
        return;
      }
      await readBrowserParseFile(input.files[0]);
    };
    input.click();
  };

  const doParse = async () => {
    // 重入守卫：同一解析任务只能有一个在途（连点/回车重复触发）
    if (disposed || parsing.value || fileLoading.value || importingParsed.value) return;
    if (!parseToken.value.trim()) return;
    // 桌面端只需路径（worker 流式读取）；浏览器端需要已读入的字节
    if (isTauri ? !parseFilePath.value : !parseFileData.value) return;

    // 模块密钥超时锁定后提示用户返回重新解锁（正式导入必须用当前 MDEK 重封装）
    if (!ensurePhotoKey()) {
      showError("拾光模块已锁定，请返回重新解锁");
      return;
    }

    // 令牌归一化：从剪贴板/聊天工具粘贴常带首尾空白或换行，须先剔除再参与密钥派生
    const token = parseToken.value.trim();
    parseToken.value = token;
    // 格式预检：令牌仅约束最小长度——支持任意自定义令牌（字符集不限，
    //   与导出侧的可编辑令牌口径一致）；过短令牌给出专用提示，避免走
    //   PBKDF2 后撞击 TAG 校验失败并把内部错误文案暴露给用户
    if (token.length < MIN_TOKEN_LENGTH) {
      showError(`令牌格式不正确（至少 ${MIN_TOKEN_LENGTH} 位字符）`);
      return;
    }
    // 感知：启动 rAF 进度推进（复用中枢初始化窗口进度条样式）
    parsing.value = true;
    parsingPercent.value = 0;
    parsingMsg.value = "正在解密加密文件";
    parsedPhotos.value = [];
    parseCatalogHash.value = null;
    const emitter = createProgressEmitter(parsingPercent);
    parseRafId = requestAnimationFrame(emitter.tick);

    /** 统一收尾：取消 rAF + 等待最小感知时长 + 跳 100% + 关闭 loading */
    const finishParsing = async () => {
      await emitter.ensureMinDuration();
      if (disposed) return;
      if (parseRafId !== null) { cancelAnimationFrame(parseRafId); parseRafId = null; }
      emitter.emit(100);
      parsingMsg.value = "解析完成";
      await new Promise((r) => setTimeout(r, 200));
      if (disposed) return;
      parsing.value = false;
    };

    /** 统一错误处理：跑满感知时长 → 显示错误 → 关闭 loading */
    const handleParseError = async (msg: string) => {
      await emitter.ensureMinDuration();
      if (disposed) return;
      if (parseRafId !== null) { cancelAnimationFrame(parseRafId); parseRafId = null; }
      showError(msg);
      parsing.value = false;
    };

    /** rAF 去重标志（防止高频进度更新导致过度渲染） */
    let parseRafPending = false;

    /**
     * 发射真实扫描进度
     *
     * 容器不提供照片总数，进度只展示已扫描张数；百分比由 rAF 时间轴推进，
     * 不按未知总数换算（避免分母缺失导致的假百分比）。
     */
    const emitRealProgress = (current: number) => {
      if (disposed) return;
      if (!parseRafPending) {
        parseRafPending = true;
        requestAnimationFrame(() => {
          if (disposed) return;
          parsingMsg.value = `正在还原照片预览 ${current} 张`;
          parseRafPending = false;
        });
      }
    };

    try {
      // 1. 桌面端：worker 流式解析清单，容器字节不进入前端
      if (isTauri) {
        const path = parseFilePath.value;
        if (!path) {
          await handleParseError("请重新选择备份文件");
          return;
        }
        parsingMsg.value = "正在解密加密文件";
        try {
          const outcome = await photoParseStart(path, token);
          if (disposed) return;
          parseCatalogHash.value = outcome.catalogHash ?? null;
          parsedPhotos.value = outcome.previews.map((p) => ({
            name: p.name,
            thumb: p.thumbB64 ? `url(data:image/jpeg;base64,${p.thumbB64})` : "",
            size: p.size,
            mime: p.mime,
            fileHash: p.fileHash,
            chunkCount: p.chunkCount,
            createdAt: p.createdAt,
            mediaKind: p.mediaKind,
            durationMs: p.durationMs,
          }));
          if (outcome.catalogWarning) showToast(outcome.catalogWarning);
          await finishParsing();
        } catch (e) {
          console.error("[doParse] 原生解析失败:", e);
          const msg = e instanceof Error ? e.message : String(e);
          await handleParseError(`解析失败：${describeParseFailure(msg)}`);
        }
        return;
      }

      // 2. 浏览器模式：容器结构扫描在预览 Worker 内完成
      parsingMsg.value = "正在解密加密文件";
      const data = parseFileData.value;
      if (!data || data.buffer.byteLength === 0) {
        await handleParseError("文件数据已释放，请重新选择文件");
        return;
      }
      // 转让副本：浏览器保留原缓冲供内存导入
      const transferBuffer: ArrayBuffer = data.slice().buffer as ArrayBuffer;

      const worker = parseWorkerFactory();
      activeParseWorker = worker;
      if (disposed) {
        terminateActiveParseWorker();
        return;
      }
      const finalResponse = new Promise<ParseCryptoCompletion>((resolve) => {
        activeParseSettle = resolve;
        worker.onmessage = (e) => {
          const msg = e.data as ParseCryptoResponse;
          if (msg.type === "progress") {
            emitRealProgress(msg.current);
            return;
          }
          resolve(msg);
        };
        worker.onerror = (err) => {
          resolve({
            id: 0,
            type: "failure",
            ok: false,
            error: err.message ?? "解析 Worker 异常退出",
          });
        };
      });

      worker.postMessage(
        {
          id: 1,
          fileBytes: transferBuffer,
          token,
        } satisfies ParseCryptoRequest,
        [transferBuffer],
      );

      const res = await finalResponse;
      terminateActiveParseWorker();
      // 作用域已销毁：结果不再写回界面（备份内容已无展示载体）
      if (disposed) return;

      if (!res.ok) {
        // 面向用户文案：区分密钥错误、旧版本与文件损坏，不暴露内部错误码与实现细节
        await handleParseError(`解析失败：${describeParseFailure(res.error)}`);
        return;
      }

      // 预览项与 Worker 协议结构同构（只含清单字段），直接装载
      parsedPhotos.value = res.previews;
      await finishParsing();
    } catch (e) {
      console.error("[doParse] 解析失败:", e);
      terminateActiveParseWorker();
      if (disposed) return;
      const msg = describeParseFailure(e instanceof Error ? e.message : String(e));
      await handleParseError(`解析失败：${msg}`);
    }
  };

  return {
    parsing,
    fileLoading,
    fileLoadingPercent,
    fileLoadingMsg,
    parsingPercent,
    parsingMsg,
    openParseDialog,
    openParseDialogWithPath,
    openParseDialogWithFile,
    closeParseDialog,
    chooseParseFile,
    doParse,
  };
}
