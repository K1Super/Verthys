/**
 * photo-album/usePhotoParse.ts — 拾光模块解析编排层
 *
 * 职责：创建解析会话状态并装配预览（inspect）与还原导入（restore）两个子层。
 * 不负责：文件读取、预览 Worker（useVencInspect）、还原流水线与分类合并（useRestoreImport）。
 *
 * 设计要点：
 * - 接收 usePhotoData 返回值 + 全局 Toast 中心的 showError/showToast（依赖注入）
 * - 预览与还原共享同一会话状态（路径/令牌/清单/分类指纹/导入进度）
 * - 桌面端预览与还原均由 worker 按授权路径流式读取，容器字节不进入前端
 */
import { ref, shallowRef, type Ref, type ShallowRef } from "vue";
import type { ParsedPhotoPreview, ParseSessionState, PhotoEntry } from "./types";
import type { RestoreCatalogOutcome } from "./usePhotoCatalogTransfer";
import { useVencInspect, type ParseWorkerLike } from "./useVencInspect";
import { useRestoreImport } from "./useRestoreImport";

export type { ParseWorkerLike } from "./useVencInspect";

/** usePhotoParse 依赖注入接口 */
export interface UsePhotoParseDeps {
  /** 照片列表（shallowRef，避免深度代理） */
  photos: ShallowRef<PhotoEntry[]>;
  /** 是否处于 Tauri 环境 */
  isTauri: boolean;
  /** 恢复模块密钥（从 keyManager 会话缓存） */
  ensurePhotoKey: () => boolean;
  /** 显示错误提示（来自全局 Toast 中心） */
  showError: (msg: string) => void;
  /** 显示成功提示（来自全局 Toast 中心） */
  showToast: (msg: string) => void;
  /* Parsed Import：复用 usePhotoImport 的导入状态 refs */
  /** 导入进度百分比（0-100，复用 usePhotoImport 的 ref） */
  importProgress: Ref<number>;
  /** 导入状态文本（复用 usePhotoImport 的 ref） */
  importStatus: Ref<string>;
  /** 导入已耗时（毫秒，复用 usePhotoImport 的 ref） */
  importElapsed: Ref<number>;
  /** 还原阶段当前序号（复用 usePhotoImport 的 ref） */
  importCurrent: Ref<number>;
  /** 还原阶段总数（复用 usePhotoImport 的 ref） */
  importTotal: Ref<number>;
  /** 解析 Worker 工厂（测试注入点；默认真实 Worker） */
  parseWorkerFactory?: () => ParseWorkerLike;
  /** 还原结算：新照片、已存在照片与备份分类清单 */
  onRestoreSettled?: (outcome: RestoreCatalogOutcome) => void | Promise<unknown>;
}

export function usePhotoParse(deps: UsePhotoParseDeps) {
  const {
    photos, isTauri, ensurePhotoKey, showError, showToast,
    onRestoreSettled,
    /* Parsed Import：复用 usePhotoImport 的导入状态 refs */
    importProgress, importStatus, importElapsed,
    importCurrent, importTotal,
    parseWorkerFactory,
  } = deps;

  /* ===== 解析会话状态（预览与还原共享的单一状态源） ===== */
  const state: ParseSessionState = {
    showParseDialog: ref(false),
    parseFileName: ref(""),
    parseFileData: ref<Uint8Array | null>(null),
    /** 已选文件的完整路径（Tauri 模式）：解析会把字节所有权转移给 Worker，
     *  失败后重试必须能按原路径重读，避免复用已转移（detached）缓冲区 */
    parseFilePath: ref<string | null>(null),
    parseToken: ref(""),
    /**
     * 解析结果（shallowRef）：只含清单字段的预览项，不携带任何块载荷。
     * 本层只整体替换数组（预览列表不可变），shallowRef 语义完全够用。
     */
    parsedPhotos: shallowRef<ParsedPhotoPreview[]>([]),
    /** 预览得到的分类帧指纹：还原时必须与容器内实际值一致 */
    parseCatalogHash: ref<string | null>(null),
    /* Parsed Import：对话框内导入进度条状态（复用 QuantumProgressFlow 组件）
       importingParsed 控制对话框内 QuantumProgressFlow 显示，与顶部的 importing ref 解耦，
       避免关闭对话框造成的视觉割裂（用户在对话框内实时看到导入进度） */
    importingParsed: ref(false),
    importProgress,
    importStatus,
    importElapsed,
    importCurrent,
    importTotal,
  };

  const restore = useRestoreImport({
    state,
    photos,
    isTauri,
    ensurePhotoKey,
    showError,
    showToast,
    onRestoreSettled,
  });

  const inspect = useVencInspect({
    isTauri,
    ensurePhotoKey,
    showError,
    showToast,
    state,
    parseWorkerFactory,
    cancelImportCompletion: restore.cancelImportCompletion,
  });

  return {
    // ===== 状态 =====
    showParseDialog: state.showParseDialog,
    parseFileName: state.parseFileName,
    parseFileData: state.parseFileData,
    parseFilePath: state.parseFilePath,
    parseToken: state.parseToken,
    parsing: inspect.parsing,
    parsedPhotos: state.parsedPhotos,
    // 感知：进度条状态（复用中枢初始化窗口进度条样式，非量子动画）
    fileLoading: inspect.fileLoading,
    fileLoadingPercent: inspect.fileLoadingPercent,
    fileLoadingMsg: inspect.fileLoadingMsg,
    parsingPercent: inspect.parsingPercent,
    parsingMsg: inspect.parsingMsg,
    /* Parsed Import：对话框内导入进度条状态（复用 QuantumProgressFlow 组件）
       importingParsed=true 时对话框内显示 QuantumProgressFlow，替换"导入到拾光"按钮区 */
    importingParsed: state.importingParsed,
    // ===== 方法 =====
    openParseDialog: inspect.openParseDialog,
    openParseDialogWithPath: inspect.openParseDialogWithPath,
    openParseDialogWithFile: inspect.openParseDialogWithFile,
    closeParseDialog: inspect.closeParseDialog,
    chooseParseFile: inspect.chooseParseFile,
    doParse: inspect.doParse,
    importParsedPhotos: restore.importParsedPhotos,
  };
}
