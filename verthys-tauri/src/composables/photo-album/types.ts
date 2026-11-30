/**
 * photo-album/types.ts — 拾光模块类型定义
 *
 * 入口文件单一职责：所有业务类型集中定义，供各 composable 共享
 */
import type { Ref, ShallowRef } from "vue";
import type { PhotoMeta } from "../../lib/crypto";

/** 照片列表项（渲染层数据结构） */
export interface PhotoEntry {
  id: number;
  metaId?: number;
  name: string;
  thumb: string;
  size: string;
  height: number;
  meta?: PhotoMeta;
  /** 是否已解密完整元数据（按需加载标志：false=占位项待解密，true=已解密可渲染缩略图） */
  loaded?: boolean;
  /** 该条按需解密曾失败（保留占位并提供重试入口；不参与 loaded 判定，避免永久跳过） */
  failed?: boolean;
  /** 浏览器模式下缓存原始 Blob URL（用于预览/导出） */
  blobUrl?: string;
  /** 浏览器模式下缓存原始字节（用于加密导出） */
  rawBytes?: Uint8Array;
  /** 动图标记（三态）：true/false 为已探测结果；缺省为未探测（历史记录） */
  animated?: boolean;
  /** 媒体类型：缺省为"未判定"（占位项名称不可用），由摘要名称或权威元数据收敛 */
  mediaKind?: "image" | "video";
  /** 视频时长（毫秒）；图片缺省 */
  durationMs?: number;
}

/** 可视区域项目（带定位坐标，用于虚拟滚动绝对定位） */
export interface VisiblePhoto extends PhotoEntry {
  _left: number;
  _top: number;
  /** 预计算的内联样式字符串（行窗口重建时生成一次；模板直接消费，
   *  避免每次渲染重建 style 对象并逐键 diff——滚动路径零对象分配） */
  _style: string;
}

/** 列表装载阶段（取消/恢复语义的唯一依据） */
export type LoadStage = "idle" | "index" | "records" | "decrypt" | "done" | "cancelled";

/** 媒体类型筛选：全部 / 照片 / 视频 */
export type MediaFilterKind = "all" | "image" | "video";

/** 解密后的照片元数据渲染字段 */
export interface DecryptedPhotoMeta {
  name: string;
  thumb: string;
  size: string;
  meta: PhotoMeta;
  /** 动图标记（true 才显示角标；false 表示已确认为静态） */
  animated?: boolean;
  /** 媒体类型（解密后权威值） */
  mediaKind?: "image" | "video";
  /** 视频时长（毫秒）；图片缺省 */
  durationMs?: number;
}

/** 导出格式 */
export type ExportFormat = "single" | "multiple" | "original";

/** 解析会话状态：预览与还原共享的单一状态源 */
export interface ParseSessionState {
  /** 解析对话框可见性 */
  showParseDialog: Ref<boolean>;
  /** 已选文件显示名 */
  parseFileName: Ref<string>;
  /** 浏览器模式已读入的容器字节 */
  parseFileData: Ref<Uint8Array | null>;
  /** 桌面模式容器路径（解析/还原按路径重读） */
  parseFilePath: Ref<string | null>;
  /** 用户输入的加密令牌 */
  parseToken: Ref<string>;
  /** 解析结果（只含清单字段） */
  parsedPhotos: ShallowRef<ParsedPhotoPreview[]>;
  /** 分类帧指纹：还原时必须与容器内实际值一致 */
  parseCatalogHash: Ref<string | null>;
  /** 对话框内还原进度条可见性 */
  importingParsed: Ref<boolean>;
  /** 还原进度（复用导入层 refs） */
  importProgress: Ref<number>;
  importStatus: Ref<string>;
  importElapsed: Ref<number>;
  importCurrent: Ref<number>;
  importTotal: Ref<number>;
}

/** 解析预览项（只含清单字段，不携带块载荷） */
export interface ParsedPhotoPreview {
  /** 显示名 */
  name: string;
  /** 缩略图 CSS 值（无缩略图为空串） */
  thumb: string;
  /** 原始文件大小（字节） */
  size: number;
  /** MIME 类型 */
  mime: string;
  /** BLAKE3 文件哈希（内容身份，导入去重使用） */
  fileHash: string;
  /** 数据块总数 */
  chunkCount: number;
  /** 创建时间戳（毫秒） */
  createdAt: number;
  /** 媒体类型：image / video（缺省按图片处理） */
  mediaKind?: string;
  /** 视频时长（毫秒）；图片缺省 */
  durationMs?: number;
}
