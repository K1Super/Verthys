/**
 * photo-album/venc_parse_constants.ts — 备份预览与还原共用的容器上限
 *
 * 单一职责：定义 .venc 容器读盘前的体积上限与展示读数。
 * 不负责：文件选择、解析、导入或界面文案以外的逻辑。
 */
import { MAX_EXPORT_SINGLE_BYTES } from "../../constants/crypto_const";
import { VENC_MEDIA_MAX_CONTAINER_BYTES } from "../../constants/photo_budget.generated";

/** 浏览器整包解析上限：容器整包进内存，保持既有 2 GiB 口径 */
export const MAX_PARSE_CONTAINER_BYTES = MAX_EXPORT_SINGLE_BYTES;

/** 桌面原生流式解析上限：媒体版本容器上限（worker 再按头部版本精确校验） */
export const MAX_NATIVE_PARSE_CONTAINER_BYTES = VENC_MEDIA_MAX_CONTAINER_BYTES;

const formatGb = (bytes: number): string => {
  const gb = bytes / (1024 * 1024 * 1024);
  return `${Number.isInteger(gb) ? gb : gb.toFixed(1)} GB`;
};

/** 浏览器模式上限读数 */
export const containerLimitText = (): string => formatGb(MAX_PARSE_CONTAINER_BYTES);

/** 桌面原生上限读数 */
export const nativeContainerLimitText = (): string =>
  formatGb(MAX_NATIVE_PARSE_CONTAINER_BYTES);
