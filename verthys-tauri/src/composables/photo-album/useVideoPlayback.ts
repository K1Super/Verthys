/**
 * photo-album/useVideoPlayback.ts — 视频播放会话层
 *
 * 单一职责：打开/关闭播放会话、维护加载与错误状态、密钥失效时清理。
 * 不渲染控件、不直接调用 worker、不接触密钥或明文。
 */
import { onScopeDispose, ref, watch } from "vue";
import { moduleKeyReadyRef } from "../../lib/util/keyManager";
import { videoStreamClose, videoStreamOpen } from "../../lib/verthys";
import type { PhotoEntry } from "./types";

export interface UseVideoPlaybackDeps {
  /** 是否处于 Tauri 环境 */
  isTauri: boolean;
  /** 恢复模块密钥（从 keyManager 会话缓存） */
  ensurePhotoKey: () => boolean;
  /** 显示错误提示（来自全局 Toast 中心） */
  showError: (msg: string) => void;
}

export function useVideoPlayback(deps: UseVideoPlaybackDeps) {
  const { isTauri, ensurePhotoKey, showError } = deps;
  const videoOpen = ref(false);
  const videoSrc = ref("");
  const videoName = ref("");
  const videoLoading = ref(false);
  const videoError = ref("");

  let token: string | null = null;
  /** 请求代际：快速切换/关闭时丢弃过期结果 */
  let seq = 0;

  const releaseSession = async (): Promise<void> => {
    const active = token;
    token = null;
    if (active) await videoStreamClose(active);
  };

  const closeVideo = async (): Promise<void> => {
    seq++;
    videoOpen.value = false;
    videoSrc.value = "";
    videoName.value = "";
    videoLoading.value = false;
    videoError.value = "";
    await releaseSession();
  };

  const openVideo = async (ph: PhotoEntry): Promise<void> => {
    if (ph.mediaKind !== "video") return;
    if (!ensurePhotoKey()) {
      showError("拾光模块已锁定，请返回重新解锁");
      return;
    }
    if (!isTauri) {
      showError("视频播放仅支持桌面应用");
      return;
    }
    if (!ph.metaId) {
      showError("视频元数据缺失，无法播放");
      return;
    }

    const current = ++seq;
    await releaseSession();
    if (current !== seq) return;

    videoName.value = ph.name;
    videoSrc.value = "";
    videoError.value = "";
    videoLoading.value = true;
    videoOpen.value = true;

    try {
      const session = await videoStreamOpen(ph.metaId);
      if (current !== seq) {
        // 已被新的打开/关闭请求取代：立即归还令牌
        await videoStreamClose(session.token);
        return;
      }
      token = session.token;
      videoSrc.value = session.url;
    } catch (e) {
      if (current !== seq) return;
      videoLoading.value = false;
      videoError.value = "视频无法打开";
      console.warn("[useVideoPlayback] 打开播放会话失败", e);
      showError("视频无法打开：编码不受支持或数据已损坏");
    }
  };

  /** 视频元数据就绪（首帧可播）：撤下加载环 */
  const onVideoReady = (): void => {
    videoLoading.value = false;
  };

  /** 播放器错误：如实展示状态红文字，不暴露内部路径 */
  const onVideoError = (): void => {
    videoLoading.value = false;
    videoError.value = "视频解码或读取失败";
  };

  /* 模块密钥失效：立即关闭播放并吊销令牌（宿主同样会主动吊销）。 */
  watch(() => moduleKeyReadyRef.value.photo, (ready) => {
    if (!ready) void closeVideo();
  });

  onScopeDispose(() => {
    void closeVideo();
  });

  return {
    videoOpen,
    videoSrc,
    videoName,
    videoLoading,
    videoError,
    openVideo,
    closeVideo,
    onVideoReady,
    onVideoError,
  };
}
