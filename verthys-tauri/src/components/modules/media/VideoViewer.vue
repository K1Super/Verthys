<!--
  VideoViewer.vue — 视频查看器外壳

  单一职责：承载 <video> 元素、键盘/全屏/失焦语义，装配自定义控件。
  不负责：会话令牌、Range 传输、错误归类（useVideoPlayback 负责）。
-->
<template>
  <Teleport to="body">
    <div
      v-if="open"
      ref="rootEl"
      class="vv-root"
      :class="{ blurred: focusLost }"
      role="dialog"
      aria-modal="true"
      :aria-label="name ? `播放：${name}` : '视频播放'"
      tabindex="-1"
      @click.self="$emit('close')"
      @keydown="onKeydown"
    >
      <div class="vv-stage" @click="togglePlay">
        <video
          ref="videoEl"
          class="vv-video"
          :src="src || undefined"
          preload="metadata"
          playsinline
          @loadedmetadata="onLoadedMetadata"
          @canplay="$emit('ready')"
          @timeupdate="onTimeUpdate"
          @durationchange="onDurationChange"
          @play="playing = true"
          @pause="playing = false"
          @ended="playing = false"
          @error="onError"
        />
        <div v-if="loading" class="vv-loading"><CosmicRingLoader :size="28" /></div>
        <p v-if="errorText" class="vv-error">{{ errorText }}</p>
      </div>

      <VideoControls
        class="vv-controls"
        :playing="playing"
        :current="current"
        :duration="duration"
        :muted="muted"
        :rate="rate"
        :fullscreen="fullscreen"
        @toggle="togglePlay"
        @seek="seek"
        @mute="toggleMute"
        @set-rate="setRate"
        @fullscreen="toggleFullscreen"
        @close="$emit('close')"
      />
    </div>
  </Teleport>
</template>

<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from "vue";
import CosmicRingLoader from "../../common/cosmic/CosmicRingLoader.vue";
import VideoControls from "./VideoControls.vue";
import { popModal, pushModal } from "../../../utils/ui/modal_stack";

const props = defineProps<{
  open: boolean;
  src: string;
  name: string;
  loading: boolean;
  errorText: string;
}>();

const emit = defineEmits<{
  (e: "close"): void;
  (e: "ready"): void;
  (e: "error"): void;
}>();

const rootEl = ref<HTMLElement | null>(null);
const videoEl = ref<HTMLVideoElement | null>(null);
const playing = ref(false);
const current = ref(0);
const duration = ref(0);
const muted = ref(false);
const rate = ref(1);
const fullscreen = ref(false);
const focusLost = ref(false);
/* 模态栈身份：与图片查看器共用滚动锁与 Esc 栈序 */
const modalId = Symbol("video-viewer");
let modalEngaged = false;
const engageModal = () => {
  if (modalEngaged) return;
  modalEngaged = true;
  pushModal(modalId);
};
const releaseModal = () => {
  if (!modalEngaged) return;
  modalEngaged = false;
  popModal(modalId);
};

const togglePlay = () => {
  const video = videoEl.value;
  if (!video || props.errorText) return;
  if (video.paused) {
    void video.play().catch(() => { /* 自动播放被拒：保持暂停，由用户再点 */ });
  } else {
    video.pause();
  }
};

const seek = (value: number) => {
  const video = videoEl.value;
  if (!video || !Number.isFinite(value)) return;
  video.currentTime = Math.max(0, Math.min(value, duration.value || value));
  current.value = video.currentTime;
};

const toggleMute = () => {
  const video = videoEl.value;
  if (!video) return;
  muted.value = !muted.value;
  video.muted = muted.value;
};

const setRate = (value: number) => {
  const video = videoEl.value;
  if (!video) return;
  rate.value = value;
  video.playbackRate = value;
};

const toggleFullscreen = () => {
  if (!rootEl.value) return;
  if (document.fullscreenElement) {
    void document.exitFullscreen().catch(() => {});
  } else {
    void rootEl.value.requestFullscreen().catch(() => {});
  }
};

const onLoadedMetadata = () => {
  const video = videoEl.value;
  if (!video) return;
  duration.value = Number.isFinite(video.duration) ? video.duration : 0;
  video.volume = 1;
  void video.play().catch(() => { /* 首帧已就绪，播放等待用户操作 */ });
};

const onDurationChange = () => {
  const video = videoEl.value;
  if (video && Number.isFinite(video.duration)) duration.value = video.duration;
};

const onTimeUpdate = () => {
  const video = videoEl.value;
  if (video) current.value = video.currentTime;
};

const onError = () => {
  emit("error");
};

const onFullscreenChange = () => {
  fullscreen.value = document.fullscreenElement === rootEl.value;
};

const onWindowBlur = () => {
  focusLost.value = true;
  videoEl.value?.pause();
};

const onWindowFocus = () => {
  focusLost.value = false;
};

const onKeydown = (event: KeyboardEvent) => {
  const video = videoEl.value;
  if (!video) return;
  switch (event.key) {
    case "Escape":
      event.preventDefault();
      emit("close");
      break;
    case " ":
      event.preventDefault();
      togglePlay();
      break;
    case "ArrowLeft":
      event.preventDefault();
      seek(current.value - 5);
      break;
    case "ArrowRight":
      event.preventDefault();
      seek(current.value + 5);
      break;
    case "ArrowUp":
      event.preventDefault();
      video.volume = Math.min(1, video.volume + 0.1);
      muted.value = video.muted;
      break;
    case "ArrowDown":
      event.preventDefault();
      video.volume = Math.max(0, video.volume - 0.1);
      break;
    case "f":
    case "F":
      event.preventDefault();
      toggleFullscreen();
      break;
    default:
      break;
  }
};

const attach = () => {
  window.addEventListener("blur", onWindowBlur);
  window.addEventListener("focus", onWindowFocus);
  document.addEventListener("fullscreenchange", onFullscreenChange);
};

const detach = () => {
  window.removeEventListener("blur", onWindowBlur);
  window.removeEventListener("focus", onWindowFocus);
  document.removeEventListener("fullscreenchange", onFullscreenChange);
};

watch(() => props.open, async (open) => {
  if (open) {
    attach();
    engageModal();
    await nextTick();
    rootEl.value?.focus();
    return;
  }
  detach();
  releaseModal();
  const video = videoEl.value;
  if (video) video.pause();
  playing.value = false;
  current.value = 0;
  duration.value = 0;
  focusLost.value = false;
  if (document.fullscreenElement) {
    void document.exitFullscreen().catch(() => {});
  }
});

onBeforeUnmount(() => {
  detach();
  releaseModal();
});
</script>

<style scoped>
.vv-root {
  position: fixed; inset: 0; z-index: 2000;
  display: flex; flex-direction: column; justify-content: center;
  background: rgba(0, 0, 0, 0.96);
  transition: filter 0.4s var(--ease);
  animation: vv-in 0.32s var(--ease);
}
.vv-root:focus, .vv-root:focus-visible { outline: none; }
.vv-root.blurred { filter: blur(50px) brightness(0.2); }
@keyframes vv-in { from { opacity: 0; } to { opacity: 1; } }
.vv-stage {
  flex: 1; min-height: 0; position: relative;
  display: flex; align-items: center; justify-content: center;
}
.vv-video {
  max-width: 92vw; max-height: 82vh;
  background: #000;
  cursor: pointer;
}
.vv-loading {
  position: absolute; inset: 0;
  display: flex; align-items: center; justify-content: center;
  pointer-events: none;
}
.vv-error {
  position: absolute; left: 50%; top: 50%; transform: translate(-50%, -50%);
  margin: 0; color: var(--danger); font-size: 12px; font-family: var(--font);
}
.vv-controls { flex: none; background: rgba(0, 0, 0, 0.72); }
</style>
