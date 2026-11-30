<!--
  VideoControls.vue — 视频播放自定义控件

  单一职责：渲染播放/进度/时间/静音/倍速/全屏/关闭并上抛动作。
  不负责：媒体元素、会话、错误状态。禁止浏览器原生控件。
-->
<template>
  <div class="vc-bar" role="group" aria-label="播放控制">
    <button type="button" class="vc-key" :aria-label="playing ? '暂停' : '播放'" @click="$emit('toggle')">
      <svg v-if="playing" viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/></svg>
      <svg v-else viewBox="0 0 24 24" fill="currentColor"><path d="M8 5.5v13l11-6.5z"/></svg>
    </button>

    <span class="vc-time">{{ formatTime(current) }} / {{ formatTime(duration) }}</span>

    <input
      class="vc-progress"
      type="range"
      min="0"
      :max="duration || 0"
      step="0.05"
      :value="current"
      aria-label="播放进度"
      @input="onSeek"
    />

    <button type="button" class="vc-key" :aria-label="muted ? '取消静音' : '静音'" @click="$emit('mute')">
      <svg v-if="muted" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M11 5 6 9H3v6h3l5 4z"/><line x1="16" y1="9" x2="21" y2="15"/><line x1="21" y1="9" x2="16" y2="15"/></svg>
      <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M11 5 6 9H3v6h3l5 4z"/><path d="M15.5 8.5a5 5 0 0 1 0 7"/><path d="M18 6a8 8 0 0 1 0 12"/></svg>
    </button>

    <button type="button" class="vc-key vc-rate" aria-label="切换倍速" @click="cycleRate">
      {{ rate }}x
    </button>

    <button type="button" class="vc-key" :aria-label="fullscreen ? '退出全屏' : '全屏'" @click="$emit('fullscreen')">
      <svg v-if="fullscreen" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M9 4H4v5"/><path d="M15 4h5v5"/><path d="M9 20H4v-5"/><path d="M15 20h5v-5"/></svg>
      <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 9V4h5"/><path d="M20 9V4h-5"/><path d="M4 15v5h5"/><path d="M20 15v5h-5"/></svg>
    </button>

    <button type="button" class="vc-key vc-close" aria-label="关闭" @click="$emit('close')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/></svg>
    </button>
  </div>
</template>

<script setup lang="ts">
const RATES = [1, 1.5, 2, 0.5] as const;

const props = defineProps<{
  playing: boolean;
  current: number;
  duration: number;
  muted: boolean;
  rate: number;
  fullscreen: boolean;
}>();

const emit = defineEmits<{
  (e: "toggle"): void;
  (e: "seek", value: number): void;
  (e: "mute"): void;
  (e: "set-rate", value: number): void;
  (e: "fullscreen"): void;
  (e: "close"): void;
}>();

const formatTime = (seconds: number): string => {
  if (!Number.isFinite(seconds) || seconds <= 0) return "0:00";
  const total = Math.floor(seconds);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const ss = String(s).padStart(2, "0");
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${ss}` : `${m}:${ss}`;
};

const onSeek = (event: Event) => {
  const value = Number((event.target as HTMLInputElement).value);
  if (Number.isFinite(value)) emit("seek", value);
};

/** 倍速循环：0.5 / 1 / 1.5 / 2（点击顺序固定，避免下拉层打断播放） */
const cycleRate = () => {
  const index = RATES.indexOf(props.rate as (typeof RATES)[number]);
  const next = RATES[(index + 1) % RATES.length];
  emit("set-rate", next);
};
</script>

<style scoped>
.vc-bar {
  display: flex; align-items: center; gap: 10px;
  padding: 10px 16px 14px;
  color: var(--text-primary);
}
.vc-key {
  display: inline-flex; align-items: center; justify-content: center;
  width: 30px; height: 30px; padding: 0;
  border: 0; border-radius: 6px; background: transparent;
  color: var(--text-secondary); cursor: pointer;
  transition: color 0.18s var(--ease), background 0.18s var(--ease);
}
.vc-key:hover { color: var(--accent); background: rgba(var(--accent-rgb), 0.08); }
.vc-key:focus-visible { outline: 1px solid var(--accent); outline-offset: 2px; }
.vc-key svg { width: 16px; height: 16px; }
.vc-rate { width: auto; min-width: 34px; font-size: 11px; font-family: var(--font); letter-spacing: 0.4px; }
.vc-time {
  font-size: 11px; color: var(--text-secondary); font-family: var(--font);
  font-variant-numeric: tabular-nums; white-space: nowrap;
}
.vc-progress {
  appearance: none; -webkit-appearance: none;
  flex: 1; min-width: 80px; height: 16px; margin: 0;
  background: transparent; cursor: pointer;
}
.vc-progress::-webkit-slider-runnable-track { height: 2px; border-radius: 1px; background: rgba(212, 218, 228, 0.22); }
.vc-progress::-webkit-slider-thumb {
  -webkit-appearance: none; width: 10px; height: 10px; margin-top: -4px;
  border-radius: 50%; border: 0; background: var(--accent);
}
.vc-progress:focus-visible { outline: none; }
.vc-progress:focus-visible::-webkit-slider-thumb { outline: 1px solid var(--accent); outline-offset: 2px; }
.vc-close { margin-left: 2px; }
</style>
