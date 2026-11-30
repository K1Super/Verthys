<!--
  PhotoImageViewer.vue — 拾光图片查看器

  单一职责：渲染全屏查看器、原图与加载环，上抛缩放/拖拽/关闭事件。
  不负责：原图解密、Blob 生命周期、焦点归还策略。
-->
<template>
  <div
    class="viewer"
    :class="{ blurred }"
    :ref="setRootEl"
    role="dialog"
    aria-modal="true"
    :aria-label="name ? `预览：${name}` : '照片预览'"
    tabindex="-1"
    @click="$emit('close')"
    @keydown="$emit('keydown', $event)"
  >
    <div class="viewer-content" :style="{ '--viewer-scale': scale }" @click.stop @wheel.prevent="$emit('wheel', $event)">
      <img
        v-if="src"
        class="viewer-image"
        :class="{ dragging }"
        :src="src"
        decoding="async"
        :alt="name || '照片预览'"
        draggable="false"
        :style="{ transform: `translate(${offsetX}px, ${offsetY}px) scale(${scale})`, cursor: dragging ? 'grabbing' : scale > 1 ? 'grab' : 'default' }"
        @mousedown="$emit('mouse-down', $event)"
        @dblclick.prevent="$emit('double-click', $event)"
      />
      <!-- 原图准备中：仅统一加载环；原图本身即解密产物，不设缩略图占位 -->
      <CosmicRingLoader v-else-if="loading" />
    </div>
  </div>
</template>

<script setup lang="ts">
import type { ComponentPublicInstance } from "vue";
import CosmicRingLoader from "../../common/cosmic/CosmicRingLoader.vue";

const props = defineProps<{
  src: string;
  name: string;
  blurred: boolean;
  scale: number;
  offsetX: number;
  offsetY: number;
  dragging: boolean;
  loading: boolean;
  /** 根元素引用回传（打开时程序化聚焦由入口执行） */
  setViewerEl: (el: HTMLElement | null) => void;
}>();

defineEmits<{
  (e: "close"): void;
  (e: "keydown", event: KeyboardEvent): void;
  (e: "wheel", event: WheelEvent): void;
  (e: "mouse-down", event: MouseEvent): void;
  (e: "double-click", event: MouseEvent): void;
}>();

const setRootEl = (el: Element | ComponentPublicInstance | null): void => {
  props.setViewerEl(el instanceof HTMLElement ? el : null);
};
</script>

<style scoped>
/* 查看器 */
.viewer { position: fixed; inset: 0; background: rgba(0,0,0,0.96); display: flex; align-items: center; justify-content: center; z-index: 2000; transition: filter 0.4s var(--ease); animation: viewer-in 0.4s var(--ease); }
/* 模态根以 tabindex="-1" 承接程序化焦点：不绘制焦点框（焦点语义由模态本身承担） */
.viewer:focus, .viewer:focus-visible { outline: none; }
@keyframes viewer-in { from { opacity: 0; } to { opacity: 1; } }
.viewer.blurred { filter: blur(50px) brightness(0.2); }
.viewer-content { max-width: 90vw; max-height: 90vh; display: flex; flex-direction: column; gap: 12px; align-items: center; position: relative; }
.viewer-image { max-width: 90vw; max-height: 80vh; object-fit: contain; border-radius: var(--radius); transform-origin: center center; transition: transform 0.12s ease-out; animation: photo-in 0.6s var(--ease); user-select: none; -webkit-user-drag: none; }
.viewer-image.dragging { transition: none; }
@keyframes photo-in { from { opacity: 0; } to { opacity: 1; } }
</style>
