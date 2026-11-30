<!--
  PhotoCategoryPicker.vue — 照片归类选择器

  形态：锚定浮层（Teleport 到 body + fixed），右键卡片或选择栏“归类”键共用。
  内容：自定义分类列表 + 条件显示的“移出分类”动作；不出现“未分类”分类项。
  交互：点击立即应用并关闭；Esc/点击外部关闭；方向键移动焦点，回车确认。
-->
<template>
  <Teleport to="body">
    <template v-if="show">
      <div class="picker-scrim" @pointerdown="$emit('close')"></div>
      <div
        ref="panelRef"
        class="picker-panel"
        role="menu"
        aria-label="归类到"
        :style="{ left: left + 'px', top: top + 'px' }"
        @pointerdown.stop
        @keydown="onPanelKeydown"
      >
        <div class="picker-scroll">
          <button
            v-for="item in categories"
            :key="item.id"
            type="button"
            class="picker-row"
            :class="{ 'is-active': item.id === currentCategoryId }"
            :disabled="disabled"
            role="menuitemradio"
            :aria-checked="item.id === currentCategoryId"
            @click="$emit('select', item.id)"
          >{{ item.name }}</button>

          <!-- 无分类时只保留创建入口；不展示空态说明文本 -->
          <button
            v-if="categories.length === 0"
            type="button"
            class="picker-row"
            :disabled="disabled"
            role="menuitem"
            @click="$emit('manage')"
          >新建分类</button>
        </div>

        <template v-if="canRemove">
          <div class="picker-divider" aria-hidden="true"></div>
          <button
            type="button"
            class="picker-row picker-remove"
            :disabled="disabled"
            role="menuitem"
            @click="$emit('remove')"
          >移出分类</button>
        </template>
      </div>
    </template>
  </Teleport>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from "vue";
import type { PhotoCategory } from "../../../lib/photo/photo_category_model";

const props = withDefaults(defineProps<{
  show: boolean;
  /** 视口坐标（右键光标点或选择栏归类键中心） */
  x: number;
  y: number;
  categories: readonly PhotoCategory[];
  /** 当前分类；多选混合时为 null */
  currentCategoryId: string | null;
  /** 至少一张已归类时显示“移出分类” */
  canRemove: boolean;
  disabled?: boolean;
}>(), {
  disabled: false,
});

const emit = defineEmits<{
  (e: "select", categoryId: string): void;
  (e: "remove"): void;
  (e: "close"): void;
  (e: "manage"): void;
}>();

const PANEL_WIDTH = 200;
const EDGE = 8;
const ESTIMATED_HEIGHT = 280;

const panelRef = ref<HTMLElement | null>(null);
/** 实测面板高度（用于贴近锚点的向上展开；未测量前使用估算值） */
const actualHeight = ref(0);

/** 横向夹取到视口内 */
const left = computed(() => {
  if (typeof window === "undefined") return EDGE;
  return Math.max(EDGE, Math.min(props.x, window.innerWidth - PANEL_WIDTH - EDGE));
});

/** 纵向夹取：靠近底部时向上展开，避免被视口裁切 */
const top = computed(() => {
  if (typeof window === "undefined") return EDGE;
  const height = actualHeight.value || ESTIMATED_HEIGHT;
  const maxTop = window.innerHeight - EDGE;
  if (props.y + height > maxTop) {
    return Math.max(EDGE, props.y - height);
  }
  return Math.max(EDGE, props.y);
});

/** 打开时焦点进入面板（优先当前分类），并实测面板高度修正定位 */
const focusInitial = (): void => {
  void nextTick(() => {
    const panel = panelRef.value;
    if (!panel) return;
    actualHeight.value = panel.offsetHeight;
    const active = panel.querySelector<HTMLElement>(".picker-row.is-active:not(:disabled)");
    const first = panel.querySelector<HTMLElement>(".picker-row:not(:disabled)");
    (active ?? first)?.focus();
  });
};

watch(() => props.show, (show) => {
  if (show) focusInitial();
});

watch(() => [props.categories.length, props.canRemove], () => {
  if (!props.show) return;
  void nextTick(() => {
    actualHeight.value = panelRef.value?.offsetHeight ?? 0;
  });
});

const onPanelKeydown = (event: KeyboardEvent): void => {
  if (event.key === "Escape") {
    event.preventDefault();
    event.stopPropagation();
    emit("close");
    return;
  }
  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
  const panel = panelRef.value;
  if (!panel) return;
  const rows = Array.from(
    panel.querySelectorAll<HTMLElement>(".picker-row:not(:disabled)"),
  );
  if (rows.length === 0) return;
  const current = rows.indexOf(document.activeElement as HTMLElement);
  const delta = event.key === "ArrowDown" ? 1 : -1;
  const next = current < 0
    ? 0
    : (current + delta + rows.length) % rows.length;
  event.preventDefault();
  rows[next]?.focus();
};

/** 文档级 Esc：焦点不在面板内时同样可关闭 */
const onDocumentKeydown = (event: KeyboardEvent): void => {
  if (event.key === "Escape") emit("close");
};
/** 视口尺寸变化会让固定坐标失准：直接关闭，避免浮层悬空 */
const onWindowResize = (): void => emit("close");
watch(() => props.show, (show) => {
  if (show) {
    document.addEventListener("keydown", onDocumentKeydown);
    window.addEventListener("resize", onWindowResize);
  } else {
    document.removeEventListener("keydown", onDocumentKeydown);
    window.removeEventListener("resize", onWindowResize);
  }
});
onBeforeUnmount(() => {
  document.removeEventListener("keydown", onDocumentKeydown);
  window.removeEventListener("resize", onWindowResize);
});
</script>

<style scoped>
/* 透明遮罩：只负责点击外部关闭，不改变视觉 */
.picker-scrim { position: fixed; inset: 0; z-index: 119; background: transparent; }

.picker-panel {
  position: fixed;
  z-index: 120;
  width: 200px;
  max-height: 280px;
  padding: 6px;
  display: flex;
  flex-direction: column;
  background: var(--bar-surface);
  border: 1px solid var(--border-glass);
  border-radius: var(--radius);
  box-shadow: 0 12px 36px rgba(var(--black-rgb), 0.5);
  animation: picker-in 0.18s var(--ease);
}
@keyframes picker-in { from { opacity: 0; } to { opacity: 1; } }

.picker-scroll {
  min-height: 0;
  overflow-y: auto;
  scrollbar-width: none;
}
.picker-scroll::-webkit-scrollbar { display: none; width: 0; height: 0; }

/* 行：纯文字；当前项仅用强调色，无勾选/左侧标记/底色 */
.picker-row {
  display: block;
  width: 100%;
  padding: 0 8px;
  height: 30px;
  border: 0;
  border-radius: 4px;
  background: none;
  color: var(--text-secondary);
  font-family: var(--font);
  font-size: 11px;
  letter-spacing: 0.5px;
  text-align: left;
  line-height: 30px;
  cursor: pointer;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  transition: color var(--dur-fast) var(--ease);
}
.picker-row:hover:not(:disabled) { color: var(--text-primary); }
.picker-row:focus-visible { outline: 1px solid var(--border-hover); outline-offset: -1px; }
.picker-row.is-active { color: var(--accent); }
.picker-row:disabled { cursor: not-allowed; opacity: 0.55; }

.picker-divider { height: 1px; margin: 5px 8px; background: var(--border-glass); }

/* 移出分类是撤销动作，不是危险操作：中性色，不套红色 */
.picker-remove { color: var(--text-muted); }
.picker-remove:hover:not(:disabled) { color: var(--text-primary); }
</style>
