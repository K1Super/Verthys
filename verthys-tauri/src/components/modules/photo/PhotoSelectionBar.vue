<!--
  PhotoSelectionBar.vue — 拾光选择模式操作栏

  单一职责：渲染全选开关、已选计数与归类/删除/取消动作键，上抛用户动作。
  不负责：选中集合状态、选择模式切换、归类与删除执行。
-->
<template>
  <!-- 选择模式操作栏：固定宽度悬浮操作带 —— 内容整体居中，依次为
       全选 / 已选计数 / 归类图标键 / 删除图标键 / 取消图标键；星野只作内部装饰 -->
  <div class="select-bar starlit-bar">
    <StarlitSky :seed="23" />
    <!-- 全选为纯文本开关：指示格承担选中态，不套按钮外框 -->
    <button class="select-all" type="button" @click="$emit('toggle-select-all')">
      <span class="select-all-box" :class="{ 'is-checked': allSelected }" aria-hidden="true">
        <svg v-if="allSelected" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
      </span>
      {{ allSelected ? '取消全选' : '全选' }}
    </button>
    <span class="select-count">
      已选 <strong>{{ selectedCount }}</strong> / {{ viewCount }} 个
    </span>
    <div class="select-bar-actions">
      <span :ref="setAnchorEl" class="classify-anchor">
        <ActionButton
          class="select-classify-btn"
          primary
          aria-label="归类选中照片"
          v-tip="'归类'"
          :disabled="classifyDisabled"
          @click="$emit('classify')"
        >
          <template #icon>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M20.59 13.41 13.42 20.58a2 2 0 0 1-2.83 0L2 12V4a2 2 0 0 1 2-2h8l8.59 8.59a2 2 0 0 1 0 2.82z"/><circle cx="7" cy="7" r="1.2"/></svg>
          </template>
        </ActionButton>
      </span>
      <ActionButton
        class="select-delete-btn"
        variant="destructive"
        aria-label="删除选中照片"
        v-tip="'删除'"
        :disabled="selectedCount === 0"
        @click="$emit('delete')"
      >
        <template #icon>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>
        </template>
      </ActionButton>
      <ActionButton
        class="select-cancel-btn"
        variant="neutral"
        aria-label="退出选择模式"
        v-tip="'取消'"
        @click="$emit('cancel')"
      >
        <template #icon>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </template>
      </ActionButton>
    </div>
  </div>
</template>

<script setup lang="ts">
import type { ComponentPublicInstance } from "vue";
import StarlitSky from "../../common/cosmic/StarlitSky.vue";
import ActionButton from "../../common/verthys-ui/ActionButton.vue";

const props = defineProps<{
  allSelected: boolean;
  selectedCount: number;
  viewCount: number;
  classifyDisabled: boolean;
  /** 归类按钮锚点回传（分类选择器定位由入口计算） */
  setClassifyAnchor: (el: HTMLElement | null) => void;
}>();

defineEmits<{
  (e: "toggle-select-all"): void;
  (e: "classify"): void;
  (e: "delete"): void;
  (e: "cancel"): void;
}>();

const setAnchorEl = (el: Element | ComponentPublicInstance | null): void => {
  props.setClassifyAnchor(el instanceof HTMLElement ? el : null);
};
</script>

<style scoped>
/* 选择模式操作栏：固定宽度悬浮操作带 —— 内容整体居中，依次为
   全选 / 已选计数 / 归类图标键 / 删除图标键 / 取消图标键；左右两端由本栏圆角收束。
   星野底板置空，只保留星点/星云 */
.select-bar {
  position: absolute; bottom: 14px; left: 50%; transform: translateX(-50%); z-index: 30;
  display: flex; align-items: center; justify-content: center; gap: 10px;
  width: fit-content; min-width: 308px; max-width: calc(100% - 28px);
  padding: 6px 16px;
  border: 1px solid var(--border-glass);
  border-radius: var(--radius);
  background: linear-gradient(180deg, rgba(13, 17, 27, 0.94), rgba(10, 13, 21, 0.9));
  overflow: hidden;
  --bar-surface: transparent;
  animation: select-bar-enter 0.3s var(--ease) both;
}
/* 仅淡入：水平居中由元素自身的静态 transform 承担，动画不再叠加位移 */
@keyframes select-bar-enter { from { opacity: 0; } to { opacity: 1; } }

/* 全选：纯文本开关（无外框），选中态由指示格承担 */
.select-all {
  display: inline-flex; align-items: center; gap: 7px;
  padding: 0; border: 0; background: none;
  color: var(--text-secondary); font-size: 11px; font-family: var(--font); letter-spacing: 0.5px;
  cursor: pointer;
  transition: color var(--dur-fast) var(--ease);
}
.select-all:hover, .select-all:focus-visible { color: var(--text-primary); }
.select-all:focus-visible { outline: none; }
.select-all-box {
  flex: none; width: 14px; height: 14px; box-sizing: border-box;
  display: grid; place-items: center;
  border: 1px solid rgba(205, 224, 244, 0.22);
  border-radius: 3px;
  background: rgba(0, 0, 0, 0.28);
  color: var(--accent);
  transition: border-color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}
.select-all-box.is-checked { border-color: rgba(var(--accent-rgb), 0.55); background: rgba(var(--accent-rgb), 0.1); }
.select-all-box svg { display: block; width: 9px; height: 9px; }
.select-all:focus-visible .select-all-box { border-color: rgba(var(--accent-rgb), 0.6); }

/* 已选计数：位于内容组中段，数字走主色 */
.select-count { font-size: 11px; color: var(--text-muted); font-family: var(--font); letter-spacing: 0.5px; white-space: nowrap; }
.select-count strong { color: var(--accent); font-weight: 600; }

/* 右侧动作区：三枚同口径图标键（归类 / 删除 / 取消），均为星野键族成员 ——
   归类走主键（.btn-primary）、删除走赤势（.btn-destructive）、取消走中性
   （.btn-neutral），皮肤、焦点与禁用态全部由全局单源承担，本节不声明键面视觉 */
.select-bar-actions { display: flex; align-items: center; gap: 8px; }
.classify-anchor { display: inline-flex; flex: none; }
</style>
