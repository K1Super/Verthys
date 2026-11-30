<!--
  PhotoTopBar.vue — 拾光顶部导航带

  单一职责：渲染分类栏与顶栏动作键，把用户动作以事件上抛。
  不负责：分类数据加载与筛选、导入/导出/解析执行、选择模式状态机。
-->
<template>
  <div class="album-top starlit-bar module-reveal">
    <StarlitSky :seed="11" />
    <!-- 分类栏：导航带内部左侧起排，整段宽度不超过导航栏内容宽度的一半；
         超出部分隐藏，滚轮在轨道上横向切出 -->
    <PhotoCategoryBar
      class="album-cats"
      :items="categoryItems"
      :active-id="activeCategoryId"
      :disabled="categoriesDisabled"
      :add-disabled="categoryAddDisabled"
      :error-text="categoryError"
      :error-retryable="categoryErrorRetryable"
      @select="$emit('category-select', $event)"
      @add="$emit('category-add')"
      @retry="$emit('category-retry')"
    />
    <!-- 媒体类型筛选：与分类筛选正交，复用星野键族 -->
    <MediaTypeFilter
      class="album-media"
      :active="mediaFilter"
      @select="$emit('media-filter-select', $event)"
    />
    <div class="top-right">
      <!-- 顶栏图标键：全部走共享 ActionButton（几何 .btn-icon 单源）；皮肤按语义分流 ——
           常规操作为 .btn-primary，删除为 .btn-destructive（同族赤势皮肤）。
           三态与图标口径均来自全局，本地只挂状态类，不再重复声明尺寸与肤色 -->
      <ActionButton
        primary
        class="privacy-btn"
        :class="{ 'is-busy': privacyBusy }"
        :disabled="privacyDisabled"
        :aria-label="privacyTip"
        v-tip="privacyTip"
        @click="$emit('privacy-toggle')"
      >
        <!-- 状态图标随开关切换：开启=保护生效（睁眼），关闭=保护关闭（划斜线眼）；
             两枚图标绝对定位交叉淡入，切换不产生布局抖动 -->
        <template #icon>
          <span class="privacy-ico">
            <transition name="privacy-ico">
              <svg v-if="privacyMode" key="guarded" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
              <svg v-else key="unguarded" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>
            </transition>
          </span>
        </template>
      </ActionButton>
      <ActionButton
        primary
        class="export-top-btn"
        :disabled="exportDisabled"
        aria-label="导出加密照片"
        v-tip="'导出加密照片'"
        @click="$emit('export-open')"
      >
        <template #icon>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
        </template>
      </ActionButton>
      <ActionButton
        primary
        class="export-top-btn"
        :disabled="parseDisabled"
        aria-label="解析加密文件并导入"
        v-tip="'解析加密文件并导入'"
        @click="$emit('parse-open')"
      >
        <template #icon>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
        </template>
      </ActionButton>
      <!-- 导入键：图标位取组件自带的加号语义；导入中由组件加载态替换为旋转指示器
           （进度由悬浮提示与中枢覆盖层承担） -->
      <ActionButton
        primary
        class="import-top-btn"
        :loading="importing"
        :disabled="albumBusy"
        :aria-label="importing ? `正在导入项目 ${importProgress}%` : '导入项目'"
        v-tip="importing ? `正在加密 ${importProgress}%` : '导入项目'"
        @click="$emit('import')"
      />
      <!-- 选择入口与同排主键同出一体（同圆角 / 同半透明键面 / 同势隙线）：
           顶栏键只负责调出/收起选择模式，归类与删除由下方选择栏各自承担 -->
      <ActionButton
        primary
        class="select-top-btn"
        :disabled="selectDisabled"
        :aria-label="selectMode ? '退出选择' : '选择照片'"
        v-tip="selectMode ? '退出选择' : '选择照片'"
        @click="$emit('toggle-select')"
      >
        <template #icon>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="m3.5 3.5 7.07 16.97 2.51-7.39 7.39-2.51z"/></svg>
        </template>
      </ActionButton>
    </div>
  </div>
</template>

<script setup lang="ts">
import StarlitSky from "../../common/cosmic/StarlitSky.vue";
import ActionButton from "../../common/verthys-ui/ActionButton.vue";
import PhotoCategoryBar from "./PhotoCategoryBar.vue";
import MediaTypeFilter from "./MediaTypeFilter.vue";
import type { MediaFilterKind } from "../../../composables/photo-album/types";

/** 分类栏条目（与 PhotoCategoryBar 的展示契约一致） */
interface CategoryBarItem {
  id: string;
  label: string;
  count: number;
  /** 是否在标签内显示照片数（全部/最近显示；自定义分类不显示） */
  showCount?: boolean;
}

defineProps<{
  categoryItems: readonly CategoryBarItem[];
  activeCategoryId: string;
  categoriesDisabled: boolean;
  categoryAddDisabled: boolean;
  categoryError: string;
  categoryErrorRetryable: boolean;
  mediaFilter: MediaFilterKind;
  privacyBusy: boolean;
  privacyDisabled: boolean;
  privacyTip: string;
  privacyMode: boolean;
  exportDisabled: boolean;
  parseDisabled: boolean;
  importing: boolean;
  importProgress: number;
  albumBusy: boolean;
  selectMode: boolean;
  selectDisabled: boolean;
}>();

defineEmits<{
  (e: "category-select", id: string): void;
  (e: "category-add"): void;
  (e: "category-retry"): void;
  (e: "media-filter-select", kind: MediaFilterKind): void;
  (e: "privacy-toggle"): void;
  (e: "export-open"): void;
  (e: "parse-open"): void;
  (e: "import"): void;
  (e: "toggle-select"): void;
}>();
</script>

<style scoped>
/* 顶部栏：星野导航带仅承载布局（无边框/圆角/投影 —— 底板与左右溶解边界由 StarlitSky 承担） */
.album-top { display: flex; align-items: center; gap: 12px; padding: 10px 16px; flex-shrink: 0; }
/* 入场编排已收敛到全局「模块步入编排」（入口根为步入窗口宿主：顶栏为
   常显元素 [.module-reveal]、照片卡片为内容条目 [.reveal-item]）；
   入场一律只走不透明度 —— 顶栏/选择栏/弹窗都承载文字，位移会让字形抗锯齿
   在合成层与主层之间跳变（观感为"模糊再变清晰"）。本文件不得定义入场关键帧。 */
/* 分类栏：导航带内部左侧起排；整段（轨道 + “+ 分类”）不超过导航内容宽度的 50%。
   空间不足时只压缩分类区，右侧动作键不收缩 */
.album-cats { flex: 0 1 auto; min-width: 0; max-width: 40%; }
/* 类型筛选：固定宽度，不参与分类区压缩 */
.album-media { flex: none; }
.top-right { display: flex; gap: 8px; align-items: center; margin-left: auto; flex: none; }
/* 顶栏图标键的状态与色相：几何（正方形 + 图标口径）与皮肤（主键 / 破坏键同族
   势隙线）全部来自全局 .btn-icon / .btn-primary / .btn-destructive 与共享
   ActionButton，本节不得声明尺寸与肤色 */
/* 双状态图标叠放容器：两枚图标绝对定位交叉淡入，切换不产生布局抖动 */
.privacy-ico { position: relative; display: block; width: 13px; height: 13px; }
.privacy-ico svg { position: absolute; inset: 0; width: 13px; height: 13px; }
.privacy-ico-enter-active, .privacy-ico-leave-active { transition: opacity 0.18s var(--ease); }
.privacy-ico-enter-from, .privacy-ico-leave-to { opacity: 0; }
/* 顶栏图标键的样式一律来自全局：主键（.btn-primary）与破坏性皮肤
   （.btn-destructive）同出一体，圆角/几何/三态全部单源；本节只保留整排
   共用的禁用态降级，不注入任何额外肤色、遮罩层或位移 —— 键与键之间的
   差异只有图标本身（隐私键的睁眼/闭眼、选择键的指针箭头） */
/* 禁用态：整排同口径（含破坏键 — 禁用时统一收敛为中性灰，
   不让危险色在不可用状态下继续发声）；隐私键处理中（.is-busy）不降级，
   避免快速开关时按钮在禁用与可用之间闪烁（光标与悬浮提示已表达处理中） */
.export-top-btn:disabled, .import-top-btn:disabled, .select-top-btn:disabled,
.export-top-btn:disabled:hover, .import-top-btn:disabled:hover, .select-top-btn:disabled:hover,
.privacy-btn:disabled:not(.is-busy), .privacy-btn:disabled:not(.is-busy):hover {
  opacity: 0.35; cursor: not-allowed;
  border-color: var(--border-glass);
  background: rgba(var(--bg-tertiary-rgb), 0.62);
  color: var(--text-muted);
}
</style>
