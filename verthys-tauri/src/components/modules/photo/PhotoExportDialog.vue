<!--
  PhotoExportDialog.vue — 拾光导出面板

  单一职责：渲染选片网格、格式/令牌/保存位置配置与导出进度，上抛用户动作。
  不负责：导出执行、令牌生成、路径选择、选中集合状态。
-->
<template>
  <!-- 导出对话框：复用全局弹窗外壳与 kv-* 内容词汇；
       两栏工作台只保留选片网格与配置分组这类业务结构 -->
  <CosmicOverlay
    :show="show"
    width="min(880px, calc(100vw - 48px))"
    :backdrop-close="!exporting"
    aria-labelledby="photo-export-title"
    @close="$emit('close')"
  >
    <div class="ed-head">
      <div class="kv-title" id="photo-export-title">导出加密照片</div>
      <span class="ed-count">已选 <b>{{ selectedIds.size }}</b> / {{ photos.length }}</span>
    </div>

    <div class="ed-stage">
      <div class="ed-body" :inert="exporting">
        <!-- 左栏：选片（工具条 + 自适应网格，滚动收敛在栏内） -->
        <div class="ed-pane ed-pane--gallery">
          <div class="ed-gallery-bar">
            <button class="ed-mini-btn" @click="$emit('toggle-select-all')" :disabled="exporting">
              {{ allPhotosSelected ? '取消全选' : '全选' }}
            </button>
          </div>
          <!-- 选片网格：虚拟滚动（万张相册打开面板也不铺满 DOM）。
               容器与主网格同款行窗口模型：只渲染可视区 + 缓冲行。 -->
          <VirtualCardGrid
            class="ed-photo-grid"
            :items="photos"
            :item-height="92"
            :min-column-width="92"
            :gap="8"
            :buffer-rows="3"
            :item-key="photoIdKey"
          >
            <template #default="{ item: ph }">
              <div
                class="ed-photo-item"
                :class="{ selected: selectedIds.has(ph.id) }"
                role="button"
                tabindex="0"
                :aria-pressed="selectedIds.has(ph.id)"
                :aria-label="ph.name || '照片'"
                @click="$emit('toggle-photo', ph.id)"
                @keydown.enter.prevent="$emit('toggle-photo', ph.id)"
                @keydown.space.prevent="$emit('toggle-photo', ph.id)"
                v-tip="`${ph.name}，${ph.size}`"
              >
                <div class="ed-photo-thumb" :style="{ backgroundImage: ph.thumb }"></div>
                <span v-if="ph.animated" class="photo-anim-badge ed-anim-badge">动图</span>
                <span class="ed-photo-name">{{ ph.name }}</span>
              </div>
            </template>
          </VirtualCardGrid>
        </div>

        <!-- 右栏：配置（格式 / 令牌 / 保存位置） -->
        <div class="ed-pane ed-pane--config">
          <div class="ed-group">
            <span class="kv-section-label">格式</span>
            <div class="ed-seg">
              <label class="ed-seg-item" :class="{ active: format === 'single' }">
                <input type="radio" :checked="format === 'single'" value="single" :disabled="exporting" @change="$emit('update:format', 'single')" />
                <span>单文件</span>
              </label>
              <label class="ed-seg-item" :class="{ active: format === 'multiple' }">
                <input type="radio" :checked="format === 'multiple'" value="multiple" :disabled="exporting" @change="$emit('update:format', 'multiple')" />
                <span>多文件</span>
              </label>
              <label v-if="nativeExportAvailable" class="ed-seg-item" :class="{ active: format === 'original' }">
                <input type="radio" :checked="format === 'original'" value="original" :disabled="exporting" @change="$emit('update:format', 'original')" />
                <span>原图</span>
              </label>
            </div>
            <p class="kv-hint">{{ format === 'single' ? '全部项目打包为一个 .venc 文件' : format === 'multiple' ? '每个项目导出为独立 .venc 文件' : '导出解密后的原文件' }}</p>
          </div>

          <!-- 令牌（原图明文导出不需要） -->
          <div v-if="format !== 'original'" class="ed-group">
            <span class="kv-section-label">令牌</span>
            <div class="ed-token-display">
              <input
                class="ed-token-code"
                v-model="tokenModel"
                :disabled="exporting"
                spellcheck="false"
                autocomplete="off"
                aria-label="导出令牌（可编辑自定义）"
                v-tip="'可直接编辑为自定义令牌'"
              />
              <div class="ed-token-actions">
                <button class="ed-token-btn ed-token-btn--spin" @click="$emit('regenerate-token')" :disabled="exporting" v-tip="'重新生成'">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
                </button>
                <button class="ed-token-btn" :class="{ 'is-copied': tokenCopied }" @click="$emit('copy-token')" v-tip="'复制'">
                  <svg v-if="tokenCopied" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                  <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
              </div>
            </div>
            <p class="kv-hint">256-bit · 无此令牌无法解密导出文件</p>
          </div>

          <div class="ed-group">
            <span class="kv-section-label">保存到</span>
            <button class="ed-path" type="button" @click="$emit('choose-path')" :disabled="exporting">
              <span class="ed-path-text">{{ path }}</span>
              <svg class="ed-path-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
            </button>
          </div>
        </div>
      </div>

      <!-- 导出进度：复用导入照片同一进度浮层（QuantumProgressFlow + ProgressStatusLine），
           以工作区为锚点居中呈现；只覆盖选片/配置区，标题与动作区保持可见 -->
      <ImportProgressOverlay
        :visible="exporting"
        :percent="progress"
        :status-label="status || '正在导出'"
        :status-current="current"
        :status-total="total"
        :compact="false"
        :show-meta="false"
      />
    </div>

    <div class="kv-actions ed-actions">
      <span class="kv-summary">
        <template v-if="!exporting">
          <template v-if="!path">尚未选择保存位置</template>
          <template v-else>{{ selectedIds.size }} 张 · {{ format === 'single' ? '单文件' : format === 'multiple' ? '多文件' : '原图' }} · {{ format === 'original' ? '明文' : 'AES-256' }}</template>
        </template>
      </span>
      <button class="btn btn-neutral btn-compact" @click="$emit('close')" :disabled="exporting">取消</button>
      <button
        class="btn btn-primary btn-compact"
        @click="$emit('export')"
        :disabled="exporting || selectedIds.size === 0 || !path"
      >
        {{ exporting ? '导出中…' : '开始导出' }}
      </button>
    </div>
  </CosmicOverlay>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent } from "vue";
import VirtualCardGrid from "../../common/verthys-ui/VirtualCardGrid.vue";
import type { ExportFormat, PhotoEntry } from "../../../composables/photo-album/types";

// 大型弹窗组件级懒加载（遵循项目硬约束：大型弹窗使用 defineAsyncComponent）
const CosmicOverlay = defineAsyncComponent(() => import("../../common/cosmic/CosmicOverlay.vue"));
// 导出进度复用统一进度浮层（内部复用 QuantumProgressFlow + ProgressStatusLine）
const ImportProgressOverlay = defineAsyncComponent(() => import("../../common/cosmic/ImportProgressOverlay.vue"));

const props = defineProps<{
  show: boolean;
  photos: readonly PhotoEntry[];
  selectedIds: ReadonlySet<number>;
  token: string;
  format: ExportFormat;
  path: string;
  exporting: boolean;
  progress: number;
  status: string;
  current: number;
  total: number;
  tokenCopied: boolean;
  nativeExportAvailable: boolean;
  allPhotosSelected: boolean;
}>();

const emit = defineEmits<{
  (e: "close"): void;
  (e: "toggle-select-all"): void;
  (e: "toggle-photo", id: number): void;
  (e: "regenerate-token"): void;
  (e: "copy-token"): void;
  (e: "choose-path"): void;
  (e: "update:token", value: string): void;
  (e: "update:format", value: ExportFormat): void;
  (e: "export"): void;
}>();

/** 选片虚拟网格的稳定键（照片内存 id 会话内唯一，禁止退回 index 键） */
const photoIdKey = (ph: PhotoEntry): number => ph.id;

/** 令牌输入走可写计算：保留 v-model 的输入法合成与会话内受控更新语义 */
const tokenModel = computed({
  get: () => props.token,
  set: (value: string) => emit("update:token", value),
});
</script>

<style scoped>
/* ===== 导出对话框：两栏工作台（外壳、标题与动作区由全局弹窗承担） ===== */
.ed-head { display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 14px; }
.ed-head .kv-title { margin-bottom: 0; }
.ed-count { flex-shrink: 0; font-size: 11px; color: var(--text-muted); font-family: var(--font-mono); letter-spacing: 0.5px; }
.ed-count b { color: var(--accent); font-weight: 600; font-size: 13px; }

/* 主体：工作区外壳（进度浮层的定位锚点）/ 左选片（弹性）/ 右配置（固定栏 + 细分隔线）；
   固定工作区高度，滚动收敛在栏内 */
.ed-stage { position: relative; }
.ed-body { height: min(520px, 56vh); min-height: 0; display: grid; grid-template-columns: minmax(0, 1fr) 286px; grid-template-rows: minmax(0, 1fr); }
.ed-pane { min-height: 0; }
.ed-pane--gallery { display: flex; flex-direction: column; padding-right: 18px; }
.ed-pane--config { display: flex; flex-direction: column; gap: 20px; padding: 2px 2px 10px 20px; border-left: 1px solid rgba(205, 224, 244, 0.07); overflow-y: auto; }

/* 选片工具条：单键全选切换，贴右对齐 */
.ed-gallery-bar { display: flex; justify-content: flex-end; gap: 8px; padding-bottom: 10px; flex-shrink: 0; }
/* 选片全选开关：默认即保持可读对比（次级文字 + 清晰描边），悬浮再提亮为强调色 */
.ed-mini-btn { display: flex; align-items: center; gap: 3px; padding: 4px 10px; font-size: 10px; border: 1px solid rgba(205, 224, 244, 0.18); border-radius: 6px; background: transparent; color: var(--text-secondary); cursor: pointer; transition: color 0.2s var(--ease), border-color 0.2s var(--ease), background 0.2s var(--ease); font-family: var(--font); white-space: nowrap; }
.ed-mini-btn:hover:not(:disabled) { color: var(--accent); border-color: rgba(var(--accent-rgb), 0.3); background: rgba(var(--accent-rgb), 0.06); }
.ed-mini-btn:disabled { opacity: 0.4; cursor: not-allowed; }

/* 选片网格：虚拟滚动容器（行窗口模型，与主网格同源）。
   flex-basis 归零保证高度由 flex 布局决定，滚动收敛在左栏内部。 */
.ed-pane--gallery .ed-photo-grid { flex: 1 1 0; min-height: 0; padding: 1px 0 14px 0; }
.ed-photo-item { position: relative; width: 100%; height: 100%; border-radius: var(--radius-sm); overflow: hidden; cursor: pointer; background: rgba(0,0,0,0.35); isolation: isolate; }
/* 悬浮 / 键盘焦点 / 选中描边统一由内容之上的独立覆盖层绘制：
   缩略图与底部文件名层不会再盖住描边；覆盖层不接收指针事件 */
.ed-photo-item::after {
  content: ''; position: absolute; inset: 0; z-index: 6;
  border-radius: inherit; pointer-events: none;
  box-shadow: inset 0 0 0 1px transparent;
  transition: box-shadow 0.18s var(--ease);
}
.ed-photo-item:hover::after { box-shadow: inset 0 0 0 1px rgba(var(--accent-rgb), 0.3); }
.ed-photo-item:focus-visible::after { box-shadow: inset 0 0 0 2px var(--accent); }
/* 选中描边内收 2px（覆盖层在圆角内绘制），完全落在卡片盒内 */
.ed-photo-item.selected::after { box-shadow: inset 0 0 0 2px var(--accent); }
.ed-photo-thumb { position: absolute; inset: 0 0 18px 0; background-size: cover; background-position: center; }
.ed-photo-name { position: absolute; left: 0; right: 0; bottom: 0; height: 18px; line-height: 18px; padding: 0 6px; font-size: 9px; color: var(--text-secondary); background: rgba(0,0,0,0.55); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* 配置组：微标签 + 延伸细线（kv-section-label 统一承担） */
.ed-group { display: flex; flex-direction: column; gap: 9px; }

/* 格式分段控件：与令牌 / 保存位置行同宽同高（40px 整行） */
.ed-seg { display: grid; grid-auto-flow: column; grid-auto-columns: 1fr; gap: 2px; height: 40px; padding: 2px; background: linear-gradient(180deg, rgba(2, 5, 10, 0.34), rgba(2, 5, 10, 0.18)); border-radius: 8px; box-shadow: inset 0 1px 0 rgba(var(--black-rgb), 0.5), inset 0 -1px 0 rgba(205, 224, 244, 0.055); }
.ed-seg-item { position: relative; display: grid; place-items: center; border-radius: 6px; font-size: 11px; color: var(--text-muted); cursor: pointer; transition: color 0.18s var(--ease), background 0.18s var(--ease), box-shadow 0.18s var(--ease); }
.ed-seg-item input { position: absolute; opacity: 0; pointer-events: none; }
.ed-seg-item:hover { color: var(--text-secondary); }
.ed-seg-item.active { color: var(--accent); background: rgba(var(--accent-rgb), 0.1); box-shadow: inset 0 0 0 1px rgba(var(--accent-rgb), 0.28); }
/* 键盘聚焦反馈：input 视觉隐藏后仍需可见的焦点指示 */
.ed-seg-item:has(input:focus-visible) { box-shadow: inset 0 0 0 1px rgba(var(--accent-rgb), 0.55); color: var(--text-secondary); }
.ed-seg-item:has(input:disabled) { opacity: 0.45; cursor: not-allowed; }

/* 令牌：与「保存到」行同宽同高（40px 整行）的文本框 + 操作钮（复制态转对勾） */
.ed-token-display { display: flex; align-items: center; gap: 10px; height: 40px; padding: 0 12px; background: linear-gradient(180deg, rgba(2, 5, 10, 0.34), rgba(2, 5, 10, 0.18)); border-radius: 8px; box-shadow: inset 0 1px 0 rgba(var(--black-rgb), 0.5), inset 0 -1px 0 rgba(205, 224, 244, 0.055); }
/* 令牌输入：单行（超长省略）+ 可直接编辑为自定义令牌 */
.ed-token-code { flex: 1; min-width: 0; background: transparent; border: none; outline: none; padding: 0; font-family: var(--font-mono); font-size: 11px; color: var(--accent); letter-spacing: 0.8px; text-overflow: ellipsis; cursor: text; transition: color 0.2s var(--ease); }
.ed-token-code::selection { background: rgba(var(--accent-rgb), 0.3); }
.ed-token-code:hover:not(:disabled), .ed-token-code:focus { color: #00ffaa; }
.ed-token-code:disabled { color: var(--text-muted); cursor: not-allowed; }
.ed-token-actions { display: flex; gap: 6px; flex-shrink: 0; }
.ed-token-btn { display: flex; align-items: center; justify-content: center; width: 26px; height: 26px; padding: 0; border: 1px solid rgba(205, 224, 244, 0.10); border-radius: 6px; background: transparent; color: var(--text-muted); cursor: pointer; transition: color 0.2s var(--ease), border-color 0.2s var(--ease), background 0.2s var(--ease); }
.ed-token-btn svg { width: 12px; height: 12px; transition: transform 0.4s var(--ease); }
.ed-token-btn:hover:not(:disabled) { color: var(--accent); border-color: rgba(var(--accent-rgb), 0.3); background: rgba(var(--accent-rgb), 0.06); }
.ed-token-btn:disabled { opacity: 0.4; cursor: not-allowed; }
.ed-token-btn--spin:hover:not(:disabled) svg { transform: rotate(180deg); }
.ed-token-btn.is-copied { color: #00ffaa; border-color: rgba(0,255,170,0.4); background: rgba(0,255,170,0.08); }

/* 保存位置：整行可选（未选择时为空文本框，仅保留文件夹图标作选择入口） */
.ed-path { display: flex; align-items: center; gap: 10px; width: 100%; height: 40px; padding: 0 12px; border: 1px solid rgba(205, 224, 244, 0.10); border-radius: 8px; background: rgba(2, 5, 10, 0.24); cursor: pointer; transition: border-color 0.2s var(--ease), background 0.2s var(--ease); text-align: left; }
.ed-path:hover:not(:disabled) { border-color: rgba(var(--accent-rgb), 0.35); background: rgba(var(--accent-rgb), 0.04); }
.ed-path:disabled { opacity: 0.45; cursor: not-allowed; }
.ed-path-text { flex: 1; min-width: 0; font-family: var(--font-mono); font-size: 11px; color: var(--text-secondary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ed-path-icon { width: 14px; height: 14px; color: var(--text-muted); flex-shrink: 0; transition: color 0.2s var(--ease); }
.ed-path:hover:not(:disabled) .ed-path-icon { color: var(--accent); }

/* 动作区：摘要贴左、按钮贴右（几何由 kv-actions 统一） */
.ed-actions { margin-top: 0; padding-top: 12px; }

/* 窄窗兜底：单列堆叠（配置栏移至网格下方） */
@media (max-width: 760px) {
  .ed-body { height: min(560px, 66vh); grid-template-columns: minmax(0, 1fr); grid-template-rows: minmax(0, 1fr) auto; }
  .ed-pane--config { border-left: none; border-top: 1px solid rgba(205, 224, 244, 0.07); padding: 14px 2px 6px; }
}

/* 动图角标（与主网格同族几何；选片格内缩小内边距与字号） */
.photo-anim-badge {
  position: absolute; top: 8px; right: 8px; z-index: 5;
  padding: 1px 5px; border: 1px solid rgba(var(--accent-rgb), 0.28);
  border-radius: 4px; background: rgba(0, 0, 0, 0.55);
  color: var(--accent); font-family: var(--font); font-size: 9px;
  line-height: 1.4; letter-spacing: 0.5px; pointer-events: none;
}
.ed-anim-badge { top: 5px; right: 5px; padding: 0 4px; font-size: 8px; }
</style>
