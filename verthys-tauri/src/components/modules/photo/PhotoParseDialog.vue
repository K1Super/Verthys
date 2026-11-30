<!--
  PhotoParseDialog.vue — 拾光解析/还原面板

  单一职责：渲染 .venc 文件选择、令牌输入、解析结果预览与进度浮层，上抛用户动作。
  不负责：文件读取、解密、还原执行与分类合并。
-->
<template>
  <!-- 解析对话框（复用子密钥验证窗口 CosmicOverlay + kv-* 样式） -->
  <!-- 进度态统一复用导入/导出进度浮层；底层保留当前表单或解析结果并置为 inert，
       使读取、解密、导入三个阶段与照片导入/导出保持同一排版与实现 -->
  <CosmicOverlay :show="show" width="420px" @close="$emit('close')">
    <div class="kv-title">解析加密文件</div>
    <div class="kv-desc">选择 .venc 文件并输入加密令牌以还原照片</div>
    <div class="parse-stage">
      <div class="parse-base" :inert="progressVisible">
        <!-- 解析结果区（有结果且非读取/解析中）→ 预览 + 导入按钮 -->
        <div v-if="parsedPhotos.length > 0 && !fileLoading && !parsing" class="parse-result">
          <div class="parse-result-title">已解析 {{ parsedPhotos.length }} 个项目</div>
          <div class="parse-preview-grid">
            <div v-for="(ph, i) in parsedPhotos" :key="i" class="parse-preview-item">
              <div class="parse-preview-thumb" :style="{ backgroundImage: ph.thumb }">
                <span v-if="ph.mediaKind === 'video'" class="parse-preview-duration">
                  {{ formatDuration(ph.durationMs || 0) }}
                </span>
              </div>
              <span class="parse-preview-name">{{ ph.name }}</span>
            </div>
          </div>
          <div class="kv-actions">
            <button class="btn btn-primary btn-compact" @click="$emit('import-parsed')">导入到拾光</button>
          </div>
        </div>
        <!-- 初始态：文件选择行 + 令牌输入框 + 开始解析按钮 -->
        <template v-else>
          <div class="parse-file-row">
            <input class="kv-input parse-file-input" :value="fileName" readonly placeholder="请选择 .venc 文件" />
            <button class="parse-browse-btn" @click="$emit('choose-file')" v-tip="'打开文件'" aria-label="打开文件">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="m6 14 1.45-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.55 6a2 2 0 0 1-1.94 1.5H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.93a2 2 0 0 1 1.66.9l.82 1.2a2 2 0 0 0 1.66.9H18a2 2 0 0 1 2 2v2"/></svg>
            </button>
          </div>
          <div style="height: 12px;"></div>
          <input class="kv-input parse-token-input" v-model="tokenModel" autocomplete="off" spellcheck="false" placeholder="请输入密钥" />
          <div class="kv-actions">
            <button class="btn btn-primary btn-compact" @click="$emit('parse')" :disabled="!fileReady || !token">
              开始解析
            </button>
          </div>
        </template>
      </div>

      <ImportProgressOverlay
        :visible="progressVisible"
        :percent="progress.percent"
        :status-label="progress.label"
        :status-current="progress.current"
        :status-total="progress.total"
        :compact="false"
        :show-meta="false"
      />
    </div>
  </CosmicOverlay>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent } from "vue";
import type { ParsedPhotoPreview } from "../../../composables/photo-album/types";
import { formatDuration } from "../../../composables/photo-album/utils";

const CosmicOverlay = defineAsyncComponent(() => import("../../common/cosmic/CosmicOverlay.vue"));
const ImportProgressOverlay = defineAsyncComponent(() => import("../../common/cosmic/ImportProgressOverlay.vue"));

const props = defineProps<{
  show: boolean;
  parsedPhotos: readonly ParsedPhotoPreview[];
  fileName: string;
  /** 解析输入是否就绪（桌面端要求路径，浏览器端要求文件数据） */
  fileReady: boolean;
  token: string;
  fileLoading: boolean;
  parsing: boolean;
  progressVisible: boolean;
  progress: { percent: number; label: string; current: number; total: number };
}>();

const emit = defineEmits<{
  (e: "close"): void;
  (e: "choose-file"): void;
  (e: "parse"): void;
  (e: "import-parsed"): void;
  (e: "update:token", value: string): void;
}>();

/** 令牌输入走可写计算：保留 v-model 的输入法合成与会话内受控更新语义 */
const tokenModel = computed({
  get: () => props.token,
  set: (value: string) => emit("update:token", value),
});
</script>

<style scoped>
/* ===== 解析对话框（外壳复用 CosmicOverlay + kv-* 全局样式，仅保留解析特有元素） ===== */
/* 进度浮层锚点：读取/解密/导入期保持底层表单或结果可见并置为 inert */
.parse-stage { position: relative; display: flow-root; }
.parse-file-row { position: relative; display: flex; align-items: center; }
.parse-file-input { --kv-input-pad-right: 42px; flex: 1; }
/* 打开文件图标端子：内嵌文件框右侧，无独立底板；悬浮只提亮图标 */
.parse-browse-btn {
  position: absolute; right: 5px; top: 50%;
  width: 26px; height: 26px; transform: translateY(-50%);
  display: flex; align-items: center; justify-content: center;
  padding: 0; border: 0; background: transparent;
  color: var(--text-muted); cursor: pointer;
  transition: color var(--dur-fast) var(--ease);
}
.parse-browse-btn:hover { background: transparent; border-color: transparent; color: var(--accent); }
.parse-browse-btn:focus-visible { outline: 1px solid var(--border-hover); outline-offset: 1px; }
.parse-browse-btn svg { width: 14px; height: 14px; }
/* 密钥输入沿用全局字体（与全局输入一致，不再使用等宽体） */
.parse-token-input { width: 100%; color: var(--accent); }
.parse-result { display: flex; flex-direction: column; gap: 12px; margin-top: 16px; }
.parse-result-title { font-size: 12px; color: var(--accent); }

.parse-preview-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(80px, 1fr)); gap: 8px; max-height: 200px; overflow-y: auto; }
.parse-preview-item { display: flex; flex-direction: column; gap: 4px; align-items: center; }
.parse-preview-thumb { position: relative; width: 70px; height: 70px; border-radius: 6px; background-size: cover; background-position: center; background-color: rgba(0,0,0,0.3); }
.parse-preview-duration { position: absolute; right: 4px; bottom: 4px; padding: 0 4px; border-radius: 3px; background: rgba(0,0,0,0.55); color: #fff; font-size: 9px; line-height: 14px; }
.parse-preview-name { font-size: 10px; color: var(--text-muted); text-align: center; word-break: break-all; }
</style>
