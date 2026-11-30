<!--
  PhotoCategoryManagerDialog.vue — 分类管理

  形态：复用 CosmicOverlay 与 kv-* 词汇；顶部空白输入 + 添加入口，
        下方为可内联重命名的分类清单。
  约束：
    - 无占位文案、无说明性段落、无“未分类”行；
    - 名称校验复用分类模型（单一规则源），错误以红字直陈；
    - 删除由入口文件拉起 ConfirmDelete 二次确认，本组件只发出请求。
-->
<template>
  <CosmicOverlay
    :show="show"
    width="460px"
    aria-labelledby="pcm-title"
    initial-focus=".cat-create-input"
    scrollbar-hidden
    @close="$emit('close')"
  >
    <div class="kv-title" id="pcm-title">分类管理</div>

    <div class="create-row">
      <input
        v-model="newName"
        class="cat-input cat-create-input"
        type="text"
        autocomplete="off"
        spellcheck="false"
        aria-label="分类名称"
        :disabled="disabled"
        @input="localError = ''"
        @keydown.enter.prevent="submitCreate"
      />
      <button
        class="btn btn-primary btn-compact"
        type="button"
        :disabled="disabled || newName.trim().length === 0"
        @click="submitCreate"
      >添加</button>
    </div>

    <p v-if="localError" class="cat-error" role="alert">{{ localError }}</p>

    <div v-if="categories.length > 0" class="cat-list">
      <div v-for="item in categories" :key="item.id" class="cat-row">
        <input
          v-model="drafts[item.id]"
          class="cat-input cat-name-input"
          type="text"
          autocomplete="off"
          spellcheck="false"
          aria-label="分类名称"
          :disabled="disabled"
          @input="localError = ''"
          @blur="commitRename(item)"
          @keydown="onRenameKeydown($event, item)"
        />
        <span class="cat-row-count">{{ formatCount(countOf(item.id)) }}</span>
        <ActionButton
          class="cat-del"
          variant="destructive"
          :disabled="disabled"
          :aria-label="`删除分类 ${item.name}`"
          v-tip="'删除'"
          @click="$emit('delete', item.id)"
        >
          <template #icon>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
              <polyline points="3 6 5 6 21 6" />
              <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
            </svg>
          </template>
        </ActionButton>
      </div>
    </div>
    <div v-else class="cat-empty">暂无分类</div>

    <div class="kv-actions">
      <button class="btn btn-neutral btn-compact" type="button" @click="$emit('close')">关闭</button>
    </div>
  </CosmicOverlay>
</template>

<script setup lang="ts">
import { ref, watch } from "vue";
import CosmicOverlay from "../../common/cosmic/CosmicOverlay.vue";
import ActionButton from "../../common/verthys-ui/ActionButton.vue";
import {
  validatePhotoCategoryName,
  type PhotoCategory,
} from "../../../lib/photo/photo_category_model";

const props = withDefaults(defineProps<{
  show: boolean;
  categories: readonly PhotoCategory[];
  counts: ReadonlyMap<string, number>;
  disabled?: boolean;
}>(), {
  disabled: false,
});

const emit = defineEmits<{
  (e: "create", name: string): void;
  (e: "rename", categoryId: string, name: string): void;
  (e: "delete", categoryId: string): void;
  (e: "close"): void;
}>();

const countFormatter = new Intl.NumberFormat("zh-CN");
const formatCount = (value: number): string => countFormatter.format(Math.max(0, value));

const newName = ref("");
const localError = ref("");
/** 行内草稿：分类名编辑中的本地值（父级回滚/更新时同步覆盖） */
const drafts = ref<Record<string, string>>({});

watch(
  () => props.categories,
  (items) => {
    const next: Record<string, string> = {};
    for (const item of items) next[item.id] = item.name;
    drafts.value = next;
  },
  { immediate: true },
);

const countOf = (categoryId: string): number => props.counts.get(categoryId) ?? 0;

/** 新建分类：本地校验通过后只发出名称，空值/重复/超长在弹窗内直陈 */
const submitCreate = (): void => {
  if (props.disabled) return;
  const validation = validatePhotoCategoryName(newName.value, props.categories);
  if (!validation.ok) {
    localError.value = validation.reason;
    return;
  }
  localError.value = "";
  emit("create", validation.name);
  newName.value = "";
};

/** 重命名提交：失焦/回车触发；非法输入保留原文并红字提示，父级数据不变 */
const commitRename = (item: PhotoCategory): void => {
  if (props.disabled) return;
  const raw = drafts.value[item.id] ?? item.name;
  if (raw === item.name) return;
  const validation = validatePhotoCategoryName(
    raw,
    props.categories.filter((category) => category.id !== item.id),
  );
  if (!validation.ok) {
    localError.value = `${item.name}：${validation.reason}`;
    return;
  }
  localError.value = "";
  if (validation.name !== item.name) {
    emit("rename", item.id, validation.name);
  }
};

const onRenameKeydown = (event: KeyboardEvent, item: PhotoCategory): void => {
  if (event.key === "Enter") {
    // 只触发失焦，由 blur 统一提交，避免回车 + 失焦重复保存
    event.preventDefault();
    (event.target as HTMLElement).blur();
    return;
  }
  if (event.key === "Escape") {
    event.preventDefault();
    drafts.value[item.id] = item.name;
    localError.value = "";
    (event.target as HTMLElement).blur();
  }
};
</script>

<style scoped>
.create-row {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-top: 14px;
}

/* 输入面：无框、仅底部细线；悬浮/聚焦才显影，保持管理列表的克制观感 */
.cat-input {
  flex: 1;
  min-width: 0;
  padding: 5px 0;
  border: 0;
  border-bottom: 1px solid transparent;
  background: transparent;
  color: var(--text-primary);
  font-family: var(--font);
  font-size: 12px;
  letter-spacing: 0.3px;
  outline: none;
  transition: border-color var(--dur-fast) var(--ease);
}
.cat-input:hover:not(:disabled) { border-bottom-color: var(--border-glass); }
.cat-input:focus { border-bottom-color: rgba(var(--accent-rgb), 0.42); }
.cat-input:disabled { color: var(--text-muted); cursor: not-allowed; }

.cat-error {
  margin: 8px 0 0;
  color: var(--danger);
  font-family: var(--font);
  font-size: 11px;
  letter-spacing: 0.3px;
}

.cat-list {
  margin-top: 14px;
  max-height: 320px;
  overflow-y: auto;
  scrollbar-width: none;
}
.cat-list::-webkit-scrollbar { display: none; width: 0; height: 0; }

.cat-row {
  display: flex;
  align-items: center;
  gap: 10px;
  height: 34px;
}

.cat-name-input { flex: 1 1 auto; }

.cat-row-count {
  flex: none;
  min-width: 42px;
  text-align: right;
  color: var(--text-muted);
  font-family: var(--font);
  font-size: 10px;
  font-variant-numeric: tabular-nums;
  letter-spacing: 0.3px;
}

/* 删除键：几何、皮肤与三态全部由共享 ActionButton / 星野键族承担，本节只保留行内收缩 */
.cat-del { flex: none; }

.cat-empty {
  margin-top: 14px;
  color: var(--text-muted);
  font-family: var(--font);
  font-size: 11px;
  letter-spacing: 0.5px;
}
</style>
