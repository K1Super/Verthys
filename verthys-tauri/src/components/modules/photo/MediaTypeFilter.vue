<!--
  MediaTypeFilter.vue — 拾光媒体类型筛选（全部 / 照片 / 视频）

  单一职责：渲染类型筛选并上抛选择；不管理列表、分类与视图索引。
  视觉：复用共享 ActionButton（星野键族），当前项主键、其余中性键。
-->
<template>
  <div class="media-filter" role="group" aria-label="媒体类型">
    <ActionButton
      v-for="item in ITEMS"
      :key="item.id"
      class="media-filter-item"
      :label="item.label"
      :show-plus="false"
      :primary="item.id === active"
      :aria-pressed="item.id === active"
      v-tip="item.label"
      @click="$emit('select', item.id)"
    />
  </div>
</template>

<script setup lang="ts">
import ActionButton from "../../common/verthys-ui/ActionButton.vue";
import type { MediaFilterKind } from "../../../composables/photo-album/types";

defineProps<{
  active: MediaFilterKind;
}>();

defineEmits<{
  (e: "select", kind: MediaFilterKind): void;
}>();

const ITEMS: ReadonlyArray<{ id: MediaFilterKind; label: string }> = [
  { id: "all", label: "全部" },
  { id: "image", label: "照片" },
  { id: "video", label: "视频" },
];
</script>

<style scoped>
.media-filter { display: flex; align-items: center; gap: 6px; flex: none; }
</style>
