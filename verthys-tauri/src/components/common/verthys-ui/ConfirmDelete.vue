<!--
  ConfirmDelete.vue — 通用删除二次确认弹窗

  形态：复用全局弹窗外壳 CosmicOverlay 与 kv-* 内容词汇，不另建底板。
  焦点：初始焦点落在取消键 —— 误按回车不得执行删除。

  用法：
    <ConfirmDelete
      :show="showConfirm"
      title=""
      desc=""
      @confirm="doDelete"
      @cancel="showConfirm = false"
    />
-->
<template>
  <!-- 二级确认：必须高于拉起它的普通弹窗（9999）。弹窗可能异步挂载、
       其 Teleport 节点更晚落入 body，同层级下会反过来盖住本确认窗。 -->
  <CosmicOverlay
    :show="show"
    width="400px"
    role="alertdialog"
    initial-focus=".btn-neutral"
    :overlay-z="10000"
    aria-labelledby="cd-confirm-title"
    @close="onCancel"
  >
    <div class="kv-title" id="cd-confirm-title">{{ title }}</div>
    <div class="kv-desc">{{ desc }}</div>
    <div class="kv-actions">
      <button class="btn btn-neutral btn-compact" type="button" @click="onCancel">取消</button>
      <button class="btn btn-destructive btn-compact" type="button" @click="onConfirm">
        确认删除
      </button>
    </div>
  </CosmicOverlay>
</template>

<script setup lang="ts">
import CosmicOverlay from "../cosmic/CosmicOverlay.vue";

interface Props {
  show: boolean;
  title?: string;
  desc?: string;
}

withDefaults(defineProps<Props>(), {
  title: "确认删除",
  desc: "此操作不可撤销，删除后数据将永久丢失",
});

const emit = defineEmits<{
  confirm: [];
  cancel: [];
}>();

const onCancel = (): void => emit("cancel");
const onConfirm = (): void => emit("confirm");
</script>
