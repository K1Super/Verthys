<!--
  PhotoRepairDialog.vue — 拾光损坏清理对话框

  单一职责：渲染扫描阶段、读数与删除确认动作，上抛用户动作。
  不负责：扫描、损坏判定与删除执行。
-->
<template>
  <!-- 损坏清理对话框：扫描 → 结果 → 二次确认 → 删除（不可逆） -->
  <CosmicOverlay :show="show" width="520px" aria-labelledby="pa-repair-title" @close="$emit('close')">
    <div class="kv-title" id="pa-repair-title">清理无法解密的照片</div>
    <div class="kv-desc">
      扫描会逐条校验照片元数据；只有内容层认证失败的记录才会被判定为损坏。
      模块密钥未解锁、读取超时等无法判定的记录不会计入，也不会被删除。
    </div>

    <div class="repair-state" role="status" aria-live="polite">
      <template v-if="stage === 'scanning'">正在扫描照片记录…</template>
      <template v-else-if="stage === 'cleaning'">正在删除损坏记录…</template>
      <template v-else-if="stage === 'scanned'">
        <p>
          共检查 <b>{{ checked }}</b> 张照片，发现
          <b>{{ damagedCount }}</b> 条无法解密的记录。
        </p>
        <p v-if="inconclusive > 0" class="kv-note">
          另有 {{ inconclusive }} 条暂时无法判定，已跳过（不会删除）。
        </p>
        <p v-if="damagedCount > 0" class="kv-error">
          删除不可恢复：这些记录的密文只能用已随旧库删除的旧模块密钥解开。
        </p>
        <p v-else class="kv-note">未发现确定损坏的记录。</p>
      </template>
    </div>

    <div class="kv-actions">
      <button
        class="btn btn-neutral btn-compact"
        :disabled="stage === 'scanning' || stage === 'cleaning'"
        @click="$emit('rerun')"
      >
        重新扫描
      </button>
      <button
        class="btn btn-neutral btn-compact"
        :disabled="stage === 'scanning' || stage === 'cleaning'"
        @click="$emit('close')"
      >
        关闭
      </button>
      <template v-if="confirming">
        <button class="btn btn-neutral btn-compact" @click="$emit('cancel-confirm')">取消</button>
        <button
          class="btn btn-destructive btn-compact"
          :disabled="stage !== 'scanned'"
          @click="$emit('cleanup')"
        >
          确认永久删除 {{ damagedCount }} 条
        </button>
      </template>
      <button
        v-else
        class="btn btn-destructive btn-compact"
        :disabled="stage !== 'scanned' || damagedCount === 0"
        @click="$emit('request-cleanup')"
      >
        删除损坏记录{{ damagedCount > 0 ? ` (${damagedCount})` : '' }}
      </button>
    </div>
  </CosmicOverlay>
</template>

<script setup lang="ts">
import { defineAsyncComponent } from "vue";
import type { RepairStage } from "../../../composables/photo-album/usePhotoRepair";

const CosmicOverlay = defineAsyncComponent(() => import("../../common/cosmic/CosmicOverlay.vue"));

defineProps<{
  show: boolean;
  stage: RepairStage;
  confirming: boolean;
  checked: number;
  damagedCount: number;
  inconclusive: number;
}>();

defineEmits<{
  (e: "close"): void;
  (e: "rerun"): void;
  (e: "request-cleanup"): void;
  (e: "cancel-confirm"): void;
  (e: "cleanup"): void;
}>();
</script>

<style scoped>
/* ===== 损坏清理对话框（外壳与标题/动作区复用全局弹窗，仅保留清理读数） ===== */
.repair-state { margin: 14px 0 0; font-size: 13px; line-height: 1.7; color: var(--text-primary); }
.repair-state p { margin: 4px 0; }
</style>
