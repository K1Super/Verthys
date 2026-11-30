<!--
  PhotoCategoryBar.vue — 顶部导航栏内联分类栏

  形态：导航带左侧起排的单行分类刻度；整个分类区（轨道 + “+ 分类”）由父级
        限制为导航栏内容宽度的一半。超出部分隐藏，鼠标滚轮在轨道上横向切出。
  视觉：分类项与新增入口全部复用共享 ActionButton 与星野键族——圆角、边框、
        三态与按压物理均来自项目按钮单源；当前项主键、其余中性键。
        滚动条完全隐藏。
  键盘：轨道内为 roving tabindex，左右方向键移动焦点，Home/End 到首尾；
        Tab 离开轨道后到达“+ 分类”。
-->
<template>
  <div class="cats" role="group" aria-label="照片分类">
    <div ref="trackRef" class="cats-track" @keydown="onTrackKeydown">
      <!-- 分类项：共享按钮组件承载圆角、边框、主/中性键皮与三态；
           本节只提供布局、计数排版与滚动位置管理 -->
      <ActionButton
        v-for="item in items"
        :key="item.id"
        :ref="(el) => setItemRef(item.id, el)"
        class="cat-item"
        :primary="item.id === activeId"
        :show-plus="false"
        :disabled="disabled"
        :aria-pressed="item.id === activeId"
        :tabindex="item.id === focusId ? 0 : -1"
        v-tip="item.label"
        @click="$emit('select', item.id)"
        @focus="focusId = item.id"
      >
        <span class="cat-content">
          <span class="cat-label">{{ item.label }}</span>
          <!-- 仅“全部/最近”展示照片数；自定义分类标签不显示计数 -->
          <span v-if="item.showCount !== false" class="cat-count">{{ formatCount(item.count) }}</span>
        </span>
      </ActionButton>

      <!-- 分类不可用：保留“全部”，分类区以红字直陈；可重试时整段可点击 -->
      <button
        v-if="errorText"
        type="button"
        class="cat-error"
        :disabled="!errorRetryable"
        @click="$emit('retry')"
      >{{ errorText }}</button>
    </div>

    <!-- 新增入口同样复用共享按钮（加号图标 + 文案） -->
    <ActionButton
      v-if="showAdd"
      class="cat-add"
      label="分类"
      aria-label="新建分类"
      v-tip="'新建分类'"
      :disabled="disabled || addDisabled"
      @click="$emit('add')"
    />
  </div>
</template>

<script setup lang="ts">
import {
  nextTick, onBeforeUnmount, onMounted, ref, watch,
  type ComponentPublicInstance,
} from "vue";
import ActionButton from "../../common/verthys-ui/ActionButton.vue";

/** 分类栏条目 */
interface PhotoCategoryBarItem {
  id: string;
  label: string;
  count: number;
  /** 是否在标签内显示照片数（缺省显示；自定义分类传 false） */
  showCount?: boolean;
}

const props = withDefaults(defineProps<{
  items: readonly PhotoCategoryBarItem[];
  activeId: string;
  disabled?: boolean;
  addDisabled?: boolean;
  showAdd?: boolean;
  /** 非空即进入错误态（轨道末尾显示红字） */
  errorText?: string;
  /** 错误是否可重试（版本不支持时为 false） */
  errorRetryable?: boolean;
}>(), {
  disabled: false,
  addDisabled: false,
  showAdd: true,
  errorText: "",
  errorRetryable: true,
});

defineEmits<{
  (e: "select", id: string): void;
  (e: "add"): void;
  (e: "retry"): void;
}>();

/** 数字千分位（分类计数为纯数字，不带单位） */
const countFormatter = new Intl.NumberFormat("zh-CN");
const formatCount = (value: number): string => countFormatter.format(Math.max(0, value));

const trackRef = ref<HTMLElement | null>(null);
const focusId = ref(props.activeId);

const itemRefs = new Map<string, HTMLElement>();
/** 组件 ref 取根元素（ActionButton 的根是原生 button） */
const setItemRef = (id: string, el: Element | ComponentPublicInstance | null): void => {
  const node = el instanceof HTMLElement
    ? el
    : el && (el as ComponentPublicInstance).$el instanceof HTMLElement
      ? (el as ComponentPublicInstance).$el as HTMLElement
      : null;
  if (node) itemRefs.set(id, node);
  else itemRefs.delete(id);
};

watch(() => props.activeId, (id) => {
  focusId.value = id;
  void nextTick(() => scrollItemIntoView(id));
});

let lastItemKey = "";
watch(() => props.items, (items) => {
  // 聚焦项被删除时回到当前激活项，保证轨道仍有唯一 Tab 入口
  if (!items.some((item) => item.id === focusId.value)) {
    focusId.value = props.activeId;
  }
  /* 仅在条目身份变化（新增/删除/改名）时把激活项滚入视野；
     计数变化不改变导航结构，不应打断用户正在查看的其它分类。 */
  const key = items.map((item) => item.id).join("|");
  if (key === lastItemKey) return;
  lastItemKey = key;
  void nextTick(() => scrollItemIntoView(props.activeId));
}, { deep: false });

/* 错误态出现在轨道末尾：自动滚到最右，保证红字状态可见 */
watch(() => props.errorText, (text) => {
  if (!text) return;
  void nextTick(() => {
    const track = trackRef.value;
    if (track) track.scrollLeft = track.scrollWidth;
  });
});

/** 将指定项以最小位移滚入轨道可视区（不改变页面滚动） */
const scrollItemIntoView = (id: string): void => {
  const track = trackRef.value;
  const item = itemRefs.get(id);
  if (!track || !item) return;
  const left = item.offsetLeft;
  const right = left + item.offsetWidth;
  if (left < track.scrollLeft) {
    track.scrollLeft = Math.max(0, left - 12);
  } else if (right > track.scrollLeft + track.clientWidth) {
    track.scrollLeft = right - track.clientWidth + 12;
  }
};

/**
 * 滚轮横向切出。
 *
 * 仅在轨道可滚动且移动方向未到边缘时阻止默认行为；到边缘放行，
 * 不吞掉事件。归一化行/页滚动单位，触摸板横向增量优先。
 */
const onWheel = (event: WheelEvent): void => {
  const track = trackRef.value;
  if (!track || track.scrollWidth <= track.clientWidth) return;
  const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? track.clientWidth : 1;
  const dominant = Math.abs(event.deltaX) > Math.abs(event.deltaY) ? event.deltaX : event.deltaY;
  if (dominant === 0) return;
  const max = track.scrollWidth - track.clientWidth;
  const next = Math.max(0, Math.min(max, track.scrollLeft + dominant * unit));
  if (next === track.scrollLeft) return;
  event.preventDefault();
  track.scrollLeft = next;
};

/** 轨道键盘导航（roving tabindex） */
const onTrackKeydown = (event: KeyboardEvent): void => {
  if (props.disabled || props.items.length === 0) return;
  const keys = ["ArrowLeft", "ArrowRight", "Home", "End"];
  if (!keys.includes(event.key)) return;

  const currentIndex = Math.max(0, props.items.findIndex((item) => item.id === focusId.value));
  let nextIndex = currentIndex;
  if (event.key === "ArrowLeft") nextIndex = (currentIndex - 1 + props.items.length) % props.items.length;
  else if (event.key === "ArrowRight") nextIndex = (currentIndex + 1) % props.items.length;
  else if (event.key === "Home") nextIndex = 0;
  else if (event.key === "End") nextIndex = props.items.length - 1;

  event.preventDefault();
  const next = props.items[nextIndex];
  if (!next) return;
  focusId.value = next.id;
  itemRefs.get(next.id)?.focus();
  scrollItemIntoView(next.id);
};

/* 滚轮监听必须非被动：Vue 模板的 @wheel.prevent 无法显式声明 passive */
let observedTrack: HTMLElement | null = null;
let resizeObserver: ResizeObserver | null = null;

onMounted(() => {
  observedTrack = trackRef.value;
  observedTrack?.addEventListener("wheel", onWheel, { passive: false });
  if (observedTrack && typeof ResizeObserver !== "undefined") {
    resizeObserver = new ResizeObserver(() => scrollItemIntoView(props.activeId));
    resizeObserver.observe(observedTrack);
  }
  void nextTick(() => scrollItemIntoView(props.activeId));
});

onBeforeUnmount(() => {
  observedTrack?.removeEventListener("wheel", onWheel);
  observedTrack = null;
  resizeObserver?.disconnect();
  resizeObserver = null;
  itemRefs.clear();
});
</script>

<style scoped>
/* 根容器：宽度由父级限制（导航栏内容宽度的 50%）；不允许撑破导航带 */
.cats { position: relative; z-index: 1; display: flex; align-items: center; gap: 8px; min-width: 0; height: 32px; }

/* 轨道：单行横向滚动，滚动条完全隐藏；overscroll 不向页面链式滚动 */
.cats-track {
  position: relative;
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1 1 auto;
  min-width: 0;
  height: 32px;
  overflow-x: auto;
  overflow-y: hidden;
  overscroll-behavior: contain;
  scrollbar-width: none;
  white-space: nowrap;
}
.cats-track::-webkit-scrollbar { display: none; width: 0; height: 0; }

/* 分类项：圆角、边框、主/中性键皮与三态全部来自共享 ActionButton /
   星野键族；本节只保留布局与计数排版，禁止重复声明键面视觉。 */
.cat-item { flex: none; }

.cat-content {
  display: inline-flex;
  align-items: baseline;
  gap: 5px;
  max-width: 100%;
}
.cat-label { max-width: 120px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
/* 计数跟随按钮前景色，仅降透明度：主键/中性键下都保持同一层级 */
.cat-count {
  color: inherit;
  opacity: 0.72;
  font-size: 10px;
  font-variant-numeric: tabular-nums;
  letter-spacing: 0.3px;
}

/* 错误态：红字直陈，不加底色/图标；可重试时整段可点击 */
.cat-error {
  flex: none;
  padding: 0;
  border: 0;
  background: none;
  color: var(--danger);
  font-family: var(--font);
  font-size: 11px;
  letter-spacing: 0.5px;
  line-height: 32px;
  cursor: pointer;
}
.cat-error:disabled { cursor: default; opacity: 0.75; }
.cat-error:focus-visible { outline: 1px solid var(--border-hover); outline-offset: -1px; border-radius: 2px; }

/* “+ 分类”：固定右端、不参与横向滚动；其余全部来自共享 ActionButton */
.cat-add { flex: none; }
</style>
