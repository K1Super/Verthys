<!--
  PhotoGrid.vue — 拾光主网格

  单一职责：渲染瀑布流滚动容器、虚拟滚动行窗口条目与卡片视觉，上抛滚动与卡片交互事件。
  不负责：列表装载、视图筛选、选中集合状态、解密、分类与删除决策。
-->
<template>
  <div
    class="masonry-scroll"
    :class="{ 'is-selecting': selectMode }"
    :ref="setRootEl"
    @scroll="$emit('scroll', $event)"
  >

    <!-- 虚拟滚动容器（相册列表强制采用虚拟滚动）：
         行窗口模型：滚动位置的唯一量化状态是行窗口，像素级移动不产生重建；
         渲染数组引用稳定（未变化的项复用对象），上万照片也只渲染数十 DOM 节点。
         容器高度 = 总行数 × 行高，撑开滚动条；每个 masonry-item 用 translate3d 精确定位。 -->
    <div v-if="viewCount > 0" class="masonry-cols" :style="{ height: totalHeight + 'px' }">
      <div
        v-for="(ph, vi) in visiblePhotos"
        :key="ph.id"
        class="masonry-item"
        :class="{ selected: selectMode && selectedIds.has(ph.id) }"
        :style="[ph._style, { '--reveal-delay': revealDelayOf(vi) + 'ms' }]"
        role="button"
        tabindex="0"
        :aria-label="cardAriaLabel(ph)"
        :aria-pressed="selectMode ? selectedIds.has(ph.id) : undefined"
        @mousemove="$emit('card-move', $event)"
        @mouseleave="$emit('card-leave', $event)"
        @pointerdown="$emit('photo-pointer-down', ph, $event)"
        @pointerenter="$emit('photo-pointer-enter', ph, $event)"
        @click="$emit('photo-click', ph, $event)"
        @contextmenu.prevent="$emit('photo-context-menu', $event, ph)"
        @keydown="$emit('photo-keydown', $event, ph)"
        @keydown.enter.prevent="$emit('photo-click', ph)"
        @keydown.space.prevent="$emit('photo-click', ph)"
      >
        <!-- 文字清晰度铁律：文字层（overlay）与图像层平级分离——
             图像层只保留静态滤镜，
             文字祖先链上无 filter / 3D 变换 / 缩放，恒走静态栅格化清晰路径。 -->
        <div class="photo-card glass reveal-item">
          <div class="photo-thumb" :style="{ backgroundImage: ph.thumb }"></div>
          <span v-if="ph.animated" class="photo-anim-badge">动图</span>
          <span v-if="durationLabel(ph)" class="photo-video-badge">{{ durationLabel(ph) }}</span>
          <div class="photo-overlay">
            <span class="photo-name">{{ ph.name }}</span>
            <span class="photo-size">{{ ph.size }}</span>
          </div>
          <div class="photo-shine"></div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import type { ComponentPublicInstance } from "vue";
import { revealDelayOf } from "../../../composables/ui/useModuleEntrance";
import type { PhotoEntry, VisiblePhoto } from "../../../composables/photo-album/types";
import { formatDuration } from "../../../composables/photo-album/utils";

const props = defineProps<{
  visiblePhotos: readonly VisiblePhoto[];
  totalHeight: number;
  viewCount: number;
  selectMode: boolean;
  selectedIds: ReadonlySet<number>;
  /** 根元素引用回传（虚拟滚动布局测量由数据层持有 scrollRef） */
  setScrollEl: (el: HTMLElement | null) => void;
}>();

defineEmits<{
  (e: "scroll", event: Event): void;
  (e: "card-move", event: MouseEvent): void;
  (e: "card-leave", event: MouseEvent): void;
  (e: "photo-pointer-down", ph: PhotoEntry, event: PointerEvent): void;
  (e: "photo-pointer-enter", ph: PhotoEntry, event: PointerEvent): void;
  (e: "photo-click", ph: PhotoEntry, event?: MouseEvent): void;
  (e: "photo-context-menu", event: MouseEvent, ph: PhotoEntry): void;
  (e: "photo-keydown", event: KeyboardEvent, ph: PhotoEntry): void;
}>();

/** 函数式 ref 只接受元素；组件实例与空值统一回传 null */
const setRootEl = (el: Element | ComponentPublicInstance | null): void => {
  props.setScrollEl(el instanceof HTMLElement ? el : null);
};

/** 视频时长角标（无有效时长时不渲染） */
const durationLabel = (ph: PhotoEntry): string =>
  ph.mediaKind === "video" ? formatDuration(ph.durationMs ?? 0) : "";

/** 卡片可访问名称：媒体类型与动图/时长附加语义 */
const cardAriaLabel = (ph: PhotoEntry): string => {
  const base = ph.name || (ph.mediaKind === "video" ? "视频" : "照片");
  if (ph.mediaKind === "video") {
    const duration = formatDuration(ph.durationMs ?? 0);
    return duration ? `${base}，视频，时长 ${duration}` : `${base}，视频`;
  }
  return ph.animated ? `${base}，动图` : base;
};
</script>

<style scoped>
/* Masonry 瀑布流 — 滚动容器与列布局分离 */
.masonry-scroll { flex: 1; overflow-y: auto; overflow-x: hidden; padding-right: 4px; min-height: 0; position: relative; scrollbar-width: thin; scrollbar-color: transparent transparent; }
.masonry-scroll:hover { scrollbar-color: rgba(var(--accent-rgb), 0.25) transparent; }
/* 滑动选择：禁止拖拽产生文本选区，并冻结 hover 位移，保证指针下的卡片不抖动 */
.masonry-scroll.is-selecting { user-select: none; -webkit-user-select: none; }
.masonry-scroll.is-selecting .masonry-item:hover .photo-card { transform: none; }

/* 照片主界面滚动条：默认隐藏，hover 时显示，比全局更宽更明显 */
.masonry-scroll::-webkit-scrollbar { width: 8px; }
.masonry-scroll::-webkit-scrollbar-track { background: transparent; }
.masonry-scroll::-webkit-scrollbar-thumb { background: transparent; border-radius: 4px; }
.masonry-scroll:hover::-webkit-scrollbar-thumb { background: rgba(var(--accent-rgb), 0.25); border-radius: 4px; }
.masonry-scroll:hover::-webkit-scrollbar-thumb:hover { background: rgba(var(--accent-rgb), 0.45); }
/* CSS Grid 行优先布局：照片按行从左至右排列，加载顺序自然正确 */
/* 虚拟滚动：绝对定位网格容器（行窗口模型，由 JS 精确计算每项 translate3d 定位）；
      列数/行高由 JS computeColumns + itemWidth 计算，响应式断点与原媒体查询一致 */
.masonry-cols { position: relative; width: 100%; }
/* 条目隔离为独立堆叠上下文：内部光影层（z 0）与卡片（z 1）的层级不外泄，
   跨条目遮挡由文档树序保证（后绘制者在上） */
.masonry-item { position: absolute; top: 0; left: 0; cursor: pointer; isolation: isolate; }
/* 键盘可达：条目不进入 tab 序列就无法在选择模式中操作；焦点框内嵌不改变布局。
   鼠标聚焦不保留系统默认白色焦点框（其下缘在照片底边处会被读作一条白线），
   键盘焦点仍由下方的 :focus-visible 青色描边承担 */
.masonry-item:focus:not(:focus-visible) { outline: none; }
.masonry-item:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; border-radius: var(--radius); }

/* hover 悬浮光影层（滚动性能约束的阴影落点）——
   不得让 box-shadow 参与过渡：大半径模糊阴影是重绘型属性，过渡期逐帧
   重绘卡片；滚动中卡片掠过指针时连续触发，是滚动掉帧主因之一。
   故用"固定阴影纹理 + opacity/transform 过渡"（两者均走合成器）：
   层仅在 hover 时可见（visibility 门控，非 hover 态不参与栅格化），
   translateY 与卡片抬升同步（形成悬浮阴影加深的观感）。 */
.masonry-item::before {
  content: ''; position: absolute; inset: 0; z-index: 0; border-radius: var(--radius);
  pointer-events: none; visibility: hidden; opacity: 0;
  box-shadow: 0 16px 40px rgba(0,0,0,0.5);
  transition: opacity 0.3s var(--ease), transform 0.3s var(--ease), visibility 0s linear 0.3s;
}
/* 进入时 visibility 立即生效；离开时延迟到淡出结束再隐藏（保持淡出过程可见） */
.masonry-item:hover::before {
  visibility: visible; opacity: 1; transform: translateY(-6px);
  transition: opacity 0.3s var(--ease), transform 0.3s var(--ease), visibility 0s;
}

/* 照片卡片 · 滚动性能第 2 铁律（禁止重绘型属性参与过渡）+ 文字清晰度铁律：
   - 卡片过渡只保留 transform（合成器路径）——整数像素平移（-6px 悬浮抬升，
     合成器做整数设备像素吸附），文字层（.photo-overlay）位于卡片层，保持清晰；
   - border-color / box-shadow 全状态恒定（下方钉死 .glass 的 hover 漂移），
     阴影加深改由 .masonry-item::before 光影层承担；hover 提亮改由 ::before
     提亮层承担（白色叠加，仅 opacity 过渡）；被替换的 box-shadow / filter
     过渡——两者都是重绘型属性，过渡期逐帧重绘，是滚动掉帧的主因；
   - 图像层 .photo-thumb 只保留静态降饱和滤镜，不做任何 transform
     （照片 3D 倾斜已按用户决策整体移除）；
   - contain: layout style 隔离内外布局/样式计算（不做 paint 裁剪：避开
     自身盒阴影绘制与裁剪实现的灰区）；isolation 使提亮层（z 2）< 文字遮罩
     （z 3）< 光晕（z 4）的层序封闭在卡内，不向相邻条目外泄；
   - 禁令：不得恢复 will-change: transform / transform-style: preserve-3d；
     不得把文字/浮层节点移回 .photo-thumb（filter 子树会禁用文字亚像素抗锯齿）。 */
.photo-card {
  position: relative; overflow: hidden; border-radius: var(--radius);
  z-index: 1;
  contain: layout style; isolation: isolate;
  transition: transform 0.3s var(--ease);
}
/* 钉死 .glass:hover 的边框/阴影漂移：卡片外观任何状态恒定，hover 不再触发
   边框与阴影的瞬时重绘（取值与 styles/components.css 的 .glass 基线一致，
   基线改动须同步此处） */
.photo-card.glass,
.photo-card.glass:hover {
  border-color: var(--border-glass);
  box-shadow: 0 8px 32px rgba(var(--black-rgb), 0.4), 0 0 1px rgba(var(--white-rgb), 0.05), inset 0 1px 0 rgba(var(--white-rgb), 0.04);
}
/* 悬浮命中锚在未变形的条目上（而非卡片自身）：
   卡片向上抬升 6px 会同步移动自身命中区，指针若正落在卡片底缘 6px 内，
   抬升即把命中区移出指针 → 悬浮态丢失 → 卡片落回 → 再次命中，形成高频
   自激抖动。条目盒不参与位移，命中区恒定，抬升不会反过来取消悬浮 */
.masonry-item:hover .photo-card { transform: translateY(-6px); }
/* 提亮层（替代 hover 的 filter 提亮）：白色叠加层仅 opacity 过渡（合成器）。
   强度 0.08 ≈ 原 brightness(0.9→1) 的观感差；饱和度不随 hover 提升
   （合成器约束下无法等价实现 saturate 增益） */
.photo-card::before {
  content: ''; position: absolute; inset: 0; z-index: 2; border-radius: inherit;
  pointer-events: none; background: rgba(255,255,255,0.08); opacity: 0;
  transition: opacity 0.3s var(--ease);
}
.masonry-item:hover .photo-card::before { opacity: 1; }
/* 图像层：静态降饱和滤镜保留（未悬浮观的基色不变）；无 transform、无过渡 */
.photo-thumb { background-size: cover; background-position: center; position: relative; z-index: 1; filter: saturate(0.85) brightness(0.9); aspect-ratio: 1 / 1; }
.photo-overlay { position: absolute; bottom: 0; left: 0; right: 0; z-index: 3; padding: 10px 12px; background: linear-gradient(180deg, transparent, rgba(0,0,0,0.85)); opacity: 0; transition: opacity 0.3s; display: flex; justify-content: space-between; align-items: flex-end; }
.masonry-item:hover .photo-overlay { opacity: 1; }
/* 键盘进入同样揭示：焦距在条目上时用户必须读得到名称与尺寸 */
.masonry-item:focus-within .photo-overlay { opacity: 1; }
/* 触屏无 hover 态：文字层若仍依赖悬浮，将永远不可见 */
@media (hover: none) {
  .photo-overlay { opacity: 1; }
  .photo-card::before { display: none; }
}
.photo-name { font-size: 11px; color: var(--text-primary); font-family: var(--font); }
.photo-size { font-size: 9px; color: var(--accent); font-family: var(--font); letter-spacing: 0.5px; }
/* 动图角标：静态标记，无阴影/渐变/发光；层序高于光晕层与文字遮罩，
   不参与 hover 与滚动过渡，避免滚动帧产生额外重绘 */
.photo-anim-badge {
  position: absolute; top: 8px; right: 8px; z-index: 5;
  padding: 1px 5px; border: 1px solid rgba(var(--accent-rgb), 0.28);
  border-radius: 4px; background: rgba(0, 0, 0, 0.55);
  color: var(--accent); font-family: var(--font); font-size: 9px;
  line-height: 1.4; letter-spacing: 0.5px; pointer-events: none;
}
/* 视频时长角标：与动图角标同族几何，固定左上角避免与动图角标重叠 */
.photo-video-badge {
  position: absolute; top: 8px; left: 8px; z-index: 5;
  padding: 1px 5px; border: 1px solid rgba(var(--accent-rgb), 0.28);
  border-radius: 4px; background: rgba(0, 0, 0, 0.55);
  color: var(--accent); font-family: var(--font); font-size: 9px;
  line-height: 1.4; letter-spacing: 0.5px; pointer-events: none;
}


/* 滚动静默态（滚动性能第 3 铁律）：滚动期间冻结本网格的一切 hover 过渡与
   入场动画（data-scrolling 由 usePhotoData 静默态挂载在滚动容器上）——
   卡片掠过指针不再产生任何闪烁与重绘，网格保持静止态；停止滚动
   ~120ms 后移除标记，hover 视觉经过渡恢复（追帧补齐）。
   冻结方式：把 hover 结果压回非 hover 值 + 关停过渡/动画（而非隐藏元素），
   解冻瞬间从当前计算值过渡到 hover 值，观感自然。 */
.masonry-scroll[data-scrolling] .photo-card,
.masonry-scroll[data-scrolling] .photo-card::before,
.masonry-scroll[data-scrolling] .photo-overlay,
.masonry-scroll[data-scrolling] .photo-shine,
.masonry-scroll[data-scrolling] .masonry-item::before {
  transition: none !important;
}
/* 入场动画用"暂停"而非"移除"冻结：若用 animation: none，解冻瞬间动画会
   重新从 0% 播放（进入模块 1.5s 窗口内滚动 → 停稳后整屏卡片重新淡入闪烁）；
   paused 相位连续，停稳后从暂停点继续（与 idle-governance 同款实现）。 */
.masonry-scroll[data-scrolling] .photo-card {
  animation-play-state: paused !important;
}
.masonry-scroll[data-scrolling] .masonry-item:hover .photo-card { transform: none; }
.masonry-scroll[data-scrolling] .masonry-item:hover .photo-card::before { opacity: 0; }
.masonry-scroll[data-scrolling] .masonry-item:hover .photo-overlay { opacity: 0; }
.masonry-scroll[data-scrolling] .masonry-item:hover .photo-shine { opacity: 0; }
.masonry-scroll[data-scrolling] .masonry-item:hover::before { visibility: hidden; opacity: 0; transform: none; }

/* 选择模式：仅红框选中。环形描边内嵌于缩略图内部渲染，不超出元素边界，
   滚动容器边缘处（首行顶部/首列两侧）的描边不会被 overflow 裁剪；
   选择态重置为全圆角，使描边跟随卡片四角圆弧（默认非对称圆角会造成
   方角描边被圆形裁剪切掉，形成边框缺口） */
.masonry-item.selected .photo-thumb {
  border-radius: var(--radius);
  box-shadow: inset 0 0 0 2px var(--danger);
}

/* 照片指针光晕（图像层之上的独立表面，常规混合）；位置与强度口径与卡片
   .card-shine 一致：位置由共享 useCardShine 写入 --shine-x / --shine-y，
   强度取 tokens.css --shine-alpha / --shine-reach；
   z 4 使其位于提亮层（z 2）与文字遮罩（z 3）之上（按树序层叠） */
.photo-shine { position: absolute; inset: 0; z-index: 4; border-radius: var(--radius); pointer-events: none; opacity: 0; transition: opacity 0.3s; background: radial-gradient(circle at var(--shine-x, 50%) var(--shine-y, 50%), rgba(var(--accent-rgb), var(--shine-alpha)), transparent var(--shine-reach)); }
.masonry-item:hover .photo-shine { opacity: 1; }
</style>
