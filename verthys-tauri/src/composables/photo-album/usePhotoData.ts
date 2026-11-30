/**
 * photo-album/usePhotoData.ts — 拾光模块数据编排层
 *
 * 职责：装配列表来源与解密队列，维护视图筛选与虚拟滚动，向上暴露稳定数据面。
 * 不负责：索引装载实现（usePhotoListSource）、按需解密实现（usePhotoDecryptQueue）。
 *
 * 设计要点：
 * - shallowRef 操作必须用 shallow-array 工具函数触发 triggerRef
 * - 列表装载走"类型盲索引优先"：按 TYPE_PHOTO_META 枚举记录 ID，不解密数据；
 *   摘要缓存仅补名称，缩略图与真实尺寸由可视区按需解密回填，避免进入模块即触发全量数据扫描
 * - 扫描失败必须可见：加载错误经 loadError 上报，禁止把失败折叠成"暂无照片"
 * - 模块密钥失效（全局空闲锁定/手动登出）必须联动：清除已解密内容并提示重新验证
 * - ensureVisiblePhotosDecrypted 并发上限 4，批量预取 meta dataB64
 *
 * 滚动性能：
 * 1. 滚动期间主线程不做 O(可见项) 的工作——行窗口状态模型把滚动事件降为
 *    O(行窗口变化)：像素级移动不产生任何重建，跨行时窗口交集内对象整体复用
 *    （由独立行窗口模块统一计算）；
 * 2. hover 与滚动路径禁止重绘型属性参与过渡——卡片视觉全部由层 + opacity /
 *    transform 承担；
 * 3. 滚动期间冻结非必要动画与解码——滚动静默态（scrollQuiet）暂停解密取项、
 *    暂停背景氛围动画并暴露 data-scrolling 供样式层冻结，滚动停止后
 *    统一追帧（解密补齐 + 下一行图片预热）。
 */
import { ref, shallowRef, computed, watch } from "vue";
import {
  setModuleCache,
  moduleKeyReadyRef,
} from "../../lib/util/keyManager";
import { lockModuleKey } from "../../lib/util/module_crypto";
import { photoViewerCache } from "./photoBlobCache";
import { photoMetaProbe } from "../../lib/verthys";
import { scrollPerf } from "../../config/scroll-perf";
import { rafThrottle } from "../../utils/ipc/debounce";
import { replaceShallowArray } from "../../utils/codec/shallow-array";
import type { LoadStage, MediaFilterKind, PhotoEntry, VisiblePhoto } from "./types";
import {
  revokeThumbUrl, thumbUrlOf, toPhotoCacheEntries, isVisibleForMediaFilter,
} from "./utils";
import {
  computeRowWindow, buildVisibleWindow,
  type VisibleCacheEntry,
} from "./visible-window";
import { usePhotoDecryptQueue } from "./usePhotoDecryptQueue";
import { usePhotoListSource } from "./usePhotoListSource";

export function usePhotoData() {
  /* ===== 状态 ===== */
  /* shallowRef 替代 ref，避免 Vue 对 photos 数组内每条记录深度代理
   * （每条记录含 thumb/blobUrl/rawBytes 等大型字段，万条照片深度代理开销 200-500ms，
   *   内存暴涨且每次更新触发大量 watch/computed 重新计算） */
  const photos = shallowRef<PhotoEntry[]>([]);
  const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

  /* ===== 视图筛选（分类 / 最近） =====
   *
   * photos 始终是全量列表；视图筛选只维护“photos 下标表”，不复制列表。
   * 索引只在筛选切换或照片结构变化时重建，逐张解密不触发重建：
   *   - 存下标而非对象引用，解密替换条目后下一个可视窗口自然取到新对象；
   *   - visible-window 按视图位置缓存，源条目引用变化时只重建该位置。
   */
  /** 当前照片 metaId 集合（结构变化时整体替换；供分类统计） */
  const photoMetaIds = shallowRef<ReadonlySet<number>>(new Set<number>());
  /** 当前筛选谓词（null = 全部） */
  let viewPredicate: ((metaId: number) => boolean) | null = null;
  /** 媒体类型筛选：与分类筛选正交（全部 / 照片 / 视频） */
  const mediaFilter = ref<MediaFilterKind>("all");
  let viewIndices: number[] = [];
  let viewIdsCache: number[] = [];
  let viewDirty = true;
  let viewSource: PhotoEntry[] | null = null;
  const viewVersion = shallowRef(0);

  /** 确保视图索引与当前照片列表/筛选一致（惰性重建） */
  const ensureViewIndices = (): number[] => {
    // 显式依赖版本号：筛选/结构变化时强制重建
    viewVersion.value;
    if (!viewDirty && viewSource === photos.value) return viewIndices;

    const list = photos.value;
    const predicate = viewPredicate;
    const indices: number[] = [];
    const ids: number[] = [];
    for (let i = 0; i < list.length; i++) {
      const entry = list[i];
      if (predicate) {
        const metaId = entry.metaId;
        if (typeof metaId !== "number" || !predicate(metaId)) continue;
      }
      /* 媒体类型三态：未判定项只在照片视图乐观纳入，视频视图必须等权威值。
       * 未判定项的类型落定会废弃视图索引（见 markKindViewDirty），不再依赖
       * 用户切筛选或滚动到该项才纠正。 */
      if (!isVisibleForMediaFilter(entry.mediaKind, mediaFilter.value)) {
        continue;
      }
      indices.push(i);
      ids.push(entry.id);
    }
    viewIndices = indices;
    viewIdsCache = ids;
    viewSource = list;
    viewDirty = false;
    return viewIndices;
  };

  /* ===== 模块独立密钥（由 keyManager 会话状态提供，用户登录模块时输入） =====
   *   模块密钥随全局会话空闲锁定统一失效，本层不维护独立计时；
   *   密钥只交付 worker 托管，本组合式不保留副本；
   *   moduleKeyReady 一旦失效必须立即释放已解密内容。 */

  const photosLoading = ref(false);

  /** 列表装载错误（扫描失败/降级/密钥失效），供模块顶部提示与重试入口消费 */
  const loadError = ref<string>("");

  /** 按需解密失败条目数（保留占位并提示，不静默丢弃） */
  const failedCount = ref(0);

  /* ===== 装载阶段（取消/恢复语义的唯一依据） =====
   *
   * stage：index（摘要索引）→ records（回退记录扫描，可取消）
   *       → decrypt（可视区首批解密，可暂停）。
   * 进度百分比/耗时信号已随进度卡一并移除（模块改为骨架直出 + 常驻恢复条），
   * 此处只保留区分「此刻取消会命中哪一段」的阶段标识。
   */
  const loadStage = ref<LoadStage>("idle");
  /** 解密暂停标志（用户取消首批解密后置位；恢复入口会清位） */
  const decryptPaused = ref(false);

  /* ===== 密钥管理 ===== */
  const ensurePhotoKey = (): boolean => moduleKeyReadyRef.value.photo === true;

  /* ===== 虚拟滚动（相册列表强制采用虚拟滚动） =====
   *
   * 布局模型：绝对定位网格
   *   - 列数响应式：常规窗口 4 列，极窄窗口（≤640px）2 列
   *   - 每项 aspect-ratio 1:1（正方形缩略图），故项高 = 列宽，行高 = 列宽 + gap
   *   - 容器高度 = 总行数 × 行高，撑出滚动条
   *
   * 行窗口状态模型（滚动性能第 1 铁律）：滚动位置的唯一量化状态是行窗口
   * [winStart, winEnd)；同窗口内的像素级移动不产生任何状态写入，跨行时窗口
   * 交集内的渲染对象整体复用，渲染数组引用保持稳定，
   * 下游 watch/patch 在绝大多数滚动帧零空转。
   */
  const scrollRef = ref<HTMLElement | null>(null);
  const viewportHeight = ref(600);
  const containerWidth = ref(0);
  const columns = ref(4);
  const GAP = 12;
  const BUFFER_ROWS = 4;

  /** 滚动方向（供方向感知预取使用；由滚动位移变化更新） */
  const scrollDir = ref<"down" | "up">("down");

  /** 根据容器宽度计算响应式列数。
   * 默认 4 列（一行四张、常规窗口一屏约两行，照片缩略尺寸随宽度自适应）；
   * 极窄窗口（≤640px）退化为 2 列，防止缩略图过小不可辨认。 */
  const computeColumns = (width: number): number => {
    if (width <= 640) return 2;
    return 4;
  };

  /** 列宽（= 项宽 = 项高，因 aspect-ratio 1:1） */
  const itemWidth = computed(() => {
    if (columns.value <= 0 || containerWidth.value <= 0) return 0;
    return Math.max(0, (containerWidth.value - (columns.value - 1) * GAP) / columns.value);
  });

  /** 行高 = 列宽 + gap（最后一行多算一个 gap 不影响滚动体验，误差 < 12px） */
  const rowHeight = computed(() => itemWidth.value + GAP);

  /** 当前视图照片数（筛选后的数量） */
  const viewCount = computed(() => ensureViewIndices().length);
  /** 当前视图条目 id 列表（选择/全选按视图收敛；Tauri 下与 metaId 同值） */
  const viewIds = computed<readonly number[]>(() => {
    ensureViewIndices();
    return viewIdsCache;
  });

  /** 总行数（按当前视图计算） */
  const totalRows = computed(() =>
    columns.value > 0 ? Math.ceil(viewCount.value / columns.value) : 0
  );

  /** 容器总高度（撑出滚动条） */
  const totalHeight = computed(() => Math.max(0, totalRows.value * rowHeight.value));

  /* ===== 行窗口状态与渲染数组（滚动性能第 1 铁律） ===== */

  /** 行窗口边界（唯一滚动量化状态；-1 表示未完成首次布局测量） */
  const winStart = ref(-1);
  const winEnd = ref(-1);
  /** 上次滚动的像素位置（非响应式：只服务方向判定，不参与渲染） */
  let lastScrollPos = 0;
  /** 渲染项缓存：下标 → {源引用, 渲染对象, 布局键}（内容不变时对象持续复用） */
  let visibleCacheMap = new Map<number, VisibleCacheEntry>();
  /** 上次返回的渲染数组（内容逐项相同则保持引用，杜绝下游 watch/patch 空转） */
  let lastVisible: VisiblePhoto[] = [];
  /** 稳定空数组（空列表/无效窗口共用同一引用，避免新引用触发空跑） */
  const EMPTY_VISIBLE: VisiblePhoto[] = [];

  /**
   * 可视区域项目（渲染数组）。
   *
   * 缓存复用策略（滚动性能核心）：computed 只在"窗口跨行 / 列表内容变化 /
   * 布局参数变化"三种情况失效重算；重算时按数组下标查缓存，源条目引用与
   * 布局键均未变的项直接复用旧对象，只有新进入窗口或内容更新的项才新建；
   * 若逐项引用与上次一致，则连同数组本身一并复用（下游零感知）。
   */
  const visiblePhotos = computed<VisiblePhoto[]>(() => {
    const list = photos.value;
    const cols = columns.value;
    const iw = itemWidth.value;
    const rh = rowHeight.value;
    const indices = ensureViewIndices();
    if (indices.length === 0 || winStart.value < 0 || winEnd.value <= winStart.value
      || cols <= 0 || iw <= 0 || rh <= 0) {
      visibleCacheMap = new Map();
      return EMPTY_VISIBLE;
    }
    const { items, cache } = buildVisibleWindow(
      visibleCacheMap, list,
      { startRow: winStart.value, endRow: winEnd.value },
      cols, iw, rh, GAP, indices,
    );
    visibleCacheMap = cache;
    if (items.length === lastVisible.length && items.every((it, k) => it === lastVisible[k])) {
      return lastVisible;
    }
    lastVisible = items;
    return items;
  });

  /* ===== 滚动静默态（滚动性能第 3 铁律） =====
   *
   * 滚动是瞬时高负载窗口：滚动开始即冻结非必要工作，停止 scrollPerf.scrollSettleMs
   * 后解冻并统一追帧。
   *   - DOM：容器 data-scrolling（样式层冻结 hover 过渡与动画）；
   *     根节点 app-scrolling（idle-governance.css 暂停主界面氛围动画）；
   *   - 数据：scrollQuiet 门控解密取项与图片预热（见 decryptBatch / ensureVisible）；
   *   - 追帧：解冻时立即补齐可视区解密，并对运动方向下一行做图片预热解码。 */
  const scrollQuiet = ref(false);
  let quietSettleTimer: ReturnType<typeof setTimeout> | null = null;

  /** 同步静默态的 DOM 表现（容器 dataset + 根节点治理类） */
  const applyQuietDom = (on: boolean) => {
    const el = scrollRef.value;
    if (el) {
      if (on) el.dataset.scrolling = "";
      else delete el.dataset.scrolling;
    }
    document.documentElement.classList.toggle("app-scrolling", on);
  };

  const enterScrollQuiet = () => {
    if (!scrollQuiet.value) {
      scrollQuiet.value = true;
      applyQuietDom(true);
    }
    if (quietSettleTimer !== null) clearTimeout(quietSettleTimer);
    quietSettleTimer = setTimeout(() => {
      quietSettleTimer = null;
      exitScrollQuiet();
    }, scrollPerf.scrollSettleMs);
  };

  const exitScrollQuiet = () => {
    if (!scrollQuiet.value) return;
    scrollQuiet.value = false;
    applyQuietDom(false);
    // 追帧：停稳后立即补齐可视区解密（不等去抖窗口），并预热运动方向下一行
    void ensureVisiblePhotosDecrypted(visiblePhotos.value).catch((e) => {
      console.warn("[photo] 追帧解密批次异常", e);
    });
    warmNextRow();
  };

  /** 滚动事件：rAF 节流（同帧多次 scroll 合并为一次）。
   * 处理序：方向判定（供方向感知预取）→ 进入/续期静默态 → 行窗口量化更新
   * （只有跨行才写状态；同窗口内的像素级移动不产生任何重建）。 */
  const onScroll = rafThrottle(() => {
    const el = scrollRef.value;
    if (!el) return;
    const cur = el.scrollTop;
    if (cur > lastScrollPos) scrollDir.value = "down";
    else if (cur < lastScrollPos) scrollDir.value = "up";
    lastScrollPos = cur;
    enterScrollQuiet();
    const rh = rowHeight.value;
    if (rh > 0) {
      const next = computeRowWindow(cur, rh, viewportHeight.value, totalRows.value, BUFFER_ROWS);
      if (next.startRow !== winStart.value || next.endRow !== winEnd.value) {
        winStart.value = next.startRow;
        winEnd.value = next.endRow;
      }
    }
  });

  /** 同步行窗口（尺寸变化 / 总行数变化 / 布局变化后调用；像素滚动路径由 onScroll 驱动） */
  const syncWindow = () => {
    const el = scrollRef.value;
    if (!el) return;
    const rh = rowHeight.value;
    if (rh <= 0) return;
    const next = computeRowWindow(el.scrollTop, rh, viewportHeight.value, totalRows.value, BUFFER_ROWS);
    if (next.startRow !== winStart.value || next.endRow !== winEnd.value) {
      winStart.value = next.startRow;
      winEnd.value = next.endRow;
    }
  };

  /** 重新测量容器尺寸（列数 + 视口高度 + 容器宽度），随后同步行窗口
   *  （尺寸变化会改变行高与视口行数：滚动位置未变也可能跨窗口） */
  const updateLayout = () => {
    const el = scrollRef.value;
    if (!el) return;
    containerWidth.value = el.clientWidth;
    viewportHeight.value = el.clientHeight;
    columns.value = computeColumns(containerWidth.value);
    syncWindow();
  };

  /* 列表/布局变化 → 行窗口跟新（初次加载 totalRows 0→N 由此得到首个有效窗口；
     项宽变化会改变行高，同步后行窗口按新行高重算） */
  watch([() => totalRows.value, () => rowHeight.value], syncWindow);

  /** ResizeObserver 句柄（ref 包装便于 init/destroy 成对管理） */
  const resizeObserver = ref<ResizeObserver | null>(null);

  /** 初始化虚拟滚动布局：测量容器尺寸 + 启动 ResizeObserver
   *  入口文件 onMounted 调用，将生命周期管理收敛至数据层（单一职责）。
   *  滚动本身不做任何 JS 接管：滚轮走浏览器原生合成器路径（红线级结论：
   *  主线程插值 / scrollBy smooth 两代平滑实现均在快速滚轮下劣化滚动，
   *  已整体移除）。 */
  const initVirtualScroll = () => {
    updateLayout();
    if (scrollRef.value && typeof ResizeObserver !== "undefined") {
      resizeObserver.value = new ResizeObserver(() => updateLayout());
      resizeObserver.value.observe(scrollRef.value);
    }
  };

  /* ===== 视图筛选入口（分类 / 最近） ===== */

  /** 清除可视窗口与缓存（切换筛选时调用） */
  const resetVisibleWindow = (): void => {
    visibleCacheMap = new Map();
    lastVisible = [];
    winStart.value = -1;
    winEnd.value = -1;
  };

  /**
   * 设置视图筛选。
   *
   * @param predicate 照片 metaId 谓词；null 表示全部
   * @param options.resetScroll 是否回到顶部（分类切换为 true；归属变化为 false）
   */
  const setViewFilter = (
    predicate: ((metaId: number) => boolean) | null,
    options: { resetScroll?: boolean } = {},
  ): void => {
    viewPredicate = predicate;
    viewDirty = true;
    viewSource = null;
    viewVersion.value++;
    if (options.resetScroll) {
      resetVisibleWindow();
      const el = scrollRef.value;
      if (el) el.scrollTop = 0;
      lastScrollPos = 0;
    }
    syncWindow();
    if (mediaFilter.value !== "all") scheduleKindResolution();
  };

  /** 切换媒体类型筛选：回到顶部并按新集合重建视图窗口 */
  const setMediaFilter = (kind: MediaFilterKind): void => {
    if (mediaFilter.value === kind) {
      // 重复点击当前类型：视作对未判定项的再次识别请求（识别失败后可重试）
      if (kind !== "all") scheduleKindResolution();
      return;
    }
    mediaFilter.value = kind;
    viewDirty = true;
    viewSource = null;
    viewVersion.value++;
    resetVisibleWindow();
    const el = scrollRef.value;
    if (el) el.scrollTop = 0;
    lastScrollPos = 0;
    syncWindow();
    if (kind !== "all") scheduleKindResolution();
  };

  /** 照片结构变化（加载/导入/删除）后同步身份集合与视图索引 */
  const markViewStructureChanged = (): void => {
    const ids = new Set<number>();
    for (const entry of photos.value) {
      if (typeof entry.metaId === "number" && entry.metaId > 0) ids.add(entry.metaId);
    }
    photoMetaIds.value = ids;
    viewDirty = true;
    viewSource = null;
    viewVersion.value++;
    syncWindow();
    if (mediaFilter.value !== "all") scheduleKindResolution();
  };

  /* ===== 媒体类型权威识别（未判定项兜底） =====
   *
   * 摘要名称不可用（模块锁定期的扫描结果、名称读取失败、记录超限）时，
   * 占位项在解密前无法得知媒体类型。若只在滚动到该项时才解密，视频筛选
   * 会长期为空，视频也会先以图片身份混入照片视图。媒体筛选激活后，本层
   * 对当前分类视图内的未判定项做有界批量识别：只读元数据、不取缩略图，
   * 结果直接落到条目并废弃视图索引，两个筛选视图随识别进度收敛。
   */
  const kindsResolving = ref(false);
  /** 识别实现由解密队列注入（队列在视图层之后创建，避免循环依赖） */
  let resolveKindsImpl: ((
    metaIds: number[],
    shouldAbort?: () => boolean,
  ) => Promise<number>) | null = null;
  let kindPassRunning = false;
  let kindPassPending = false;
  let kindResolveTimer: ReturnType<typeof setTimeout> | null = null;
  let kindViewTimer: ReturnType<typeof setTimeout> | null = null;
  let dataDisposed = false;

  /** 收集当前分类视图内、尚未判定媒体类型的条目 */
  const collectUnknownKindMetaIds = (): number[] => {
    const predicate = viewPredicate;
    const out: number[] = [];
    for (const entry of photos.value) {
      const metaId = entry.metaId;
      if (typeof metaId !== "number" || metaId <= 0) continue;
      if (entry.loaded || entry.mediaKind !== undefined) continue;
      if (predicate && !predicate(metaId)) continue;
      out.push(metaId);
    }
    return out;
  };

  /**
   * 媒体类型变化后废弃视图索引（合并到一帧内一次重建）。
   *
   * 按需解密以就地替换条目完成，photos 数组引用不变；视图索引按数组引用
   * 缓存，不显式失效会让视频留在照片视图、也无法进入视频视图。
   */
  const markKindViewDirty = (): void => {
    if (mediaFilter.value === "all") return;
    if (kindViewTimer !== null) return;
    kindViewTimer = setTimeout(() => {
      kindViewTimer = null;
      if (dataDisposed) return;
      viewDirty = true;
      viewSource = null;
      viewVersion.value++;
      syncWindow();
    }, 32);
  };

  /** 媒体筛选是否处于类型视图（"all" 不需要类型判定） */
  const isMediaFilterActive = (): boolean => mediaFilter.value !== "all";

  /** 执行识别：循环到没有可推进的未判定项、筛选退出或密钥失效 */
  const runKindResolution = async (): Promise<void> => {
    if (dataDisposed) return;
    if (!isMediaFilterActive() || !isTauri || !resolveKindsImpl) {
      kindsResolving.value = false;
      return;
    }
    if (kindPassRunning) {
      kindPassPending = true;
      return;
    }
    if (collectUnknownKindMetaIds().length === 0) {
      kindsResolving.value = false;
      return;
    }
    kindPassRunning = true;
    kindsResolving.value = true;
    let classified = 0;
    try {
      for (;;) {
        if (dataDisposed || !isMediaFilterActive() || !moduleKeyReadyRef.value.photo) break;
        const ids = collectUnknownKindMetaIds();
        if (ids.length === 0) break;
        const done = await resolveKindsImpl(
          ids,
          () => dataDisposed || !isMediaFilterActive() || !moduleKeyReadyRef.value.photo,
        );
        classified += done;
        // 本轮没有任何可判定项：元数据不可读或条目已变化，停止避免空转
        if (done <= 0) break;
      }
    } catch (e) {
      console.warn("[photo] 媒体类型识别异常", e);
    } finally {
      kindPassRunning = false;
      kindsResolving.value = false;
      if (classified > 0 && !dataDisposed) {
        setModuleCache("photos", toPhotoCacheEntries(photos.value));
        viewDirty = true;
        viewSource = null;
        viewVersion.value++;
        syncWindow();
      }
      if (kindPassPending && !dataDisposed) {
        kindPassPending = false;
        scheduleKindResolution();
      }
    }
  };

  /** 调度识别（去抖合并筛选切换与结构变化；集合为空时不产生任何开销） */
  const scheduleKindResolution = (): void => {
    if (mediaFilter.value === "all" || !isTauri || !resolveKindsImpl) return;
    if (collectUnknownKindMetaIds().length === 0) {
      kindsResolving.value = false;
      return;
    }
    // 先置位再执行：避免去抖窗口内空态短暂显示“暂无视频”
    kindsResolving.value = true;
    if (kindResolveTimer !== null) clearTimeout(kindResolveTimer);
    kindResolveTimer = setTimeout(() => {
      kindResolveTimer = null;
      void runKindResolution();
    }, 120);
  };

  /** 显式重置视图（保留当前筛选，回到顶部） */
  const resetView = (): void => {
    setViewFilter(viewPredicate, { resetScroll: true });
  };

  /** 销毁虚拟滚动：释放 ResizeObserver / 静默态定时器与 DOM 标记
   *  入口文件 onUnmounted 调用，防止内存泄漏与遗留全局类 */
  const destroyVirtualScroll = () => {
    dataDisposed = true;
    if (resizeObserver.value) {
      resizeObserver.value.disconnect();
      resizeObserver.value = null;
    }
    if (quietSettleTimer !== null) {
      clearTimeout(quietSettleTimer);
      quietSettleTimer = null;
    }
    if (kindResolveTimer !== null) {
      clearTimeout(kindResolveTimer);
      kindResolveTimer = null;
    }
    if (kindViewTimer !== null) {
      clearTimeout(kindViewTimer);
      kindViewTimer = null;
    }
    if (scrollQuiet.value) {
      scrollQuiet.value = false;
      applyQuietDom(false);
    }
  };

  /* ===== 解密队列与列表来源装配（依赖加载调度） ===== */
  const {
    decryptPhotoMeta,
    ensureVisiblePhotosDecrypted,
    cancelPendingDecrypt,
    recountFailures,
    resetDecryptState,
    resolveMediaKinds,
  } = usePhotoDecryptQueue({
    photos,
    failedCount,
    decryptPaused,
    scrollQuiet,
    isTauri,
    visiblePhotos,
    loadStage,
    columns,
    winStart,
    winEnd,
    totalRows,
    scrollDir,
    ensureViewIndices,
    onMediaKindChanged: markKindViewDirty,
  });
  resolveKindsImpl = resolveMediaKinds;

  /** 释放全部条目的缩略图 Blob URL（密钥失效/卸载/整体替换前调用） */
  const releaseThumbUrls = () => {
    for (const p of photos.value) {
      if (p.thumb) revokeThumbUrl(p.thumb);
    }
  };

  const { loadPhotos, cancelLoad, resumeLoad, retryLoad } = usePhotoListSource({
    photos,
    photosLoading,
    loadError,
    failedCount,
    decryptPaused,
    loadStage,
    isTauri,
    ensurePhotoKey,
    markViewStructureChanged,
    recountFailures,
    resetDecryptState,
    releaseThumbUrls,
    resumeDecrypt: () => ensureVisiblePhotosDecrypted(visiblePhotos.value),
  });

  /* 会话密钥失效联动：全局空闲锁定/手动登出后立即清空已解密内容并清除
   * worker 托管密钥，否则密钥销毁后本模块仍会继续解密照片。 */
  watch(() => moduleKeyReadyRef.value.photo, (ready) => {
    if (ready) return;
    resetDecryptState();
    // 会话密钥失效：清除 worker 内模块密钥与派生缓存；已解密内容同步释放
    void lockModuleKey("photo").catch(() => { /* 锁定失败不阻断界面释放 */ });
    releaseThumbUrls();
    // 预览/原图 Blob 缓存随密钥失效统一释放，不得跨会话复用
    photoViewerCache.clear();
    replaceShallowArray(photos, photos.value.map(p => ({
      id: p.id, metaId: p.metaId, name: p.name, thumb: "", size: "", height: 0,
      loaded: false, failed: false,
      // 动图标记是格式属性、不涉密：锁定后保留，重进模块时角标无需二次探测
      animated: p.animated,
      // 媒体类型与时长同为格式属性：保留以便筛选与角标无需二次解密
      mediaKind: p.mediaKind,
      durationMs: p.durationMs,
    })));
    markViewStructureChanged();
    setModuleCache("photos", toPhotoCacheEntries(photos.value));
    failedCount.value = 0;
    decryptPaused.value = false;
    loadStage.value = "idle";
    loadError.value = "模块密钥已失效，请返回安全管理重新验证后进入拾光";
  });

  /* ===== 图片预热解码（滚动性能第 3 铁律的"追帧补齐"） =====
   *
   * 缩略图是背景图（Blob URL），若进入视口才首次解码会出现"先空白后弹出"
   * 的一帧等待；本模块在滚动停止后的追帧脉冲里，对运动方向下一行的已加载项
   * 提前解码（Image.decode 只走解码不进 DOM，命中浏览器图片解码缓存），
   * 进入视口即就绪。滚动期间绝不预热（冻结非必要解码）；去重集合有界
   * （先进先出淘汰），防止万张相册长期驻留。 */
  const WARM_DECODE_MAX = 512;
  const warmedThumbs = new Set<string>();

  const warmThumbDecode = (thumb: string) => {
    const url = thumbUrlOf(thumb);
    if (!url || !url.startsWith("blob:")) return;
    if (warmedThumbs.has(url)) return;
    if (warmedThumbs.size >= WARM_DECODE_MAX) {
      // 先进先出淘汰（Set 迭代序即插入序），保持集合有界
      const first = warmedThumbs.values().next().value;
      if (first !== undefined) warmedThumbs.delete(first);
    }
    warmedThumbs.add(url);
    const img = new Image();
    img.decoding = "async";
    img.src = url;
    // 预热失败无害（进入视口时浏览器会正常解码），静默忽略
    void img.decode().catch(() => { /* 仅损失预热收益，无功能影响 */ });
  };

  /** 预热运动方向下一行的已加载缩略图（追帧脉冲调用；至多一行的量） */
  const warmNextRow = () => {
    if (scrollQuiet.value) return;
    const cols = columns.value;
    if (cols <= 0 || winStart.value < 0) return;
    const row = scrollDir.value === "down" ? winEnd.value : winStart.value - 1;
    if (row < 0 || row >= totalRows.value) return;
    const indices = ensureViewIndices();
    const total = indices.length;
    for (let c = 0; c < cols; c++) {
      const pos = row * cols + c;
      if (pos >= total) break;
      const ph = photos.value[indices[pos]];
      if (ph?.loaded && ph.thumb) warmThumbDecode(ph.thumb);
    }
  };

  /**
   * 扫描全部照片元数据，返回内容层认证失败（确定损坏）的 metaId 列表。
   *
   * 判定在 worker 内完成：只有内容层认证失败且非历史明文 JSON 才计为
   * 损坏；模块锁定、超时、读取失败一律不可判定，绝不误删。
   */
  const scanDamagedPhotoMetaIds = async (): Promise<{
    checked: number;
    damaged: number[];
    inconclusive: number;
  }> => {
    if (!isTauri) return { checked: 0, damaged: [], inconclusive: 0 };
    if (!moduleKeyReadyRef.value.photo) {
      throw new Error("模块密钥已失效，请重新验证后重试");
    }

    const ids = photos.value
      .map((p) => p.metaId)
      .filter((id): id is number => typeof id === "number" && id > 0);

    return photoMetaProbe(ids);
  };

  return {
    // ===== 状态 =====
    photos,
    isTauri,
    photosLoading,
    loadError,
    failedCount,
    // ===== 虚拟滚动（行窗口模型：对外只暴露渲染数组与滚动入口） =====
    scrollRef,
    totalHeight,
    visiblePhotos,
    onScroll,
    /** 生命周期收敛至数据层：入口文件 onMounted/onUnmounted 调用 */
    initVirtualScroll,
    destroyVirtualScroll,
    // ===== 视图筛选（分类 / 最近） =====
    /** 当前照片 metaId 集合（分类统计的唯一来源，结构变化时整体替换） */
    photoMetaIds,
    /** 当前视图照片数（筛选后） */
    viewCount,
    /** 当前视图条目 id 列表（选择/全选按视图收敛） */
    viewIds,
    /** 设置视图筛选；resetScroll=true 用于分类切换 */
    setViewFilter,
    /** 媒体类型筛选（全部 / 照片 / 视频），与分类筛选正交 */
    mediaFilter,
    setMediaFilter,
    /** 未判定媒体类型正在权威识别（表现层据此避免误报“暂无视频”） */
    kindsResolving,
    /** 照片结构变化（导入/删除）后由入口调用 */
    markViewStructureChanged,
    /** 保留当前筛选并回到顶部 */
    resetView,
    // ===== 按需解密 =====
    decryptPhotoMeta,
    cancelPendingDecrypt,
    // ===== 加载照片 =====
    loadPhotos,
    /** 损坏清理：扫描全部照片元数据，返回确定损坏的 metaId 列表 */
    scanDamagedPhotoMetaIds,
    /* 取消 / 重试 / 恢复：入口文件据此提供常驻恢复条（失败与暂停均可操作）。
       取消为协作式：已装载批次保留，重试入口可继续。 */
    retryLoad,
    cancelLoad,
    resumeLoad,
    /** 首批解密是否被用户暂停（表现层据此显示「继续解密」入口） */
    decryptPaused,
    /** 释放全部缩略图 Blob URL（模块卸载时由入口调用，防对象 URL 泄漏） */
    releaseThumbUrls,
    // ===== 密钥管理 =====
    ensurePhotoKey,
  };
}
