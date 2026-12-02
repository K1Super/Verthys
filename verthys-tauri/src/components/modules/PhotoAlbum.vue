<!--
  PhotoAlbum.vue — 拾光模块入口文件

  入口文件单一职责（不可突破红线）：
    1. 身份定性：仅作为应用容器装配器、依赖加载调度器、生命周期总管家、安全前置校验闸门。
    2. 不可突破红线：所有业务逻辑、数据处理、接口实现、页面交互必须全部下沉至
       composables/photo-album/ 分层目录，入口零业务侵入。

  职责边界：
    - 装配各 composable 并完成依赖注入（applyDependencies）
    - 调度 onMounted/onUnmounted 生命周期（initLifecycle / cleanupLifecycle）
    - 安全前置校验：isModuleReady + ensurePhotoKey 闸门
    - 渲染模板（视图层声明，不含业务逻辑）

  分层目录（composables/photo-album/）：
    - Toast 反馈：复用全局 composables/useToastCenter（渲染归 ToastLayer，最高层）
    - usePhotoData         核心数据层（列表/虚拟滚动/按需解密/加载）
    - usePhotoImport       导入层（文件选择/加密入库）
    - usePhotoExport       导出层（对话框/三种格式导出）
    - usePhotoViewer       查看器层（内存预览/缩放）
    - usePhotoParse        解析层（.venc 解密/导入）
    - usePhotoDelete       删除层（单删/批删/选择模式）
    -（卡片指针光晕复用共享 composables/useCardShine —— 与存签/钥域同一实现）
    - useModuleDialogGuard 弹窗清理守卫（页面覆盖防护）

  展示组件（components/modules/photo/）：
    - PhotoTopBar          顶栏与动作键
    - PhotoGrid            瀑布流、虚拟滚动与卡片
    - PhotoImageViewer     图片查看器
    - PhotoExportDialog    导出面板
    - PhotoParseDialog     解析/还原面板
    - PhotoSelectionBar    选择模式操作栏
    - PhotoRepairDialog    损坏扫描/清理

  防截屏保护不在本目录：它是应用级能力，状态与凭证由 session/privacy-session
  单例持有（模块挂载只做状态映射与提示，卸载不关闭保护）。
-->
<template>
  <div class="photo-album reveal-host" :class="{ 'is-entering': entering }">
    <!-- 瞬时提示（错误/导出完成/复制/状态）统一由全局 ToastLayer 渲染（App 根节点单点挂载，--z-toast 最高层） -->

    <!-- 顶部栏：星野导航带 -->
    <PhotoTopBar
      :category-items="categoryBarItems"
      :active-category-id="photoCategoryFilter"
      :categories-disabled="!isTauri"
      :category-add-disabled="categoryBarDisabled || albumBusy"
      :category-error="categoryBarError"
      :category-error-retryable="categoryErrorRetryable"
      :media-filter="mediaFilter"
      :privacy-busy="privacyBusy"
      :privacy-disabled="privacyButtonDisabled"
      :privacy-tip="privacyTip"
      :privacy-mode="privacyMode"
      :export-disabled="photos.length === 0 || albumBusy"
      :importing="importing"
      :import-progress="importProgress"
      :album-busy="albumBusy"
      :select-mode="selectMode"
      :select-disabled="albumBusy && !selectMode"
      @category-select="onCategorySelect"
      @category-add="onCategoryAdd"
      @category-retry="onCategoryRetry"
      @media-filter-select="onMediaFilterSelect"
      @privacy-toggle="onPrivacyToggle"
      @export-open="openExportDialog"
      @import="onImportEntry"
      @toggle-select="toggleSelectMode"
    />

    <!-- 照片区外壳（定位锚）：恢复条悬浮在照片区之上，绝不挤压网格布局 -->
    <div class="masonry-shell">
      <!-- 加载恢复条（常驻，直至用户处置）：
           失败与暂停都要有可执行的恢复入口——一次性 toast 会随时间消失，
           用户错过即无路可走，只能退出重进。载体统一为全局 StatusBanner：
           失败走 danger、暂停走 info；语义色只落文字与动作键，不铺底色。 -->
      <StatusBanner
        v-if="loadError || decryptPaused"
        class="photo-recover-banner"
        :tone="loadError ? 'danger' : 'info'"
        :actions="recoverActions"
        :dismissible="!!loadError && !decryptPaused"
        @action="onRecoverAction"
        @dismiss="dismissLoadError"
      >
        {{ loadError || '首批解密已暂停，其余缩略图待补齐' }}
      </StatusBanner>

      <!-- 损坏照片提示条：解密失败通常意味着内容层密钥不匹配（如轮换缺陷）。
           只提供“扫描并清理”入口，真正删除仍需对话框内二次确认。 -->
      <StatusBanner
        v-if="!loadError && !decryptPaused && failedCount > 0 && !repairHintDismissed"
        class="photo-recover-banner"
        tone="danger"
        :actions="[{ key: 'repair', label: '扫描并清理' }]"
        dismissible
        @action="openRepair"
        @dismiss="repairHintDismissed = true"
      >
        检测到 {{ failedCount }} 张照片无法解密（可能已损坏）
      </StatusBanner>

      <!-- 导入进度悬浮覆盖层（统一组件）：锚定在滚动容器之外的照片区外壳上。
           若挂在 .masonry-scroll 内，绝对定位会随内容一起滚动，滚轮上滑即把
           进度通道推出视口；锚定外壳后任何滚动位置都保持居中可见。
           通道尺寸与模块子密钥验证态一致（非紧凑），不显示百分比/耗时 -->
      <ImportProgressOverlay
        :visible="importing"
        :percent="importProgress"
        :status-label="importStatus || '正在准备导入'"
        :status-current="importCurrent"
        :status-total="importTotal"
        :compact="false"
        :show-meta="false"
      />

      <!-- Masonry 瀑布流（滚动容器与列布局分离，确保滚轮垂直滚动正常） -->
      <PhotoGrid
        :visible-photos="visiblePhotos"
        :total-height="totalHeight"
        :view-count="viewCount"
        :select-mode="selectMode"
        :selected-ids="selectedPhotoIds"
        :set-scroll-el="setScrollEl"
        @scroll="onScroll"
        @card-move="onCardMove"
        @card-leave="onCardLeave"
        @photo-pointer-down="onPhotoPointerDown"
        @photo-pointer-enter="onPhotoPointerEnter"
        @photo-click="onPhotoClick"
        @photo-context-menu="onPhotoContextMenu"
        @photo-keydown="onPhotoKeydown"
      />
    </div>

    <!-- 加载 / 空态覆盖层：遵循「模块根视口居中」统一契约（与清藏·存签同源）——
         必须挂载为模块根容器（.photo-album，position: relative）的直接子节点，
         不得置于任何定位子容器（如 .masonry-scroll，position: relative）之内，
         否则将以该子容器（顶部导航带之下的内容区）为参照系居中，导致整体
         下移约半个导航带高度、与其余模块的空态位置不齐。
         加载失败不折叠为空态：由上方常驻恢复条承接（可重试/继续/关闭）。 -->
    <CosmicRingLoader :overlay="true" :show="photosLoading && photos.length === 0" text="正在加载照片列表…" />
    <CosmicEmpty v-if="!photosLoading && viewCount === 0 && !loadError" :text="emptyText" :hint="emptyHint" />

    <!-- 沉浸式查看器（原图直读，不落地；加载期仅呈现统一加载环） -->
    <PhotoImageViewer
      v-if="viewer"
      :set-viewer-el="setViewerEl"
      :src="viewerSrc"
      :name="viewerName"
      :blurred="viewerBlurred"
      :scale="viewerScale"
      :offset-x="viewerOffsetX"
      :offset-y="viewerOffsetY"
      :dragging="viewerDragging"
      :loading="viewerLoading"
      @close="closeViewer"
      @keydown="onViewerKeydown"
      @wheel="onViewerWheel"
      @mouse-down="onViewerMouseDown"
      @double-click="onViewerDoubleClick"
    />

    <!-- 视频播放器（自定义协议 Range；明文不落盘） -->
    <VideoViewer
      :open="videoOpen"
      :src="videoSrc"
      :name="videoName"
      :loading="videoLoading"
      :error-text="videoError"
      @close="closeVideo"
      @ready="onVideoReady"
      @error="onVideoError"
    />

    <!-- 导出对话框 -->
    <PhotoExportDialog
      :show="showExportDialog"
      :photos="photos"
      :selected-ids="exportSelectedIds"
      :token="exportToken"
      :format="exportFormat"
      :path="exportPath"
      :exporting="exporting"
      :progress="exportProgress"
      :status="exportStatus"
      :current="exportCurrent"
      :total="exportTotal"
      :token-copied="tokenCopied"
      :native-export-available="nativeExportAvailable"
      :all-photos-selected="allPhotosSelected"
      @update:token="exportToken = $event"
      @update:format="exportFormat = $event"
      @close="closeExportDialog"
      @toggle-select-all="toggleSelectAllPhotos"
      @toggle-photo="togglePhotoSelect"
      @regenerate-token="regenerateExportToken"
      @copy-token="copyExportToken"
      @choose-path="chooseExportPath"
      @export="doExport"
    />

    <!-- 解析对话框 -->
    <PhotoParseDialog
      :show="showParseDialog"
      :parsed-photos="parsedPhotos"
      :file-name="parseFileName"
      :file-ready="parseFileReady"
      :token="parseToken"
      :file-loading="fileLoading"
      :parsing="parsing"
      :progress-visible="parseProgressVisible"
      :progress="parseProgress"
      @update:token="parseToken = $event"
      @close="closeParseDialog"
      @choose-file="chooseParseFile"
      @parse="doParse"
      @import-parsed="importParsedPhotos"
    />

    <!-- 选择模式操作栏 -->
    <PhotoSelectionBar
      v-if="selectMode"
      :all-selected="allSelected"
      :selected-count="selectedPhotoIds.size"
      :view-count="viewCount"
      :classify-disabled="selectedPhotoIds.size === 0 || categoryPickerDisabled"
      :set-classify-anchor="setClassifyAnchor"
      @toggle-select-all="toggleSelectAll"
      @classify="onClassifySelected"
      @delete="onDeleteSelected"
      @cancel="cancelSelectMode"
    />

    <!-- 删除二次确认弹窗（复用全局 ConfirmDelete，与存签/清藏的删除确认一致） -->
    <ConfirmDelete
      :show="showDeleteConfirm"
      @confirm="confirmDelete"
      @cancel="cancelDeleteConfirm"
    />

    <!-- 损坏清理对话框 -->
    <PhotoRepairDialog
      :show="repairVisible"
      :stage="repairStage"
      :confirming="repairConfirming"
      :checked="repairChecked"
      :damaged-count="repairDamagedIds.length"
      :inconclusive="repairInconclusive"
      @close="closeRepair"
      @rerun="rerunRepairScan"
      @request-cleanup="requestRepairCleanup"
      @cancel-confirm="cancelRepairConfirm"
      @cleanup="runRepairCleanup"
    />

    <!-- 防截屏保护恢复对话框（隔离态：修复是对账的唯一入口） -->
    <CosmicOverlay :show="showPrivacyRecovery" width="420px" @close="showPrivacyRecovery = false">
      <div class="kv-title">防截屏保护需要修复</div>
      <div class="kv-desc">
        上一次保护状态变更未能完整还原，窗口保护状态未知。点击"立即修复"将按失败前的
        设置对全部窗口重新应用保护；在此之前请勿进行截图或录屏操作。
      </div>
      <div class="kv-actions">
        <button class="btn btn-neutral btn-compact" @click="showPrivacyRecovery = false">稍后处理</button>
        <button class="btn btn-primary btn-compact" @click="doPrivacyReconcile">立即修复</button>
      </div>
    </CosmicOverlay>

    <!-- 归类选择器：单张（右键/Shift+F10）与批量（选择栏）共用；Teleport 到 body -->
    <PhotoCategoryPicker
      :show="showCategoryPicker"
      :x="categoryPickerX"
      :y="categoryPickerY"
      :categories="photoCategoryList"
      :current-category-id="pickerCurrentCategoryId"
      :can-remove="pickerCanRemove"
      :disabled="categoryPickerDisabled"
      @select="onPickerSelect"
      @remove="onPickerRemove"
      @manage="onPickerManage"
      @close="closeCategoryPicker"
    />

    <!-- 分类管理：新建 / 内联重命名 / 删除请求（删除由下方 ConfirmDelete 二次确认） -->
    <PhotoCategoryManagerDialog
      :show="showCategoryManager"
      :categories="photoCategoryList"
      :counts="categoryCounts"
      :disabled="categoryLoadState !== 'ready'"
      @create="onCreateCategory"
      @rename="onRenameCategory"
      @delete="onCategoryDeleteRequest"
      @close="showCategoryManager = false"
    />

    <!-- 删除分类二次确认：与照片删除确认相互独立，同一时刻最多一个可见 -->
    <ConfirmDelete
      :show="showCategoryDeleteConfirm"
      :title="categoryDeleteTitle"
      :desc="categoryDeleteDesc"
      @confirm="confirmCategoryDelete"
      @cancel="cancelCategoryDelete"
    />
  </div>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, computed, ref, watch, nextTick, defineAsyncComponent } from "vue";
import { isModuleReady } from "../../lib/util/keyManager";
import { tryGc } from "../../utils/fs/gc";
import CosmicRingLoader from "../common/cosmic/CosmicRingLoader.vue";
import CosmicEmpty from "../common/cosmic/CosmicEmpty.vue";
import ConfirmDelete from "../common/verthys-ui/ConfirmDelete.vue";
import StatusBanner, { type BannerAction } from "../common/feedback/StatusBanner.vue";
import PhotoCategoryPicker from "./photo/PhotoCategoryPicker.vue";
import PhotoTopBar from "./photo/PhotoTopBar.vue";
import PhotoGrid from "./photo/PhotoGrid.vue";
import PhotoImageViewer from "./photo/PhotoImageViewer.vue";
import PhotoExportDialog from "./photo/PhotoExportDialog.vue";
import PhotoParseDialog from "./photo/PhotoParseDialog.vue";
import PhotoSelectionBar from "./photo/PhotoSelectionBar.vue";
import PhotoRepairDialog from "./photo/PhotoRepairDialog.vue";
import VideoViewer from "./media/VideoViewer.vue";
import type { PhotoEntry } from "../../composables/photo-album/types";
import type { PhotoCategory } from "../../lib/photo/photo_category_model";

/** 顶部导航栏分类项（与 PhotoTopBar 的展示契约一致） */
interface CategoryBarItem {
  id: string;
  label: string;
  count: number;
  /** 是否在标签内显示照片数（全部/最近显示；自定义分类不显示） */
  showCount?: boolean;
}
// 大型弹窗组件级懒加载（遵循项目硬约束：大型弹窗使用 defineAsyncComponent）
const CosmicOverlay = defineAsyncComponent(() => import("../common/cosmic/CosmicOverlay.vue"));
const PhotoCategoryManagerDialog = defineAsyncComponent(
  () => import("./photo/PhotoCategoryManagerDialog.vue"),
);
// 导入/导出/解析统一进度浮层（内部复用 QuantumProgressFlow + ProgressStatusLine）
const ImportProgressOverlay = defineAsyncComponent(() => import("../common/cosmic/ImportProgressOverlay.vue"));

/* ===== 分层 composable 装配（依赖加载调度器） ===== */
import { useToastCenter } from "../../composables/ui/useToastCenter";
import { usePhotoData } from "../../composables/photo-album/usePhotoData";
import { usePhotoImport } from "../../composables/photo-album/usePhotoImport";
import { usePhotoExport } from "../../composables/photo-album/usePhotoExport";
import { usePhotoViewer } from "../../composables/photo-album/usePhotoViewer";
import { useVideoPlayback } from "../../composables/photo-album/useVideoPlayback";
import { usePhotoParse } from "../../composables/photo-album/usePhotoParse";
import { usePhotoDelete } from "../../composables/photo-album/usePhotoDelete";
import { usePhotoRepair } from "../../composables/photo-album/usePhotoRepair";
import { usePhotoCategories } from "../../composables/photo-album/usePhotoCategories";
import { usePhotoCatalogTransfer } from "../../composables/photo-album/usePhotoCatalogTransfer";
import { useCardShine } from "../../composables/ui/useCardShine";
import { useModuleDialogGuard } from "../../composables/app/useModuleDialogGuard";
import { useModuleEntrance } from "../../composables/ui/useModuleEntrance";
// 防截屏保护：应用级会话单例（能力归属应用而非组件，模块卸载不关闭保护）
import {
  ensureAdopted as ensurePrivacyAdopted,
  privacyBusy,
  privacyEnabled,
  privacyQuarantined,
  privacyTokenLost,
  reconcilePrivacySession,
  togglePrivacy,
} from "../../session/privacy-session";

/* ---------- 1. Toast 反馈中心（全局单例，最先装配，后续 composable 依赖其 showError 等） ----------
 * 渲染统一归 ToastLayer（最高层）；本模块仅取用通道方法并注入各子 composable */
const { showError, showStatus, showExportDone, showCopied } = useToastCenter();
/** 状态提示（拾光既有 2s 口径；子 composable 的 DI 参数名沿用 showToast） */
const showToast = (msg: string) => showStatus(msg, 2000);

/* ---------- 2. 核心数据层（提供 photos / isTauri / 虚拟滚动 / 按需解密） ---------- */
const {
  photos, isTauri, photosLoading,
  loadError, failedCount,
  scrollRef, totalHeight, visiblePhotos,
  onScroll,
  initVirtualScroll, destroyVirtualScroll,
  decryptPhotoMeta, loadPhotos, releaseThumbUrls, ensurePhotoKey,
  cancelPendingDecrypt,
  retryLoad, resumeLoad, decryptPaused,
  scanDamagedPhotoMetaIds,
  /* 分类/最近视图：索引与计数源（数据层只暴露视图结果，不复制照片列表） */
  photoMetaIds, viewCount, viewIds,
  setViewFilter, markViewStructureChanged, resetView,
  mediaFilter, setMediaFilter, kindsResolving,
} = usePhotoData();

/* 步入窗口：以「照片列表首次非空」起算 —— 相册条目总是异步就绪，
 *   以挂载起算会让窗口在条目出现前耗尽（整批照片直接呈现）。
 *   就绪判定与宿主渲染同批落地，见 useModuleEntrance 契约 */
const { entering } = useModuleEntrance(() => photos.value.length > 0);

/* ---------- 2b. 照片分类（顶部导航栏内联分类栏 + 归类） ---------- */
const {
  categories: photoCategoryList,
  activeFilter: photoCategoryFilter,
  loadState: categoryLoadState,
  dataVersion: categoryDataVersion,
  counts: categoryCounts,
  recentCount,
  allCount,
  load: loadPhotoCategories,
  retryLoad: retryPhotoCategories,
  dispose: disposePhotoCategories,
  setActiveFilter: setPhotoCategoryFilter,
  matchesFilter,
  categoryOf,
  createCategory: createPhotoCategory,
  renameCategory: renamePhotoCategory,
  deleteCategory: deletePhotoCategory,
  assign: assignPhotoCategory,
  applyImportOutcome: applyPhotoImportOutcome,
  setRecentBatch: setRecentPhotoBatch,
  removeAssignmentsForDeletedPhotos,
} = usePhotoCategories({
  isTauri,
  photoMetaIds,
  showError,
  showToast,
});

/** 顶部导航栏分类项：全部 → 最近（仅最新批次仍有未归类照片时显示）→ 自定义分类 */
const categoryBarItems = computed<CategoryBarItem[]>(() => {
  const items: CategoryBarItem[] = [
    { id: "all", label: "全部", count: allCount.value, showCount: true },
  ];
  if (recentCount.value > 0) {
    items.push({
      id: "recent",
      label: "最近",
      count: recentCount.value,
      showCount: true,
    });
  }
  for (const item of photoCategoryList.value) {
    items.push({
      id: item.id,
      label: item.name,
      count: categoryCounts.value.get(item.id) ?? 0,
      // 自定义分类标签不显示照片数（管理弹窗内仍保留计数）
      showCount: false,
    });
  }
  return items;
});

/** 分类不可用的红字状态（版本不支持 vs 可重试） */
const categoryBarError = computed(() => {
  if (categoryLoadState.value === "unsupported") return "分类版本不受支持";
  if (categoryLoadState.value === "error") return "分类不可用";
  return "";
});
const categoryBarDisabled = computed(() => categoryLoadState.value !== "ready");
const categoryErrorRetryable = computed(() => categoryLoadState.value !== "unsupported");

/** 空态文案：全库为空 vs 当前分类/最近/类型筛选为空；
 *  媒体筛选下存在未判定条目时，先如实呈现识别中，避免误报“暂无视频” */
const emptyText = computed(() => {
  if (mediaFilter.value !== "all" && kindsResolving.value) return "正在识别媒体类型…";
  if (photoCategoryFilter.value === "recent") return "最近暂无照片";
  if (photoCategoryFilter.value !== "all") return "此分类暂无照片";
  if (mediaFilter.value === "video") return "暂无视频";
  return "暂无照片";
});
const emptyHint = computed(() =>
  photoCategoryFilter.value === "all" && !kindsResolving.value ? "点击「导入项目」添加" : "",
);

/**
 * 导入成功：只更新最近批次与视图结构，不做自动归类。
 *
 * 使用函数声明以便导入层在装配时引用；实现内不依赖后续章节的状态。
 */
function onPhotosImported(metaIds: number[]): void {
  markViewStructureChanged();
  if (categoryLoadState.value !== "ready") return;
  void setRecentPhotoBatch(metaIds).then((ok) => {
    if (!ok) {
      showError("照片已导入，但「最近」记录保存失败");
      return;
    }
    // 正在看“最近”时，新批次替换后回到顶部（旧滚动位置可能已超出新集合）
    if (photoCategoryFilter.value === "recent") resetView();
  });
}

/* 分类随加密备份迁移：导出时构建清单，还原时一次提交分类与最近批次。 */
const { buildExportCatalog, applyRestoreOutcome } = usePhotoCatalogTransfer({
  categories: photoCategoryList,
  loadState: categoryLoadState,
  categoryOf,
  applyImportOutcome: applyPhotoImportOutcome,
  showToast,
});

/** 还原结算：先提交分类/最近，再重建视图索引（新照片与归属变化同时生效）。 */
const onRestoreSettled = async (outcome: Parameters<typeof applyRestoreOutcome>[0]) => {
  try {
    return await applyRestoreOutcome(outcome);
  } finally {
    markViewStructureChanged();
  }
};

/* ===== 加载状态的展示派生（表现层，无业务判断） ===== */
/** 相册内重操作统一忙碌信号：任一在途即禁用全部并发入口。
 *  互斥第一道防线必须在 UI（前端先拦），后端拒绝（导入管线重入守卫）仅作兜底；
 *  解析导入期间若不拦，用户会付出"选文件/加密"成本后才被拒绝。 */
const albumBusy = computed(() =>
  importing.value || parsing.value || importingParsed.value || exporting.value || deleting.value
  // 文件读取阶段同样属于解析流程：期间不得再发起导出/导入/再次选文件
  || fileLoading.value,
);
/** 加载/暂停恢复条的动作入口（提示常驻到用户处置，不再依赖一次性 toast） */
const onRetryLoad = () => retryLoad();
const onResumeLoad = () => resumeLoad();
/** 动作清单随状态派生：失败给重试、暂停给继续解密，两者并存时同屏呈现 */
const recoverActions = computed<BannerAction[]>(() => {
  const list: BannerAction[] = [];
  if (loadError.value) list.push({ key: "retry", label: "重试" });
  if (decryptPaused.value) list.push({ key: "resume", label: "继续解密" });
  return list;
});
const onRecoverAction = (key: string) => {
  if (key === "retry") onRetryLoad();
  else if (key === "resume") onResumeLoad();
};
/** 关闭仅清除提示，不改变已装载内容（已解密条目保持原状） */
const dismissLoadError = () => { loadError.value = ""; };
/** 解密失败计数：首次出现时经 toast 如实告知（便于用户察觉部分照片未就绪） */
watch(failedCount, (n, prev) => {
  if (n > 0 && prev === 0) {
    showError(`已加载 ${photos.value.length - n} 张，${n} 张解密失败`);
  }
});

/* ---------- 3. 查看器层（原生预览/原图） ---------- */
const {
  viewer, viewerSrc, viewerName, viewerBlurred, viewerScale,
  viewerOffsetX, viewerOffsetY, viewerDragging, viewerLoading,
  onView, closeViewer, onViewerWheel, onViewerMouseDown, onViewerDoubleClick,
  onBlur, onFocus,
  cleanup: cleanupViewer,
} = usePhotoViewer({
  photos, isTauri, ensurePhotoKey, showError,
});

/* ---------- 3b. 视频播放层（令牌会话 + 自定义协议 Range） ---------- */
const {
  videoOpen, videoSrc, videoName, videoLoading, videoError,
  openVideo, closeVideo, onVideoReady, onVideoError,
} = useVideoPlayback({ isTauri, ensurePhotoKey, showError });

/* ---------- 4. 导入层 ---------- */
const {
  importing, importProgress, importStatus,
  importCurrent, importTotal,
  /* 新增耗时（供 QuantumProgressFlow 使用） */
  importElapsed,
  onImport,
  /* 卸载时取消进行中的原生导入（保留 WAL 续传） */
  abortImport,
} = usePhotoImport({
  photos, isTauri, ensurePhotoKey, showError, showToast,
  onPhotosImported,
});

/* ---------- 5. 导出层 ---------- */
const {
  showExportDialog, exportSelectedIds, exportToken, exportFormat, exportPath,
  exporting, exportProgress, exportStatus, exportCurrent, exportTotal,
  tokenCopied, nativeExportAvailable,
  openExportDialog, closeExportDialog, togglePhotoSelect, allPhotosSelected,
  toggleSelectAllPhotos, regenerateExportToken, copyExportToken, chooseExportPath,
  doExport,
} = usePhotoExport({
  photos, isTauri, ensurePhotoKey,
  showError, showExportDone, showCopied, showToast,
  catalogProvider: buildExportCatalog,
});

/* ---------- 5b. 查看器模态可访问性 ----------
 * 焦点契约：打开时把焦点移入查看器，关闭时归还给打开前的焦点元素；
 * 导出面板的焦点陷阱、Esc 与滚动锁由 CosmicOverlay 统一承担。 */
const viewerRef = ref<HTMLElement | null>(null);
/** 查看器根元素引用回传（子组件函数式 ref 落地） */
const setViewerEl = (el: HTMLElement | null): void => { viewerRef.value = el; };
/** 打开前的焦点元素（关闭时归还；元素可能已被虚拟滚动回收，focus 失败静默） */
let viewerReturnFocus: HTMLElement | null = null;

watch(viewer, async (open) => {
  if (open) {
    const active = document.activeElement;
    viewerReturnFocus = active instanceof HTMLElement ? active : null;
    await nextTick();
    viewerRef.value?.focus();
    return;
  }
  if (viewerReturnFocus) {
    viewerReturnFocus.focus();
    viewerReturnFocus = null;
  }
});

/** 查看器 Esc 关闭（焦点在查看器内才会触发；不误伤其它层） */
const onViewerKeydown = (e: KeyboardEvent) => {
  if (e.key !== "Escape") return;
  e.preventDefault();
  e.stopPropagation();
  closeViewer();
};

/* ---------- 6. 解析层 ---------- */
const {
  showParseDialog, parseFileName, parseFileData, parseFilePath, parseToken, parsing, parsedPhotos,
  // 感知：进度条状态（复用中枢初始化窗口进度条样式，非量子动画）
  fileLoading, fileLoadingPercent, fileLoadingMsg,
  parsingPercent, parsingMsg,
  /* Parsed Import：对话框内导入进度状态（复用导入/导出统一进度浮层） */
  importingParsed,
  openParseDialogWithPath, openParseDialogWithFile,
  closeParseDialog, chooseParseFile, doParse, importParsedPhotos,
} = usePhotoParse({
  photos, isTauri, ensurePhotoKey, showError, showToast,
  /* Parsed Import：复用导入状态 refs（对话框内实时反馈进度） */
  importProgress, importStatus, importElapsed,
  importCurrent, importTotal,
  onRestoreSettled,
});

/** 合并导入入口：照片/视频走导入层，选中的备份容器交由解析层打开解密对话框 */
const onImportEntry = () =>
  onImport({
    onContainerSelected: (source) =>
      typeof source === "string"
        ? openParseDialogWithPath(source)
        : openParseDialogWithFile(source),
  });

/** 解析文件输入是否就绪：桌面端要求路径，浏览器端要求文件数据 */
const parseFileReady = computed(() =>
  isTauri ? !!parseFilePath.value : !!parseFileData.value,
);

/* 解析对话框进度：读取 / 解密 / 导入三态统一走导入-导出共用进度浮层 */
const parseProgressVisible = computed(() =>
  fileLoading.value || parsing.value || importingParsed.value,
);
const parseProgress = computed(() => {
  if (fileLoading.value) {
    return {
      percent: fileLoadingPercent.value,
      label: fileLoadingMsg.value || "正在读取加密文件",
      current: 0,
      total: 0,
    };
  }
  if (parsing.value) {
    return {
      percent: parsingPercent.value,
      label: parsingMsg.value || "正在解密加密文件",
      current: 0,
      total: 0,
    };
  }
  return {
    percent: importProgress.value,
    label: importStatus.value || "正在还原",
    current: importCurrent.value,
    total: importTotal.value,
  };
});

/* ---------- 7. 删除层（依赖 usePhotoViewer 的 onView 用于非选择模式下的照片点击） ---------- */
const {
  selectMode, selectedPhotoIds, allSelected, deleting,
  toggleSelectAll, cancelSelectMode, toggleSelectMode, onDeleteSelected,
  onPhotoClick, onPhotoPointerDown, onPhotoPointerEnter,
  showDeleteConfirm, confirmDelete, cancelDeleteConfirm,
  cleanupDamaged,
} = usePhotoDelete({
  photos, isTauri,
  /* 视频走独立播放器；图片保持原图查看链路。 */
  onView: (ph) => {
    if (ph.mediaKind === "video") {
      void openVideo(ph);
      return;
    }
    void onView(ph);
  },
  showError, showToast,
  /* 选择/全选按当前分类视图收敛；分类归属清理为删除后的后台收尾 */
  viewIds: () => viewIds.value,
  viewCount: () => viewCount.value,
  onViewStructureChanged: markViewStructureChanged,
  onPhotosDeleted: removeAssignmentsForDeletedPhotos,
});

/* ---------- 7b. 损坏清理层（只清理内容层确定无法解密的记录） ---------- */
const {
  visible: repairVisible,
  stage: repairStage,
  confirming: repairConfirming,
  checked: repairChecked,
  damagedIds: repairDamagedIds,
  inconclusive: repairInconclusive,
  open: openRepair,
  runScan: rerunRepairScan,
  requestCleanup: requestRepairCleanup,
  cancelConfirm: cancelRepairConfirm,
  cleanup: runRepairCleanup,
  close: closeRepair,
} = usePhotoRepair({
  photos, isTauri, scanDamaged: scanDamagedPhotoMetaIds, cleanupDamaged, showError,
});

/** 解密失败提示条：用户可关闭；失败计数归零后重新允许提示 */
const repairHintDismissed = ref(false);
watch(failedCount, (n) => {
  if (n === 0) repairHintDismissed.value = false;
});

/* ---------- 7c. 分类交互（顶部栏筛选、右键归类、管理弹窗） ---------- */
const classifyAnchorRef = ref<HTMLElement | null>(null);
/** 选择栏归类锚点引用回传（子组件函数式 ref 落地） */
const setClassifyAnchor = (el: HTMLElement | null): void => { classifyAnchorRef.value = el; };
const showCategoryPicker = ref(false);
const showCategoryManager = ref(false);
const categoryPickerX = ref(0);
const categoryPickerY = ref(0);
const pickerMetaIds = ref<number[]>([]);
let pickerReturnFocus: HTMLElement | null = null;
const deleteCategoryTarget = ref<PhotoCategory | null>(null);
const showCategoryDeleteConfirm = ref(false);

const categoryPickerDisabled = computed(
  () => categoryLoadState.value !== "ready" || albumBusy.value,
);

/** 选区当前分类：全部一致才回显；混合/未归类为 null */
const pickerCurrentCategoryId = computed<string | null>(() => {
  const ids = pickerMetaIds.value;
  if (ids.length === 0) return null;
  const first = categoryOf(ids[0]) ?? null;
  return ids.every((id) => (categoryOf(id) ?? null) === first) ? first : null;
});
const pickerCanRemove = computed(() =>
  pickerMetaIds.value.some((id) => categoryOf(id) !== undefined),
);

/** 将分类筛选同步到照片数据层（resetScroll 用于分类切换） */
const applyCategoryView = (resetScroll: boolean): void => {
  const filter = photoCategoryFilter.value;
  const predicate = filter === "all"
    ? null
    : (metaId: number) => matchesFilter(filter, metaId);
  setViewFilter(predicate, { resetScroll });
};

const onCategorySelect = (id: string): void => {
  if (id !== "all" && categoryLoadState.value !== "ready") return;
  if (photoCategoryFilter.value === id) return;
  setPhotoCategoryFilter(id);
};
const onCategoryAdd = (): void => {
  if (categoryLoadState.value !== "ready") return;
  showCategoryManager.value = true;
};
const onCategoryRetry = (): void => {
  void retryPhotoCategories();
};
/** 媒体类型筛选：与分类筛选正交，仅切换视图索引 */
const onMediaFilterSelect = (kind: "all" | "image" | "video"): void => {
  setMediaFilter(kind);
};

const openCategoryPickerAt = (x: number, y: number, metaIds: number[]): void => {
  if (categoryLoadState.value !== "ready" || metaIds.length === 0) return;
  const active = document.activeElement;
  pickerReturnFocus = active instanceof HTMLElement ? active : null;
  pickerMetaIds.value = metaIds;
  categoryPickerX.value = x;
  categoryPickerY.value = y;
  showCategoryPicker.value = true;
};
const closeCategoryPicker = (): void => {
  if (!showCategoryPicker.value) return;
  showCategoryPicker.value = false;
  pickerMetaIds.value = [];
  const el = pickerReturnFocus;
  pickerReturnFocus = null;
  if (el && el.isConnected) el.focus();
};
const onPickerSelect = (categoryId: string): void => {
  const ids = pickerMetaIds.value;
  const active = photoCategoryFilter.value;
  closeCategoryPicker();
  void assignPhotoCategory(ids, categoryId);
  /* 归类会使照片离开当前分类/最近视图：立即退出选择模式，
     避免“已选但不可见”的照片被后续删除操作误伤。 */
  if (active === "recent" || (active !== "all" && active !== categoryId)) {
    cancelSelectMode();
  }
};
const onPickerRemove = (): void => {
  const ids = pickerMetaIds.value;
  const active = photoCategoryFilter.value;
  closeCategoryPicker();
  void assignPhotoCategory(ids, null);
  // 移出分类会让照片离开当前分类视图；最近视图则会回归，无需退出
  if (active !== "all" && active !== "recent") {
    cancelSelectMode();
  }
};
const onPickerManage = (): void => {
  closeCategoryPicker();
  showCategoryManager.value = true;
};

/** 选择栏批量归类：按已选条目映射 metaId */
const selectedMetaIds = (): number[] => {
  const selected = selectedPhotoIds.value;
  if (selected.size === 0) return [];
  const ids: number[] = [];
  for (const entry of photos.value) {
    if (selected.has(entry.id) && typeof entry.metaId === "number" && entry.metaId > 0) {
      ids.push(entry.metaId);
    }
  }
  return ids;
};
const onClassifySelected = (): void => {
  if (categoryPickerDisabled.value) return;
  const ids = selectedMetaIds();
  const rect = classifyAnchorRef.value?.getBoundingClientRect();
  if (ids.length === 0 || !rect) return;
  openCategoryPickerAt(rect.left + rect.width / 2 - 100, rect.top - 8, ids);
};

/** 右键单张归类：阻止原生菜单；选择模式下统一走批量入口 */
const onPhotoContextMenu = (event: MouseEvent, ph: PhotoEntry): void => {
  event.preventDefault();
  if (selectMode.value || categoryPickerDisabled.value) return;
  if (typeof ph.metaId !== "number" || ph.metaId <= 0) return;
  openCategoryPickerAt(event.clientX, event.clientY, [ph.metaId]);
};

/** Shift+F10 / ContextMenu 键：键盘可达的单张归类入口 */
const onPhotoKeydown = (event: KeyboardEvent, ph: PhotoEntry): void => {
  const isContextKey = event.key === "ContextMenu" || (event.shiftKey && event.key === "F10");
  if (!isContextKey) return;
  event.preventDefault();
  if (selectMode.value || categoryPickerDisabled.value) return;
  if (typeof ph.metaId !== "number" || ph.metaId <= 0) return;
  const rect = (event.currentTarget as HTMLElement).getBoundingClientRect();
  openCategoryPickerAt(rect.left + rect.width / 2, rect.top + rect.height / 2, [ph.metaId]);
};

/* 分类筛选变化：同步重建视图索引并回到顶部；退出选择模式，避免误删不可见照片。
   flush: 'sync' 保证索引失效与筛选值变更同一时刻生效，不留“旧索引 + 新筛选”窗口。 */
watch(photoCategoryFilter, (next, prev) => {
  if (next === prev) return;
  applyCategoryView(true);
  cancelSelectMode();
  closeCategoryPicker();
}, { flush: "sync" });

/* 归属/最近/分类定义变化：仅当当前不是“全部”时重建成员索引 */
watch(categoryDataVersion, () => {
  if (photoCategoryFilter.value !== "all") applyCategoryView(false);
}, { flush: "sync" });

/* 分类进入不可用态（锁定/读取失败）：关闭所有分类浮层，避免残留操作面 */
watch(categoryLoadState, (state) => {
  if (state === "ready") return;
  showCategoryPicker.value = false;
  showCategoryManager.value = false;
  showCategoryDeleteConfirm.value = false;
});

const onCreateCategory = (name: string): void => {
  void createPhotoCategory(name);
};
const onRenameCategory = (id: string, name: string): void => {
  void renamePhotoCategory(id, name);
};
const onCategoryDeleteRequest = (id: string): void => {
  const target = photoCategoryList.value.find((item) => item.id === id);
  if (!target) return;
  deleteCategoryTarget.value = target;
  showCategoryDeleteConfirm.value = true;
};
const categoryDeleteTitle = computed(() =>
  deleteCategoryTarget.value ? `删除分类「${deleteCategoryTarget.value.name}」` : "删除分类",
);
const categoryDeleteDesc = computed(() => {
  const target = deleteCategoryTarget.value;
  const count = target ? (categoryCounts.value.get(target.id) ?? 0) : 0;
  return count > 0
    ? `分类内 ${count} 张照片会离开该分类，照片本身不会被删除。`
    : "分类将删除，照片本身不会被删除。";
});
const confirmCategoryDelete = (): void => {
  const target = deleteCategoryTarget.value;
  showCategoryDeleteConfirm.value = false;
  deleteCategoryTarget.value = null;
  if (target) void deletePhotoCategory(target.id);
};
const cancelCategoryDelete = (): void => {
  showCategoryDeleteConfirm.value = false;
  deleteCategoryTarget.value = null;
};

/* ---------- 8. 防截屏保护层（应用级会话单例，界面只做状态映射与提示） ---------- */
/** 模板沿用既有命名：保护是否启用 */
const privacyMode = privacyEnabled;
/** 恢复对话框开关（隔离态下由按钮或错误码打开） */
const showPrivacyRecovery = ref(false);

/** 按钮禁用：处理中或凭证丢失（凭证丢失时无法关闭，须重启接管） */
const privacyButtonDisabled = computed(
  () => !isTauri || privacyBusy.value || privacyTokenLost.value,
);
/** 按钮提示：如实反映当前能力状态，隔离态引导进入修复 */
const privacyTip = computed(() => {
  if (!isTauri) return "防截屏保护仅在桌面端生效";
  if (privacyBusy.value) return "正在变更保护状态";
  if (privacyQuarantined.value) return "保护状态异常，点击修复";
  if (privacyTokenLost.value) return "会话凭证丢失，重启应用可重新接管";
  return privacyMode.value ? "关闭防截屏" : "开启防截屏";
});

/**
 * 切换保护：按钮语义随状态（隔离态点击进入修复）
 * 错误码到提示的映射集中在此处，会话层不含任何界面文案。
 */
const onPrivacyToggle = async () => {
  if (privacyQuarantined.value) {
    showPrivacyRecovery.value = true;
    return;
  }
  const outcome = await togglePrivacy();
  if (outcome.ok) {
    showToast(privacyMode.value ? "防截屏保护已开启" : "防截屏保护已关闭");
    return;
  }
  switch (outcome.code) {
    case "PRIVACY_QUARANTINED":
      showPrivacyRecovery.value = true;
      break;
    case "PRIVACY_ROLLED_BACK":
      showError("保护失败，已还原到变更前状态");
      break;
    case "PRIVACY_TRANSITION_SUPERSEDED":
      showError("操作已被新的状态变更取代");
      break;
    case "PRIVACY_TOKEN_MISSING":
    case "PRIVACY_TOKEN_INVALID":
      showError("会话凭证丢失，重启应用可重新接管");
      break;
    case "PRIVACY_LEASE_HELD":
      showError("已有待确认的关闭操作，请稍后重试");
      break;
    case "PRIVACY_IPC_FAILED":
      showError("保护服务暂不可用，请稍后重试");
      break;
    case "RATE_LIMITED":
      showError("操作过于频繁，请稍后再试");
      break;
    case "PRIVACY_BUSY":
      // 连击由单飞与状态机兜住，静默
      break;
    default:
      showError("防截屏保护操作失败，请重试");
  }
};

/** 恢复对话框：立即修复（隔离对账） */
const doPrivacyReconcile = async () => {
  const outcome = await reconcilePrivacySession();
  if (outcome.ok) {
    showPrivacyRecovery.value = false;
    showToast(privacyMode.value ? "防截屏保护已修复" : "残留保护已清除");
    return;
  }
  showError("修复失败，请重试或重启应用");
};

/* ---------- 9. 交互层（卡片指针光晕，共享实现：存签/钥域/拾光同一 composable） ---------- */
const { onCardMove, onCardLeave, cancel: cancelShine } = useCardShine();

/* ===== 生命周期总管家（onMounted / onUnmounted） ===== */

/** 网格滚动容器引用回传（虚拟滚动布局测量由数据层持有 scrollRef） */
const setScrollEl = (el: HTMLElement | null): void => { scrollRef.value = el; };

/**
 * 初始化生命周期：
 *   - 注册窗口失焦/聚焦事件（查看器模糊控制）
 *   - 启动虚拟滚动布局测量 + ResizeObserver（由 usePhotoData.initVirtualScroll 封装）
 *   - 首批照片入场动画 1.5s 后禁用（避免虚拟滚动新进入项重播闪烁）
 *   - 安全前置校验闸门：isModuleReady + ensurePhotoKey 通过后才加载数据
 *   - 浏览器模式降级：使用占位密钥（仅本地演示）
 */
const initLifecycle = () => {
  window.addEventListener("blur", onBlur);
  window.addEventListener("focus", onFocus);

  // 保护会话接管（应用级单例，单飞幂等）：判定待采纳后取得关闭保护所需凭证；
  // 失败不阻断模块加载——状态不可知时按钮按不可用处理
  ensurePrivacyAdopted().catch((e) => {
    console.warn("[privacy] 会话接管失败", e);
  });

  // 虚拟滚动布局初始化收敛至数据层（initVirtualScroll 内部完成 updateLayout + ResizeObserver 注册）
  initVirtualScroll();

  // 安全前置校验闸门：模块密钥已由 MainView 登录时缓存到 keyManager 会话，直接读取。
  // 未就绪时不加载；必须写入 loadError —— 静默跳过会让空列表被误读为「暂无照片」，
  //   用户无从得知真实原因，也没有任何恢复入口。
  if (isTauri) {
    if (isModuleReady("photo") && ensurePhotoKey()) {
      /* 分类索引与照片列表并行加载：分类失败不阻断照片列表 */
      void loadPhotoCategories();
      void loadPhotos().catch((e) => {
        console.warn("[photo] 装载异常", e);
        loadError.value = "照片列表加载失败，请重试";
      });
    } else {
      console.warn("[photo] 模块密钥不可用，跳过加载（应由安全管理验证后进入拾光）");
      loadError.value = "模块密钥不可用：请返回安全管理验证后重新进入拾光";
    }
  } else {
    // 浏览器模式没有 Tauri worker，无法在密钥不出渲染进程的前提下导入/解密
    console.warn("[photo] 浏览器模式不提供加密相册功能");
  }
};

/**
 * 清理生命周期：
 *   - 移除窗口事件监听
 *   - 取消进行中的导入（中止投喂 + WAL 续传收尾）
 *   - 取消 rafThrottle 未触发的回调（防止卸载后状态写入空组件）
 *   - 销毁虚拟滚动 ResizeObserver（由 usePhotoData.destroyVirtualScroll 封装）
 *   - 释放查看器 Blob URL（由 usePhotoViewer.cleanup 封装）
 *   - 释放浏览器模式照片 Blob URL
 *   - 清空照片数组释放引用 + 主动触发 V8 Major GC
 *   - 清零模块子密钥（全局密钥由 keyManager 统一管理）
 *
 * 不在卸载时改动防截屏保护：保护是应用级能力，不由模块生命周期驱动。
 */
const cleanupLifecycle = () => {
  window.removeEventListener("blur", onBlur);
  window.removeEventListener("focus", onFocus);

  // 取消进行中的导入：中止投喂新文件，已提交批次收尾并保留 WAL 续传
  abortImport();

  // 取消 rafThrottle 未触发的回调
  onScroll.cancel();
  cancelShine();

  // 取消去抖中未触发的可视区解密批次（防止卸载后写状态）
  cancelPendingDecrypt();

  // 分类层：停止提示回写；在途保存仍由存储层完成落盘
  disposePhotoCategories();

  // 销毁虚拟滚动（释放 ResizeObserver）
  destroyVirtualScroll();

  // 释放查看器 Blob URL
  cleanupViewer();

  // 释放浏览器模式的 Blob URL
  for (const ph of photos.value) {
    if (ph.blobUrl) URL.revokeObjectURL(ph.blobUrl);
  }

  // 释放缩略图 Blob URL（数据层统一遍历，与生成点成对）
  releaseThumbUrls();

  // 清空照片数组释放引用 + 主动触发 V8 Major GC
  // 数万照片记录在 Vue 响应式系统中持有大量依赖关系，仅清空数组才能让
  // GC 回收整条记录对象图（PhotoEntry + meta + rawBytes + thumb）。
  photos.value = [];

  // 模块子密钥由 worker 托管并在锁定/登出时统一清除

  // 主动触发 GC（dev 环境跳过，仅 release 模式生效）
  tryGc();
};

onMounted(initLifecycle);
onUnmounted(cleanupLifecycle);

/* ===== 弹窗清理守卫（页面覆盖防护） =====
 * 切换模块时同步关闭所有 Teleport 弹窗，杜绝残留覆盖。
 * 各弹窗状态由对应 composable 管理，此处仅调用清理函数。 */
useModuleDialogGuard("photos", () => {
  viewer.value = false;
  showExportDialog.value = false;
  showParseDialog.value = false;
  // 删除确认弹窗随模块切换一并关闭，杜绝残留遮挡
  showDeleteConfirm.value = false;
  // 分类浮层与弹窗同样随模块切换关闭（选择器为 body 级 Teleport）
  showCategoryPicker.value = false;
  showCategoryManager.value = false;
  showCategoryDeleteConfirm.value = false;
});
</script>

<style scoped>
.photo-album { width: 100%; height: 100%; display: flex; flex-direction: column; gap: 14px; overflow: hidden; position: relative; }

/* 照片区外壳：为恢复条提供定位锚，自身完整占满剩余高度；
   恢复条不参与其布局，网格始终拿到全部可用高度 */
.masonry-shell {
  position: relative;
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

/* 恢复条浮层：绝对定位在照片区顶部居中，宽度随内容收敛；
   出现/消失不改变网格高度与滚动位置，也不挤压任何照片内容 */
.photo-recover-banner {
  position: absolute;
  top: 10px;
  left: 0;
  right: 0;
  z-index: 30;
  width: fit-content;
  max-width: calc(100% - 20px);
  margin-inline: auto;
}
</style>
