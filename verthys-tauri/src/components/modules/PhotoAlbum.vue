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

  防截屏保护不在本目录：它是应用级能力，状态与凭证由 session/privacy-session
  单例持有（模块挂载只做状态映射与提示，卸载不关闭保护）。
-->
<template>
  <div class="photo-album reveal-host" :class="{ 'is-entering': entering }">
    <!-- 瞬时提示（错误/导出完成/复制/状态）统一由全局 ToastLayer 渲染（App 根节点单点挂载，--z-toast 最高层） -->

    <!-- 顶部栏：星野导航带（半透明无框；星野底板与溶解边界由 StarlitSky 承担） -->
    <div class="album-top starlit-bar module-reveal">
      <StarlitSky :seed="11" />
      <!-- 分类栏：导航带内部左侧起排，整段宽度不超过导航栏内容宽度的一半；
           超出部分隐藏，滚轮在轨道上横向切出 -->
      <PhotoCategoryBar
        class="album-cats"
        :items="categoryBarItems"
        :active-id="photoCategoryFilter"
        :disabled="!isTauri"
        :add-disabled="categoryBarDisabled || albumBusy"
        :error-text="categoryBarError"
        :error-retryable="categoryErrorRetryable"
        @select="onCategorySelect"
        @add="onCategoryAdd"
        @retry="onCategoryRetry"
      />
      <div class="top-right">
        <!-- 顶栏图标键：全部走共享 ActionButton（几何 .btn-icon 单源）；皮肤按语义分流 ——
             常规操作为 .btn-primary，删除为 .btn-destructive（同族赤势皮肤）。
             三态与图标口径均来自全局，本地只挂状态类，不再重复声明尺寸与肤色 -->
        <ActionButton
          primary
          class="privacy-btn"
          :class="{ 'is-busy': privacyBusy }"
          :disabled="privacyButtonDisabled"
          :aria-label="privacyTip"
          v-tip="privacyTip"
          @click="onPrivacyToggle"
        >
          <!-- 状态图标随开关切换：开启=保护生效（睁眼），关闭=保护关闭（划斜线眼）；
               两枚图标绝对定位交叉淡入，切换不产生布局抖动 -->
          <template #icon>
            <span class="privacy-ico">
              <transition name="privacy-ico">
                <svg v-if="privacyMode" key="guarded" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
                <svg v-else key="unguarded" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>
              </transition>
            </span>
          </template>
        </ActionButton>
        <ActionButton
          primary
          class="export-top-btn"
          :disabled="photos.length === 0 || albumBusy"
          aria-label="导出加密照片"
          v-tip="'导出加密照片'"
          @click="openExportDialog"
        >
          <template #icon>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
          </template>
        </ActionButton>
        <ActionButton
          primary
          class="export-top-btn"
          :disabled="albumBusy"
          aria-label="解析加密文件并导入"
          v-tip="'解析加密文件并导入'"
          @click="openParseDialog"
        >
          <template #icon>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
          </template>
        </ActionButton>
        <!-- 导入键：图标位取组件自带的加号语义；导入中由组件加载态替换为旋转指示器
             （进度由悬浮提示与中枢覆盖层承担） -->
        <ActionButton
          primary
          class="import-top-btn"
          :loading="importing"
          :disabled="albumBusy"
          :aria-label="importing ? `正在导入照片 ${importProgress}%` : '导入照片'"
          v-tip="importing ? `正在加密 ${importProgress}%` : '导入照片'"
          @click="onImport"
        />
        <!-- 选择入口与同排主键同出一体（同圆角 / 同半透明键面 / 同势隙线）：
             顶栏键只负责调出/收起选择模式，归类与删除由下方选择栏各自承担 -->
        <ActionButton
          primary
          class="select-top-btn"
          :disabled="albumBusy && !selectMode"
          :aria-label="selectMode ? '退出选择' : '选择照片'"
          v-tip="selectMode ? '退出选择' : '选择照片'"
          @click="toggleSelectMode"
        >
          <template #icon>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="m3.5 3.5 7.07 16.97 2.51-7.39 7.39-2.51z"/></svg>
          </template>
        </ActionButton>
      </div>
    </div>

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
      <div
        class="masonry-scroll"
        :class="{ 'is-selecting': selectMode }"
        ref="scrollRef"
        @scroll="onScroll"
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
            :class="{ selected: selectMode && selectedPhotoIds.has(ph.id) }"
            :style="[ph._style, { '--reveal-delay': revealDelayOf(vi) + 'ms' }]"
            role="button"
            tabindex="0"
            :aria-label="ph.animated ? `${ph.name || '照片'}，动图` : (ph.name || '照片')"
            :aria-pressed="selectMode ? selectedPhotoIds.has(ph.id) : undefined"
            @mousemove="onCardMove($event)"
            @mouseleave="onCardLeave($event)"
            @pointerdown="onPhotoPointerDown(ph, $event)"
            @pointerenter="onPhotoPointerEnter(ph, $event)"
            @click="onPhotoClick(ph, $event)"
            @contextmenu.prevent="onPhotoContextMenu($event, ph)"
            @keydown="onPhotoKeydown($event, ph)"
            @keydown.enter.prevent="onPhotoClick(ph)"
            @keydown.space.prevent="onPhotoClick(ph)"
          >
            <!-- 文字清晰度铁律：文字层（overlay）与图像层平级分离——
                 图像层只保留静态滤镜，
                 文字祖先链上无 filter / 3D 变换 / 缩放，恒走静态栅格化清晰路径。 -->
            <div class="photo-card glass reveal-item">
              <div class="photo-thumb" :style="{ backgroundImage: ph.thumb }"></div>
              <span v-if="ph.animated" class="photo-anim-badge">动图</span>
              <div class="photo-overlay">
                <span class="photo-name">{{ ph.name }}</span>
                <span class="photo-size">{{ ph.size }}</span>
              </div>
              <div class="photo-shine"></div>
            </div>
          </div>
        </div>
      </div>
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
    <div
      v-if="viewer"
      ref="viewerRef"
      class="viewer"
      :class="{ blurred: viewerBlurred }"
      role="dialog"
      aria-modal="true"
      :aria-label="viewerName ? `预览：${viewerName}` : '照片预览'"
      tabindex="-1"
      @click="closeViewer"
      @keydown="onViewerKeydown"
    >
      <div class="viewer-content" :style="{ '--viewer-scale': viewerScale }" @click.stop @wheel.prevent="onViewerWheel">
        <img
          v-if="viewerSrc"
          class="viewer-image"
          :class="{ dragging: viewerDragging }"
          :src="viewerSrc"
          decoding="async"
          :alt="viewerName || '照片预览'"
          draggable="false"
          :style="{ transform: `translate(${viewerOffsetX}px, ${viewerOffsetY}px) scale(${viewerScale})`, cursor: viewerDragging ? 'grabbing' : viewerScale > 1 ? 'grab' : 'default' }"
          @mousedown="onViewerMouseDown"
          @dblclick.prevent="onViewerDoubleClick"
        />
        <!-- 原图准备中：仅统一加载环；原图本身即解密产物，不设缩略图占位 -->
        <CosmicRingLoader v-else-if="viewerLoading" />
      </div>
    </div>

    <!-- 导出对话框：复用全局弹窗外壳与 kv-* 内容词汇；
         两栏工作台只保留选片网格与配置分组这类业务结构 -->
    <CosmicOverlay
      :show="showExportDialog"
      width="min(880px, calc(100vw - 48px))"
      :backdrop-close="!exporting"
      aria-labelledby="photo-export-title"
      @close="closeExportDialog"
    >
      <div class="ed-head">
        <div class="kv-title" id="photo-export-title">导出加密照片</div>
        <span class="ed-count">已选 <b>{{ exportSelectedIds.size }}</b> / {{ photos.length }}</span>
      </div>

      <div class="ed-stage">
        <div class="ed-body" :inert="exporting">
          <!-- 左栏：选片（工具条 + 自适应网格，滚动收敛在栏内） -->
          <div class="ed-pane ed-pane--gallery">
            <div class="ed-gallery-bar">
              <button class="ed-mini-btn" @click="toggleSelectAllPhotos" :disabled="exporting">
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
                  :class="{ selected: exportSelectedIds.has(ph.id) }"
                  role="button"
                  tabindex="0"
                  :aria-pressed="exportSelectedIds.has(ph.id)"
                  :aria-label="ph.name || '照片'"
                  @click="togglePhotoSelect(ph.id)"
                  @keydown.enter.prevent="togglePhotoSelect(ph.id)"
                  @keydown.space.prevent="togglePhotoSelect(ph.id)"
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
                <label class="ed-seg-item" :class="{ active: exportFormat === 'single' }">
                  <input type="radio" v-model="exportFormat" value="single" :disabled="exporting" />
                  <span>单文件</span>
                </label>
                <label class="ed-seg-item" :class="{ active: exportFormat === 'multiple' }">
                  <input type="radio" v-model="exportFormat" value="multiple" :disabled="exporting" />
                  <span>多文件</span>
                </label>
                <label v-if="nativeExportAvailable" class="ed-seg-item" :class="{ active: exportFormat === 'original' }">
                  <input type="radio" v-model="exportFormat" value="original" :disabled="exporting" />
                  <span>原图</span>
                </label>
              </div>
              <p class="kv-hint">{{ exportFormat === 'single' ? '全部照片打包为一个 .venc 文件' : exportFormat === 'multiple' ? '每张照片导出为独立 .venc 文件' : '导出解密后的原图' }}</p>
            </div>

            <!-- 令牌（原图明文导出不需要） -->
            <div v-if="exportFormat !== 'original'" class="ed-group">
              <span class="kv-section-label">令牌</span>
              <div class="ed-token-display">
                <input
                  class="ed-token-code"
                  v-model="exportToken"
                  :disabled="exporting"
                  spellcheck="false"
                  autocomplete="off"
                  aria-label="导出令牌（可编辑自定义）"
                  v-tip="'可直接编辑为自定义令牌'"
                />
                <div class="ed-token-actions">
                  <button class="ed-token-btn ed-token-btn--spin" @click="regenerateExportToken" :disabled="exporting" v-tip="'重新生成'">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
                  </button>
                  <button class="ed-token-btn" :class="{ 'is-copied': tokenCopied }" @click="copyExportToken" v-tip="'复制'">
                    <svg v-if="tokenCopied" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                    <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                  </button>
                </div>
              </div>
              <p class="kv-hint">256-bit · 无此令牌无法解密导出文件</p>
            </div>

            <div class="ed-group">
              <span class="kv-section-label">保存到</span>
              <button class="ed-path" type="button" @click="chooseExportPath" :disabled="exporting">
                <span class="ed-path-text">{{ exportPath }}</span>
                <svg class="ed-path-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
              </button>
            </div>
          </div>
        </div>

        <!-- 导出进度：复用导入照片同一进度浮层（QuantumProgressFlow + ProgressStatusLine），
             以工作区为锚点居中呈现；只覆盖选片/配置区，标题与动作区保持可见 -->
        <ImportProgressOverlay
          :visible="exporting"
          :percent="exportProgress"
          :status-label="exportStatus || '正在导出'"
          :status-current="exportCurrent"
          :status-total="exportTotal"
          :compact="false"
          :show-meta="false"
        />
      </div>

      <div class="kv-actions ed-actions">
        <span class="kv-summary">
          <template v-if="!exporting">
            <template v-if="!exportPath">尚未选择保存位置</template>
            <template v-else>{{ exportSelectedIds.size }} 张 · {{ exportFormat === 'single' ? '单文件' : exportFormat === 'multiple' ? '多文件' : '原图' }} · {{ exportFormat === 'original' ? '明文' : 'AES-256' }}</template>
          </template>
        </span>
        <button class="btn btn-neutral btn-compact" @click="closeExportDialog" :disabled="exporting">取消</button>
        <button
          class="btn btn-primary btn-compact"
          @click="doExport"
          :disabled="exporting || exportSelectedIds.size === 0 || !exportPath"
        >
          {{ exporting ? '导出中…' : '开始导出' }}
        </button>
      </div>

    </CosmicOverlay>

    <!-- 解析对话框（复用子密钥验证窗口 CosmicOverlay + kv-* 样式） -->
    <!-- 进度态统一复用导入/导出进度浮层；底层保留当前表单或解析结果并置为 inert，
         使读取、解密、导入三个阶段与照片导入/导出保持同一排版与实现 -->
    <CosmicOverlay :show="showParseDialog" width="420px" @close="closeParseDialog">
      <div class="kv-title">解析加密文件</div>
      <div class="kv-desc">选择 .venc 文件并输入加密令牌以还原照片</div>
      <div class="parse-stage">
        <div class="parse-base" :inert="parseProgressVisible">
          <!-- 解析结果区（有结果且非读取/解析中）→ 预览 + 导入按钮 -->
          <div v-if="parsedPhotos.length > 0 && !fileLoading && !parsing" class="parse-result">
            <div class="parse-result-title">已解析 {{ parsedPhotos.length }} 张照片</div>
            <div class="parse-preview-grid">
              <div v-for="(ph, i) in parsedPhotos" :key="i" class="parse-preview-item">
                <div class="parse-preview-thumb" :style="{ backgroundImage: ph.thumb }"></div>
                <span class="parse-preview-name">{{ ph.name }}</span>
              </div>
            </div>
            <div class="kv-actions">
              <button class="btn btn-primary btn-compact" @click="importParsedPhotos">导入到拾光</button>
            </div>
          </div>
          <!-- 初始态：文件选择行 + 令牌输入框 + 开始解析按钮 -->
          <template v-else>
            <div class="parse-file-row">
              <input class="kv-input parse-file-input" :value="parseFileName" readonly placeholder="请选择 .venc 文件" />
              <button class="parse-browse-btn" @click="chooseParseFile" v-tip="'打开文件'" aria-label="打开文件">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="m6 14 1.45-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.55 6a2 2 0 0 1-1.94 1.5H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.93a2 2 0 0 1 1.66.9l.82 1.2a2 2 0 0 0 1.66.9H18a2 2 0 0 1 2 2v2"/></svg>
              </button>
            </div>
            <div style="height: 12px;"></div>
            <input class="kv-input parse-token-input" v-model="parseToken" autocomplete="off" spellcheck="false" placeholder="请输入密钥" />
            <div class="kv-actions">
              <button class="btn btn-primary btn-compact" @click="doParse" :disabled="(isTauri ? !parseFilePath : !parseFileData) || !parseToken">
                开始解析
              </button>
            </div>
          </template>
        </div>

        <ImportProgressOverlay
          :visible="parseProgressVisible"
          :percent="parseProgress.percent"
          :status-label="parseProgress.label"
          :status-current="parseProgress.current"
          :status-total="parseProgress.total"
          :compact="false"
          :show-meta="false"
        />
      </div>
    </CosmicOverlay>

    <!-- 选择模式操作栏：固定宽度悬浮操作带 —— 内容整体居中，依次为
         全选 / 已选计数 / 归类图标键 / 删除图标键 / 取消图标键；星野只作内部装饰 -->
    <div v-if="selectMode" class="select-bar starlit-bar">
      <StarlitSky :seed="23" />
      <!-- 全选为纯文本开关：指示格承担选中态，不套按钮外框 -->
      <button class="select-all" type="button" @click="toggleSelectAll">
        <span class="select-all-box" :class="{ 'is-checked': allSelected }" aria-hidden="true">
          <svg v-if="allSelected" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
        </span>
        {{ allSelected ? '取消全选' : '全选' }}
      </button>
      <span class="select-count">
        已选 <strong>{{ selectedPhotoIds.size }}</strong> / {{ viewCount }} 张
      </span>
      <div class="select-bar-actions">
        <span ref="classifyAnchorRef" class="classify-anchor">
          <ActionButton
            class="select-classify-btn"
            primary
            aria-label="归类选中照片"
            v-tip="'归类'"
            :disabled="selectedPhotoIds.size === 0 || categoryPickerDisabled"
            @click="onClassifySelected"
          >
            <template #icon>
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M20.59 13.41 13.42 20.58a2 2 0 0 1-2.83 0L2 12V4a2 2 0 0 1 2-2h8l8.59 8.59a2 2 0 0 1 0 2.82z"/><circle cx="7" cy="7" r="1.2"/></svg>
            </template>
          </ActionButton>
        </span>
        <ActionButton
          class="select-delete-btn"
          variant="destructive"
          aria-label="删除选中照片"
          v-tip="'删除'"
          :disabled="selectedPhotoIds.size === 0"
          @click="onDeleteSelected"
        >
          <template #icon>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>
          </template>
        </ActionButton>
        <ActionButton
          class="select-cancel-btn"
          variant="neutral"
          aria-label="退出选择模式"
          v-tip="'取消'"
          @click="cancelSelectMode"
        >
          <template #icon>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
          </template>
        </ActionButton>
      </div>
    </div>

    <!-- 删除二次确认弹窗（复用全局 ConfirmDelete，与存签/清藏的删除确认一致） -->
    <ConfirmDelete
      :show="showDeleteConfirm"
      @confirm="confirmDelete"
      @cancel="cancelDeleteConfirm"
    />

    <!-- 损坏清理对话框：扫描 → 结果 → 二次确认 → 删除（不可逆） -->
    <CosmicOverlay :show="repairVisible" width="520px" aria-labelledby="pa-repair-title" @close="closeRepair">
      <div class="kv-title" id="pa-repair-title">清理无法解密的照片</div>
      <div class="kv-desc">
        扫描会逐条校验照片元数据；只有内容层认证失败的记录才会被判定为损坏。
        模块密钥未解锁、读取超时等无法判定的记录不会计入，也不会被删除。
      </div>

      <div class="repair-state" role="status" aria-live="polite">
        <template v-if="repairStage === 'scanning'">正在扫描照片记录…</template>
        <template v-else-if="repairStage === 'cleaning'">正在删除损坏记录…</template>
        <template v-else-if="repairStage === 'scanned'">
          <p>
            共检查 <b>{{ repairChecked }}</b> 张照片，发现
            <b>{{ repairDamagedIds.length }}</b> 条无法解密的记录。
          </p>
          <p v-if="repairInconclusive > 0" class="kv-note">
            另有 {{ repairInconclusive }} 条暂时无法判定，已跳过（不会删除）。
          </p>
          <p v-if="repairDamagedIds.length > 0" class="kv-error">
            删除不可恢复：这些记录的密文只能用已随旧库删除的旧模块密钥解开。
          </p>
          <p v-else class="kv-note">未发现确定损坏的记录。</p>
        </template>
      </div>

      <div class="kv-actions">
        <button
          class="btn btn-neutral btn-compact"
          :disabled="repairStage === 'scanning' || repairStage === 'cleaning'"
          @click="rerunRepairScan"
        >
          重新扫描
        </button>
        <button
          class="btn btn-neutral btn-compact"
          :disabled="repairStage === 'scanning' || repairStage === 'cleaning'"
          @click="closeRepair"
        >
          关闭
        </button>
        <template v-if="repairConfirming">
          <button class="btn btn-neutral btn-compact" @click="cancelRepairConfirm">取消</button>
          <button
            class="btn btn-destructive btn-compact"
            :disabled="repairStage !== 'scanned'"
            @click="runRepairCleanup"
          >
            确认永久删除 {{ repairDamagedIds.length }} 条
          </button>
        </template>
        <button
          v-else
          class="btn btn-destructive btn-compact"
          :disabled="repairStage !== 'scanned' || repairDamagedIds.length === 0"
          @click="requestRepairCleanup"
        >
          删除损坏记录{{ repairDamagedIds.length > 0 ? ` (${repairDamagedIds.length})` : '' }}
        </button>
      </div>
    </CosmicOverlay>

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
/**
 *   1. 装配 composable（applyDependencies）
 *   2. 调度生命周期（initLifecycle / cleanupLifecycle）
 *   3. 安全前置校验闸门（isModuleReady + ensurePhotoKey）
 *   4. 渲染模板
 *
 * 业务逻辑零侵入：所有加密/解密、verthys 读写、数据处理、交互逻辑均下沉至
 * composables/photo-album/ 分层目录，入口仅通过依赖注入装配。
 */
import { onMounted, onUnmounted, computed, ref, watch, nextTick, defineAsyncComponent } from "vue";
import { isModuleReady } from "../../lib/util/keyManager";
import { tryGc } from "../../utils/fs/gc";
import StarlitSky from "../common/cosmic/StarlitSky.vue";
import CosmicRingLoader from "../common/cosmic/CosmicRingLoader.vue";
import CosmicEmpty from "../common/cosmic/CosmicEmpty.vue";
import ConfirmDelete from "../common/verthys-ui/ConfirmDelete.vue";
import StatusBanner, { type BannerAction } from "../common/feedback/StatusBanner.vue";
import ActionButton from "../common/verthys-ui/ActionButton.vue";
import VirtualCardGrid from "../common/verthys-ui/VirtualCardGrid.vue";
import PhotoCategoryBar from "./photo/PhotoCategoryBar.vue";
import PhotoCategoryPicker from "./photo/PhotoCategoryPicker.vue";
import type { PhotoEntry } from "../../composables/photo-album/types";
import type { PhotoCategory } from "../../lib/photo/photo_category_model";

/** 顶部导航栏分类项（与 PhotoCategoryBar 的展示契约一致） */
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
import { usePhotoParse } from "../../composables/photo-album/usePhotoParse";
import { usePhotoDelete } from "../../composables/photo-album/usePhotoDelete";
import { usePhotoRepair } from "../../composables/photo-album/usePhotoRepair";
import { usePhotoCategories } from "../../composables/photo-album/usePhotoCategories";
import { usePhotoCatalogTransfer } from "../../composables/photo-album/usePhotoCatalogTransfer";
import { useCardShine } from "../../composables/ui/useCardShine";
import { useModuleDialogGuard } from "../../composables/app/useModuleDialogGuard";
import { useModuleEntrance, revealDelayOf } from "../../composables/ui/useModuleEntrance";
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

/** 空态文案：全库为空 vs 当前分类/最近为空 */
const emptyText = computed(() => {
  if (photoCategoryFilter.value === "recent") return "最近暂无照片";
  if (photoCategoryFilter.value !== "all") return "此分类暂无照片";
  return "暂无照片";
});
const emptyHint = computed(() =>
  photoCategoryFilter.value === "all" ? "点击「导入照片」添加" : "",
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
  openParseDialog, closeParseDialog, chooseParseFile, doParse, importParsedPhotos,
} = usePhotoParse({
  photos, isTauri, ensurePhotoKey, showError, showToast,
  /* Parsed Import：复用导入状态 refs（对话框内实时反馈进度） */
  importProgress, importStatus, importElapsed,
  importCurrent, importTotal,
  onRestoreSettled,
});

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
  photos, isTauri, onView, showError, showToast,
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

/** 选片虚拟网格的稳定键（照片内存 id 会话内唯一，禁止退回 index 键） */
const photoIdKey = (ph: PhotoEntry): number => ph.id;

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

/* 顶部栏：星野导航带仅承载布局（无边框/圆角/投影 —— 底板与左右溶解边界由 StarlitSky 承担） */
.album-top { display: flex; align-items: center; gap: 12px; padding: 10px 16px; flex-shrink: 0; }
/* 入场编排已收敛到全局「模块步入编排」（入口根为步入窗口宿主：顶栏为
   常显元素 [.module-reveal]、照片卡片为内容条目 [.reveal-item]）；
   入场一律只走不透明度 —— 顶栏/选择栏/弹窗都承载文字，位移会让字形抗锯齿
   在合成层与主层之间跳变（观感为"模糊再变清晰"）。本文件不得定义入场关键帧。 */
/* 分类栏：导航带内部左侧起排；整段（轨道 + “+ 分类”）不超过导航内容宽度的 50%。
   空间不足时只压缩分类区，右侧动作键不收缩 */
.album-cats { flex: 0 1 auto; min-width: 0; max-width: 50%; }
.top-right { display: flex; gap: 8px; align-items: center; margin-left: auto; flex: none; }
/* 顶栏图标键的状态与色相：几何（正方形 + 图标口径）与皮肤（主键 / 破坏键同族
   势隙线）全部来自全局 .btn-icon / .btn-primary / .btn-destructive 与共享
   ActionButton，本节不得声明尺寸与肤色 */
/* 双状态图标叠放容器：两枚图标绝对定位交叉淡入，切换不产生布局抖动 */
.privacy-ico { position: relative; display: block; width: 13px; height: 13px; }
.privacy-ico svg { position: absolute; inset: 0; width: 13px; height: 13px; }
.privacy-ico-enter-active, .privacy-ico-leave-active { transition: opacity 0.18s var(--ease); }
.privacy-ico-enter-from, .privacy-ico-leave-to { opacity: 0; }
/* 顶栏图标键的样式一律来自全局：主键（.btn-primary）与破坏性皮肤
   （.btn-destructive）同出一体，圆角/几何/三态全部单源；本节只保留整排
   共用的禁用态降级，不注入任何额外肤色、遮罩层或位移 —— 键与键之间的
   差异只有图标本身（隐私键的睁眼/闭眼、选择键的指针箭头） */
/* 禁用态：整排同口径（含破坏键 — 禁用时统一收敛为中性灰，
   不让危险色在不可用状态下继续发声）；隐私键处理中（.is-busy）不降级，
   避免快速开关时按钮在禁用与可用之间闪烁（光标与悬浮提示已表达处理中） */
.export-top-btn:disabled, .import-top-btn:disabled, .select-top-btn:disabled,
.export-top-btn:disabled:hover, .import-top-btn:disabled:hover, .select-top-btn:disabled:hover,
.privacy-btn:disabled:not(.is-busy), .privacy-btn:disabled:not(.is-busy):hover {
  opacity: 0.35; cursor: not-allowed;
  border-color: var(--border-glass);
  background: rgba(var(--bg-tertiary-rgb), 0.62);
  color: var(--text-muted);
}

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

/* 选择模式操作栏：固定宽度悬浮操作带 —— 内容整体居中，依次为
   全选 / 已选计数 / 归类图标键 / 删除图标键 / 取消图标键；左右两端由本栏圆角收束。
   星野底板置空，只保留星点/星云 */
.select-bar {
  position: absolute; bottom: 14px; left: 50%; transform: translateX(-50%); z-index: 30;
  display: flex; align-items: center; justify-content: center; gap: 10px;
  width: fit-content; min-width: 308px; max-width: calc(100% - 28px);
  padding: 6px 16px;
  border: 1px solid var(--border-glass);
  border-radius: var(--radius);
  background: linear-gradient(180deg, rgba(13, 17, 27, 0.94), rgba(10, 13, 21, 0.9));
  overflow: hidden;
  --bar-surface: transparent;
  animation: select-bar-enter 0.3s var(--ease) both;
}
/* 仅淡入：水平居中由元素自身的静态 transform 承担，动画不再叠加位移 */
@keyframes select-bar-enter { from { opacity: 0; } to { opacity: 1; } }

/* 全选：纯文本开关（无外框），选中态由指示格承担 */
.select-all {
  display: inline-flex; align-items: center; gap: 7px;
  padding: 0; border: 0; background: none;
  color: var(--text-secondary); font-size: 11px; font-family: var(--font); letter-spacing: 0.5px;
  cursor: pointer;
  transition: color var(--dur-fast) var(--ease);
}
.select-all:hover, .select-all:focus-visible { color: var(--text-primary); }
.select-all:focus-visible { outline: none; }
.select-all-box {
  flex: none; width: 14px; height: 14px; box-sizing: border-box;
  display: grid; place-items: center;
  border: 1px solid rgba(205, 224, 244, 0.22);
  border-radius: 3px;
  background: rgba(0, 0, 0, 0.28);
  color: var(--accent);
  transition: border-color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}
.select-all-box.is-checked { border-color: rgba(var(--accent-rgb), 0.55); background: rgba(var(--accent-rgb), 0.1); }
.select-all-box svg { display: block; width: 9px; height: 9px; }
.select-all:focus-visible .select-all-box { border-color: rgba(var(--accent-rgb), 0.6); }

/* 已选计数：位于内容组中段，数字走主色 */
.select-count { font-size: 11px; color: var(--text-muted); font-family: var(--font); letter-spacing: 0.5px; white-space: nowrap; }
.select-count strong { color: var(--accent); font-weight: 600; }

/* 右侧动作区：三枚同口径图标键（归类 / 删除 / 取消），均为星野键族成员 ——
   归类走主键（.btn-primary）、删除走赤势（.btn-destructive）、取消走中性
   （.btn-neutral），皮肤、焦点与禁用态全部由全局单源承担，本节不声明键面视觉 */
.select-bar-actions { display: flex; align-items: center; gap: 8px; }
.classify-anchor { display: inline-flex; flex: none; }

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
.ed-anim-badge { top: 5px; right: 5px; padding: 0 4px; font-size: 8px; }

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

/* 查看器 */
.viewer { position: fixed; inset: 0; background: rgba(0,0,0,0.96); display: flex; align-items: center; justify-content: center; z-index: 2000; transition: filter 0.4s var(--ease); animation: viewer-in 0.4s var(--ease); }
/* 模态根以 tabindex="-1" 承接程序化焦点：不绘制焦点框（焦点语义由模态本身承担） */
.viewer:focus, .viewer:focus-visible { outline: none; }
@keyframes viewer-in { from { opacity: 0; } to { opacity: 1; } }
.viewer.blurred { filter: blur(50px) brightness(0.2); }
.viewer-content { max-width: 90vw; max-height: 90vh; display: flex; flex-direction: column; gap: 12px; align-items: center; position: relative; }
.viewer-image { max-width: 90vw; max-height: 80vh; object-fit: contain; border-radius: var(--radius); transform-origin: center center; transition: transform 0.12s ease-out; animation: photo-in 0.6s var(--ease); user-select: none; -webkit-user-drag: none; }
.viewer-image.dragging { transition: none; }
@keyframes photo-in { from { opacity: 0; } to { opacity: 1; } }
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
.parse-preview-thumb { width: 70px; height: 70px; border-radius: 6px; background-size: cover; background-position: center; background-color: rgba(0,0,0,0.3); }
.parse-preview-name { font-size: 10px; color: var(--text-muted); text-align: center; word-break: break-all; }

/* ===== 损坏清理对话框（外壳与标题/动作区复用全局弹窗，仅保留清理读数） ===== */
.repair-state { margin: 14px 0 0; font-size: 13px; line-height: 1.7; color: var(--text-primary); }
.repair-state p { margin: 4px 0; }
</style>
