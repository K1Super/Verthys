<!--
  App.vue — 根组件
  暗调沉浸赛博风界面｜视觉+交互整体设计
  流程：IntroView（动态引导页，点击进入）→ MainView（主界面）
  全局样式已拆分至 styles/ 目录，main.ts 统一引入
-->
<template>
  <!-- 全局空闲状态机根节点：idle-{level} 驱动 CSS 动画治理 / 毛玻璃降载；
       glass-calm（deep-idle）移除 backdrop-filter；reduce-motion 无障碍静止 -->
  <div
    class="app-root"
    :class="[
      `idle-${idleLevel}`,
      { 'glass-calm': idleLevel === 'deep-idle', 'reduce-motion': prefersReducedMotion },
    ]"
  >
    <ParticleBackground
      :phase="phase"
      :reduced-motion="prefersReducedMotion"
      :skip-intro="isDirectLaunch"
      :particles-hidden="isDirectLaunch && !entered"
    />
    <div class="app-shell">
      <!-- 引导页层（上层 — 淡出离场）：仅首映启动挂载；直接进入不渲染，
           杜绝一帧引导页闪入 -->
      <div v-if="!isDirectLaunch" class="intro-layer">
        <transition name="page-glitch">
          <UnlockView v-if="!entered" key="intro" @enter="onEnter" />
        </transition>
      </div>

      <!-- 主界面层（双缓冲预挂载 — 下层，交接帧零成本浮现）：
           PREWARM_MOUNT（1100ms）挂载进 prewarm 冻结层（隐藏 + 动画
           暂停 + 免交互）；PAGE_HANDOFF（3100ms）解除冻结 → materialize
           过渡启动 + 全部子入场动画从 0 同步播放。
           直接进入：启动即预挂载，分包与首帧就绪后以短淡入解除冻结。 -->
      <div class="main-layer" :class="{ prewarm: !entered, 'direct-enter': isDirectLaunch }">
        <MainView v-if="mainPrewarmed" />
      </div>

      <!-- 应用级常驻窗控条：启动页与主界面共用同一条窗控（最小化/最大化/关闭）。
           挂载于页面层之上 —— 引导页展示期即可见，交接期不随任一层的淡入淡出
           而消失/重建，杜绝「进入主界面后按钮隐藏」。
           Teleport 到 body：全屏 Cosmic 视图由 body 级层级绘制，驻留
           .app-shell（z-index:1 堆叠上下文）内会让窗控被遮罩盖住。 -->
      <Teleport to="body">
        <div class="app-window-chrome">
          <WindowControls :settings-open="settingsOpen" @settings="toggleSettings" />
        </div>
      </Teleport>
    </div>

    <!-- P2 安全服务首次安装引导：生产构建中服务未安装时阻断进入 -->
    <SecurityServiceGate
      :visible="serviceGateVisible"
      :error="serviceGateError"
      @retry="refreshSecurityServiceStatus"
    />

    <!-- 全局显示与性能设置（窗控齿轮入口；解锁页同样可用） -->
    <SettingsDialog :show="settingsOpen" @close="settingsOpen = false" />

    <!-- 全局 Toast 渲染层（唯一渲染通道）：单点挂载 + Teleport 至 body，
         层级 = --z-toast（全应用最高层）—— 任何界面不可覆盖提示 -->
    <ToastLayer :idle-level="idleLevel" />

    <!-- 开发工具悬浮球：DEV 分支动态加载，生产构建不存在该组件 -->
    <component :is="DevDock" v-if="DevDock" />

    <!-- 更新自检失败后的恢复入口：启动阶段即可用，不依赖解锁业务层 -->
    <UpdaterRepairDialog
      v-model="showRepairDialog"
      :state="repairState"
      @repair="onRunRepair"
    />
  </div>
</template>

<script setup lang="ts">
import { defineAsyncComponent, ref, computed, onMounted, onBeforeUnmount, nextTick } from "vue";
import ParticleBackground from "./components/ParticleBackground.vue";
import UnlockView from "./components/UnlockView.vue";
import WindowControls from "./components/main-view/WindowControls.vue";
import SettingsDialog from "./components/settings/SettingsDialog.vue";
import SecurityServiceGate from "./components/SecurityServiceGate.vue";
// 全局 Toast 渲染层（唯一渲染通道；静态导入：提示须在任何阶段随时可用）
import ToastLayer from "./components/common/feedback/ToastLayer.vue";
import type { LaunchPresentation } from "./app/launch-presentation";

/* 根组件启动展示形态：bootstrap 在创建视图前判定后注入（静态值） */
const props = withDefaults(
  defineProps<{ launchPresentation?: LaunchPresentation }>(),
  { launchPresentation: "ceremony" },
);
/** 本次启动是否直接进入主界面（同一次开机内的后续启动） */
const isDirectLaunch = props.launchPresentation === "direct";

// 主界面懒加载：MainView 静态导入会拉入 keyManager.ts → verthys.ts 整个业务层，
// 改为 defineAsyncComponent 后，业务层代码移至独立 chunk，主包体积大幅下降。
// 加载 Promise 同时供“直接进入”等待分包就绪 —— 与异步组件共享同一说明符，
// 命中同一 ESM 模块缓存，不产生二次加载。
const loadMainViewChunk = () => import("./components/MainView.vue");
const MainView = defineAsyncComponent(loadMainViewChunk);
let mainViewChunkPromise: ReturnType<typeof loadMainViewChunk> | null = null;
const ensureMainViewChunk = (): ReturnType<typeof loadMainViewChunk> =>
  (mainViewChunkPromise ??= loadMainViewChunk());
// 修复入口只在异常启动时出现，按需加载以免进入首屏主包
const UpdaterRepairDialog = defineAsyncComponent(
  () => import("./components/dialogs/UpdaterRepairDialog.vue"),
);
/* 开发工具悬浮球：仅在 Vite dev 构建加载；生产构建该分支为 null，动态 import 被静态剔除 */
const DevDock = import.meta.env.DEV
  ? defineAsyncComponent(() => import("./devtools/DevDock.vue"))
  : null;
import { useAppTransition } from "./composables/ui/useAppTransition";
import { useSecurityGuard } from "./composables/security/useSecurityGuard";
import { useGlobalIdleScheduler } from "./composables/app/useGlobalIdleScheduler";
import { useAppUpdater, type RepairState } from "./composables/app/useAppUpdater";
import { useToastCenter } from "./composables/ui/useToastCenter";
import { useSecurityServiceBootstrap } from "./composables/security/useSecurityServiceBootstrap";
import { withTimeout } from "./utils/ipc/promise_utils";
import { masterFrameLoop } from "./core/master-frame-loop";
import { frameBudgetMonitor } from "./core/frame-budget";

/* prefers-reduced-motion 响应式跟踪（无障碍：动画静止 + 引擎门控） */
const prefersReducedMotion = ref(
  typeof window !== "undefined" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches,
);

/* 页面流转 + 星河阶段编排（双缓冲预挂载：预挂载冻结层 → 交接零成本
 * 切换 → materialize 与渡越消散同步收束；无障碍偏好下压缩为短流程） */
const {
  entered,
  mainPrewarmed,
  phase,
  onEnter,
  prepareDirect,
  revealDirect,
} = useAppTransition(prefersReducedMotion);

/* 直接进入：跳过首映，主界面启动即隐藏预挂载；分包与首帧就绪后解除冻结。
 * 双 rAF 确保 MainView 已完成首次布局与绘制；窗口最小化时 rAF 可能暂停，
 * 以 120ms 短超时兜底，绝不让主界面永久停在冻结层。 */
async function enterDirect(): Promise<void> {
  prepareDirect();
  try {
    await ensureMainViewChunk();
  } catch {
    // 分包失败由异步组件自身的错误路径呈现；此处只保证解除冻结不被阻塞
  }
  await nextTick();
  await new Promise<void>((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve();
    };
    window.requestAnimationFrame(() => window.requestAnimationFrame(finish));
    window.setTimeout(finish, 120);
  });
  revealDirect();
}

if (isDirectLaunch) void enterDirect();

/* 全局前端安全拦截（dev 环境自动关闭） */
useSecurityGuard();

/* ===== 全局空闲状态机（唯一权威源，根节点类绑定） ===== */
const { level } = useGlobalIdleScheduler();
const idleLevel = computed(() => level.value);

let onMotionChange: ((e: MediaQueryListEvent) => void) | null = null;
let updateCheckTimer: number | null = null;
const {
  checkForUpdate,
  readStartupState,
  runHealthCheck,
  readRepairState,
  runRepair,
} = useAppUpdater();
const { showError, showStatus } = useToastCenter();
const {
  visible: serviceGateVisible,
  error: serviceGateError,
  refresh: refreshSecurityServiceStatus,
} = useSecurityServiceBootstrap();

const repairState = ref<RepairState | null>(null);
const showRepairDialog = ref(false);
/** 全局显示设置面板开关（窗控齿轮入口） */
const settingsOpen = ref(false);
const toggleSettings = () => {
  settingsOpen.value = !settingsOpen.value;
};

/** 打开修复入口并刷新可用物料；不阻断用户继续使用旧界面。 */
const openRepairDialog = async () => {
  repairState.value = await readRepairState();
  showRepairDialog.value = true;
};

/** 启动阶段分流：等待安装、执行 Rust 自检或直接进入修复。 */
const runUpdaterStartupHealth = async () => {
  const state = await readStartupState();
  if (!state) return;

  if (state.phase === "install_in_progress") {
    showStatus("更新安装可能正在进行，请稍后重启应用");
    return;
  }
  if (state.phase === "repair_confirmed") {
    showStatus("旧版本已恢复");
    return;
  }
  if (
    state.phase === "repair_available" ||
    state.phase === "install_failed" ||
    state.phase === "marker_invalid"
  ) {
    await openRepairDialog();
    return;
  }
  if (state.phase !== "health_check") return;

  // 前端只负责启动 worker；自检结论由 Rust 复核真实 worker 会话，前端无法伪造。
  try {
    const { ensureWorkerReady } = await import("./lib/verthys");
    const ready = await withTimeout(ensureWorkerReady(), 20_000, "更新健康自检");
    if (!ready) throw new Error("worker 未就绪");
  } catch {
    // 即使前端启动 worker 失败，也让 Rust 给出权威结论并归档标记/落盘修复状态。
    const report = await runHealthCheck();
    if (report?.verdict === "health_confirmed") {
      showStatus("更新已完成并通过自检");
      return;
    }
    await openRepairDialog();
    showError("更新健康自检未能启动安全核心，请运行修复或重新安装旧版");
    return;
  }

  showStatus("正在检查新版本完整性");
  const report = await runHealthCheck();
  if (!report) {
    await openRepairDialog();
    return;
  }
  if (report.verdict === "health_confirmed") {
    showStatus("更新已完成并通过自检");
    return;
  }
  await openRepairDialog();
  showError("新版本自检未通过，请运行修复或重新安装旧版");
};

/** 运行修复：安装器接管后进程退出，未退出即代表启动失败。 */
const onRunRepair = async () => {
  try {
    await runRepair();
  } catch {
    showError("无法启动修复安装器，请重新安装旧版");
  }
};

onMounted(() => {
  const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
  onMotionChange = (e: MediaQueryListEvent) => { prefersReducedMotion.value = e.matches; };
  mq.addEventListener("change", onMotionChange);

  /* 启动后静默检查更新：不阻塞首屏、不弹窗；结果由管理界面顶部端子展示。 */
  updateCheckTimer = window.setTimeout(() => {
    void checkForUpdate(true);
  }, 10_000);
  void runUpdaterStartupHealth();

  /* MainView chunk 空闲预取（仅首映启动需要）：
   * MainView 为懒加载 chunk，PREWARM_MOUNT（1100ms）预挂载时才触发
   * "加载+解析"，若未就绪则挂载延后（交接前 2s 余量兜底）。
   * 引导页展示期间的空闲时段后台完成加载与解析，预挂载时刻
   * defineAsyncComponent 命中模块缓存瞬时就绪（仅剩挂载）。
   * 直接进入路径已在 enterDirect 中立即加载，不重复调度。 */
  if (!isDirectLaunch) {
    const prefetchMainView = () => { void ensureMainViewChunk(); };
    if (typeof window.requestIdleCallback === "function") {
      window.requestIdleCallback(prefetchMainView, { timeout: 3000 });
    } else {
      window.setTimeout(prefetchMainView, 300);
    }
  }

  /* 全局唯一主渲染循环启动：全应用 rAF 单一入口（帧门控 / 豁免 /
   * 帧步进-墙钟分离均由主循环统一裁决），所有渲染引擎经注册接口接入。
   * 帧预算监控随后启动 —— 采样由主循环每执行帧推送任务总耗时，
   * 决策降频执行（排序与统计不阻塞帧）。 */
  masterFrameLoop.start();
  frameBudgetMonitor.start();
});
onBeforeUnmount(() => {
  masterFrameLoop.stop();
  frameBudgetMonitor.stop();
  if (updateCheckTimer !== null) {
    window.clearTimeout(updateCheckTimer);
    updateCheckTimer = null;
  }
  if (onMotionChange) {
    window.matchMedia("(prefers-reduced-motion: reduce)").removeEventListener("change", onMotionChange);
    onMotionChange = null;
  }
});
</script>

<style>
/* ===== App.vue 专属样式 =====
 * 仅保留：应用外壳、双缓冲页面层、page-glitch 离场
 * 全局通用类、设计令牌、keyframes 已拆分至 styles/ 目录
 */

/* 空闲状态机根容器：全尺寸包裹，不改变既有布局层级 */
.app-root {
  position: relative;
  width: 100%;
  height: 100%;
}

.app-shell {
  position: relative;
  z-index: 1;
  width: 100%;
  height: 100%;
}

/* ===== 双缓冲页面层 =====
 * 两层绝对叠放：intro-layer（上）淡出 / main-layer（下）浮现。
 * 不得退回单层同帧「卸载+挂载」：交接帧主线程停帧会导致星系跳越。 */
.intro-layer {
  position: absolute;
  inset: 0;
}
.main-layer {
  position: absolute;
  inset: 0;
}

/* ===== 应用级常驻窗控条 =====
 * Teleport 到 body 后必须 fixed 贴合视口；层级 = --z-chrome（10050），
 * 高于全屏视图 900 / 弹窗 1000 / 提升弹窗 10000，低于 Toast 100000。
 * 最小化 / 最大化 / 关闭在任何视图、任何弹窗下都必须可见且可点。 */
.app-window-chrome {
  position: fixed;
  top: 0;
  left: 0;
  right: 0;
  z-index: var(--z-chrome, 10050);
}

/* ===== MainView materialize（自星系消散的辉光深处浮现成型） =====
 * prewarm 态 = 静态 from 样式（非动画）；解除 prewarm（entered=true）
 * 触发 transition 插值回基线 — 渡越结束即终态，全链无残留变换
 * （MainView 树不进 3D 渲染上下文，文字栅格化路径恒定）。
 * 合成器铁律：过渡目标仅 opacity。blur/brightness 是实时滤镜的全屏重采样；
 * 整层 scale 会以非整数比例光栅化、收束时再回落整数比例 —— 两者都会让
 * 细亮笔画（品牌字标）在渡越窗口内糊化、结束帧又骤然转锐，即所见「模糊
 * 闪现」。故整层不设缩放与滤镜：不缩放即不重栅格化，字标全程以最终整数
 * 尺寸渲染。
 * 浮现的柔性由内部元素自身的入场编排承担（字标逐字凝聚 / 星图揭示 /
 * 谱线生长各有错峰时序），不依赖外层缩放。
 * 时长 --dur-page-enter(1.9s) = 渡越消散段等长（3100→5000ms）：
 * 引擎包络归零时刻「星系落定 = 界面清晰」同步收束。 */
.main-layer {
  transition: opacity var(--dur-page-enter) var(--ease);
}
/* 直接进入：无渡越叙事，以平滑淡入完成交接（首映仍用 1.9s materialize）。
 * --home-entrance-delay 归零：主界面的品牌/谱线/副标与整层淡入同刻起笔，
 * 避免整层淡入完成后内容再单独登场造成割裂 */
.main-layer.direct-enter {
  --home-entrance-delay: 0ms;
  transition-duration: var(--dur-direct-enter, 1s);
}
.main-layer.prewarm {
  visibility: hidden;
  pointer-events: none;
  opacity: 0;
}

/* prewarm 动画冻结：MainView 子树全部 CSS 动画（入场编排/呼吸/
 * 微跳）自挂载起 paused（时钟冻结于 t=0，含 delay 期）——预挂载期
 * 不偷跑；解除 prewarm 同帧解冻，与外层 materialize 从 0 同步启动
 * （「整体浮现 + 内部元素错峰编排」双层同步的层次感）。
 * transition 不受 animation-play-state 影响 — prewarm 态为静态
 * 样式，无过渡触发。 */
.main-layer.prewarm,
.main-layer.prewarm * {
  animation-play-state: paused !important;
}

/* 无障碍：减少动态 — materialize 静止（解除冻结直接跳终态） */
.reduce-motion .main-layer {
  transition: none;
}

/* ===== UnlockView 离场（page-glitch leave） =====
 * 交接时刻（3100ms）UnlockView 内容早已离场清空（逐字弹射/谱线塌缩/
 * 丝线收回，或入场未完成组的软离场淡出 — 均于 ~1000ms 内完成，全子树
 * opacity=0）——离场仅需容器残余淡出。离场只用 opacity：blur/hue-rotate/scale
 * 会在交接窗口与 materialize 的滤镜形成双全屏重采样叠加、挤占渡越帧节奏
 * （视觉等效：无可视内容可模糊）。 */
.page-glitch-leave-active {
  transition: opacity var(--dur-page-leave) var(--ease);
  position: absolute;
  inset: 0;
}
.page-glitch-leave-to {
  opacity: 0;
}
</style>
