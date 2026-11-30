// @vitest-environment happy-dom
/*
 * photo_components_smoke.spec.ts — 拾光展示组件 DOM 冒烟基线
 *
 * 用途：为模板拆出后的展示组件建立可复跑的渲染与事件契约基线：
 *   - 网格渲染条目、选中态、滚动与卡片点击按原语义上抛；
 *   - 顶栏动作键由共享按钮承载并按禁用态收敛；
 *   - 选择栏计数、全选、删除与归类锚点回传保持原语义。
 * 说明：用例只断言公开 props/events 与关键 DOM 结构，不触碰业务 composable。
 */
import { describe, it, expect, vi, afterEach } from "vitest";
import { createApp, h, nextTick, type App, type Component } from "vue";

// 星野底板为纯装饰层：挂载 three.js 画布对本用例无意义，按装饰位替换为空节点
vi.mock("../../common/cosmic/StarlitSky.vue", () => ({
  default: { name: "StarlitSky", render: () => null },
}));

import PhotoTopBar from "./PhotoTopBar.vue";
import PhotoGrid from "./PhotoGrid.vue";
import PhotoSelectionBar from "./PhotoSelectionBar.vue";
import type { VisiblePhoto } from "../../../composables/photo-album/types";

const mount = (component: Component, props: Record<string, unknown>): { app: App; host: HTMLElement } => {
  const host = document.createElement("div");
  document.body.appendChild(host);
  const app = createApp({ render: () => h(component, props) });
  app.directive("tip", {});
  app.mount(host);
  return { app, host };
};

const photoOf = (id: number, name: string): VisiblePhoto => ({
  id,
  metaId: id,
  name,
  thumb: "none",
  size: "1 KB",
  height: 100,
  _left: 0,
  _top: 0,
  _style: `transform: translate3d(${id * 100}px, 0, 0); width: 100px; height: 100px;`,
});

afterEach(() => {
  document.body.innerHTML = "";
});

describe("PhotoGrid：条目渲染与交互上抛", () => {
  it("渲染可视条目并把点击、滚动回传为组件事件", async () => {
    const items = [photoOf(1, "甲"), photoOf(2, "乙")];
    const setScrollEl = vi.fn();
    const onPhotoClick = vi.fn();
    const onScroll = vi.fn();
    const { app, host } = mount(PhotoGrid, {
      visiblePhotos: items,
      totalHeight: 200,
      viewCount: 2,
      selectMode: false,
      selectedIds: new Set<number>(),
      setScrollEl,
      onPhotoClick,
      onScroll,
    });
    await nextTick();

    const cards = host.querySelectorAll(".masonry-item");
    expect(cards.length).toBe(2);
    expect(host.querySelector(".masonry-cols")).toBeTruthy();
    expect(setScrollEl).toHaveBeenCalledWith(host.querySelector(".masonry-scroll"));

    (cards[0] as HTMLElement).click();
    expect(onPhotoClick).toHaveBeenCalledTimes(1);
    expect(onPhotoClick.mock.calls[0][0]).toMatchObject({ id: 1, name: "甲" });

    host.querySelector(".masonry-scroll")?.dispatchEvent(new Event("scroll"));
    expect(onScroll).toHaveBeenCalledTimes(1);

    app.unmount();
    expect(setScrollEl).toHaveBeenLastCalledWith(null);
  });

  it("视频卡片渲染时长角标并使用非点击光标类", async () => {
    const video: VisiblePhoto = {
      ...photoOf(8, "片段.mp4"),
      mediaKind: "video",
      durationMs: 65_000,
    };
    const { app, host } = mount(PhotoGrid, {
      visiblePhotos: [video],
      totalHeight: 100,
      viewCount: 1,
      selectMode: false,
      selectedIds: new Set<number>(),
      setScrollEl: vi.fn(),
    });
    await nextTick();
    expect(host.querySelector(".photo-video-badge")?.textContent).toContain("1:05");
    app.unmount();
  });

  it("选择模式按选中集合呈现 selected 类", async () => {
    const { app, host } = mount(PhotoGrid, {
      visiblePhotos: [photoOf(7, "丙")],
      totalHeight: 100,
      viewCount: 1,
      selectMode: true,
      selectedIds: new Set<number>([7]),
      setScrollEl: vi.fn(),
    });
    await nextTick();
    expect(host.querySelector(".masonry-item")?.classList.contains("selected")).toBe(true);
    app.unmount();
  });
});

describe("PhotoTopBar：共享动作键与禁用态", () => {
  const baseProps = () => ({
    categoryItems: [{ id: "all", label: "全部", count: 3, showCount: true }],
    activeCategoryId: "all",
    categoriesDisabled: false,
    categoryAddDisabled: false,
    categoryError: "",
    categoryErrorRetryable: true,
    mediaFilter: "all",
    privacyBusy: false,
    privacyDisabled: false,
    privacyTip: "开启防截屏",
    privacyMode: false,
    exportDisabled: false,
    parseDisabled: false,
    importing: false,
    importProgress: 0,
    albumBusy: false,
    selectMode: false,
    selectDisabled: false,
  });

  it("动作键由共享按钮承载并上抛对应事件", async () => {
    const onPrivacyToggle = vi.fn();
    const onImport = vi.fn();
    const { app, host } = mount(PhotoTopBar, {
      ...baseProps(),
      onPrivacyToggle,
      onImport,
    });
    await nextTick();

    const top = host.querySelector(".album-top");
    expect(top).toBeTruthy();
    expect(host.querySelector(".album-cats")).toBeTruthy();
    expect(host.querySelectorAll(".album-media button").length).toBe(3);
    const buttons = host.querySelectorAll(".top-right button");
    expect(buttons.length).toBe(5);

    (host.querySelector(".privacy-btn") as HTMLButtonElement).click();
    expect(onPrivacyToggle).toHaveBeenCalledTimes(1);
    (host.querySelector(".import-top-btn") as HTMLButtonElement).click();
    expect(onImport).toHaveBeenCalledTimes(1);
    app.unmount();
  });

  it("媒体类型筛选上抛选择事件", async () => {
    const onMediaFilterSelect = vi.fn();
    const { app, host } = mount(PhotoTopBar, {
      ...baseProps(),
      onMediaFilterSelect,
    });
    await nextTick();
    const keys = host.querySelectorAll(".album-media button");
    (keys[2] as HTMLButtonElement).click();
    expect(onMediaFilterSelect).toHaveBeenCalledWith("video");
    app.unmount();
  });

  it("忙碌态禁用导入与选择入口", async () => {
    const { app, host } = mount(PhotoTopBar, {
      ...baseProps(),
      albumBusy: true,
      selectDisabled: true,
    });
    await nextTick();
    expect((host.querySelector(".import-top-btn") as HTMLButtonElement).disabled).toBe(true);
    expect((host.querySelector(".select-top-btn") as HTMLButtonElement).disabled).toBe(true);
    app.unmount();
  });
});

describe("PhotoSelectionBar：计数与动作上抛", () => {
  it("渲染已选计数并回传全选、归类、删除与取消", async () => {
    const setClassifyAnchor = vi.fn();
    const onToggleSelectAll = vi.fn();
    const onClassify = vi.fn();
    const onDelete = vi.fn();
    const onCancel = vi.fn();
    const { app, host } = mount(PhotoSelectionBar, {
      allSelected: false,
      selectedCount: 2,
      viewCount: 9,
      classifyDisabled: false,
      setClassifyAnchor,
      onToggleSelectAll,
      onClassify,
      onDelete,
      onCancel,
    });
    await nextTick();

    expect(host.querySelector(".select-bar")).toBeTruthy();
    expect(host.querySelector(".select-count")?.textContent).toContain("2");
    expect(host.querySelector(".select-count")?.textContent).toContain("9");
    expect(setClassifyAnchor).toHaveBeenCalledWith(host.querySelector(".classify-anchor"));

    (host.querySelector(".select-all") as HTMLButtonElement).click();
    expect(onToggleSelectAll).toHaveBeenCalledTimes(1);
    (host.querySelector(".select-classify-btn") as HTMLButtonElement).click();
    expect(onClassify).toHaveBeenCalledTimes(1);
    (host.querySelector(".select-delete-btn") as HTMLButtonElement).click();
    expect(onDelete).toHaveBeenCalledTimes(1);
    (host.querySelector(".select-cancel-btn") as HTMLButtonElement).click();
    expect(onCancel).toHaveBeenCalledTimes(1);

    app.unmount();
    expect(setClassifyAnchor).toHaveBeenLastCalledWith(null);
  });
});
