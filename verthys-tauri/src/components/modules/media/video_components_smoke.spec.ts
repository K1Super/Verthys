// @vitest-environment happy-dom
/*
 * video_components_smoke.spec.ts — 视频控件 DOM 冒烟基线
 *
 * 断言自定义控件的动作上抛与倍速循环；不加载媒体、不触碰会话。
 */
import { describe, it, expect, vi, afterEach } from "vitest";
import { createApp, h, nextTick, type App, type Component } from "vue";

import VideoControls from "./VideoControls.vue";

const mount = (component: Component, props: Record<string, unknown>): { app: App; host: HTMLElement } => {
  const host = document.createElement("div");
  document.body.appendChild(host);
  const app = createApp({ render: () => h(component, props) });
  app.mount(host);
  return { app, host };
};

afterEach(() => {
  document.body.innerHTML = "";
});

describe("VideoControls：动作上抛与倍速循环", () => {
  it("播放、静音、全屏与关闭事件按点击上抛", async () => {
    const onToggle = vi.fn();
    const onMute = vi.fn();
    const onFullscreen = vi.fn();
    const onClose = vi.fn();
    const { app, host } = mount(VideoControls, {
      playing: false,
      current: 0,
      duration: 60,
      muted: false,
      rate: 1,
      fullscreen: false,
      onToggle,
      onMute,
      onFullscreen,
      onClose,
    });
    await nextTick();
    const keys = host.querySelectorAll(".vc-key");
    expect(keys.length).toBe(5);
    (keys[0] as HTMLButtonElement).click();
    (keys[1] as HTMLButtonElement).click();
    (keys[3] as HTMLButtonElement).click();
    (keys[4] as HTMLButtonElement).click();
    expect(onToggle).toHaveBeenCalledTimes(1);
    expect(onMute).toHaveBeenCalledTimes(1);
    expect(onFullscreen).toHaveBeenCalledTimes(1);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(host.querySelector(".vc-time")?.textContent).toContain("0:00");
    expect(host.querySelector(".vc-time")?.textContent).toContain("1:00");
    app.unmount();
  });

  it("倍速按固定序列循环并上抛数值", async () => {
    const onSetRate = vi.fn();
    const { app, host } = mount(VideoControls, {
      playing: true,
      current: 5,
      duration: 60,
      muted: true,
      rate: 1,
      fullscreen: false,
      onSetRate,
    });
    await nextTick();
    (host.querySelector(".vc-rate") as HTMLButtonElement).click();
    expect(onSetRate).toHaveBeenCalledWith(1.5);
    app.unmount();
  });
});
