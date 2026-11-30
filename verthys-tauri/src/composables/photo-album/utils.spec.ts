/**
 * utils.spec.ts — 拾光模块列表装载纯函数单元测试
 *
 * 覆盖三类会导致用户可见缺陷的纯逻辑：
 *   - 缓存回灌必须保留"未解密 = 待解密"语义（否则缩略图永久空白）
 *   - 增量过滤必须与 ID 分配策略解耦（否则复用 ID 的新照片不出现）
 *   - 方向感知预取行窗口的边界与去重
 */
import { describe, it, expect } from "vitest";
import {
  rehydrateEntries, diffNewIds, stripMetaRecordPrefix, sortByMetaId, prefetchRowIndices,
  makeThumbBlobUrl, makeThumbCssValue, thumbUrlOf, revokeThumbUrl, toPhotoCacheEntries,
  sanitizeFileName, uniqueFileName, formatDuration, isVideoFileName, isVideoLikeFileName,
  inferMediaKind, isVisibleForMediaFilter, mediaKindChangeAffectsView,
  importedToPhotoEntries,
  refineEntryKinds,
} from "./utils";
import type { PhotoEntry } from "./types";
import type { PhotoMeta } from "../../lib/crypto";

/** 构造一条已解密条目（具备 meta 即视为已解密） */
function decrypted(metaId: number): PhotoEntry {
  return {
    id: metaId,
    metaId,
    name: `photo-${metaId}.jpg`,
    thumb: `url(data:image/jpeg;base64,AAAA)`,
    size: "1.00 MB",
    height: 0,
    loaded: true,
    meta: {
      name: `photo-${metaId}.jpg`,
      mime: "image/jpeg",
      size: 1048576,
      thumbB64: "AAAA",
      chunkIds: [],
      chunkDataB64: ["BBBB"],
      chunkHashes: ["cccc"],
      fileHash: "d".repeat(64),
      createdAt: 0,
    },
  };
}

/** 构造一条未解密占位项（无 meta） */
function placeholder(metaId: number, name = ""): PhotoEntry {
  return { id: metaId, metaId, name, thumb: "", size: "", height: 0, loaded: false };
}

describe("rehydrateEntries", () => {
  it("已解密项保留缩略图与尺寸，并标记为已加载", () => {
    const [restored] = rehydrateEntries([decrypted(7)]);
    expect(restored.loaded).toBe(true);
    expect(restored.thumb).toContain("data:image/jpeg");
    expect(restored.size).toBe("1.00 MB");
  });

  it("未解密占位项回灌后仍为待解密态（不得被强制标记 loaded）", () => {
    const [restored] = rehydrateEntries([placeholder(8, "a.jpg")]);
    expect(restored.loaded).toBe(false);
    expect(restored.failed).toBe(false);
    expect(restored.name).toBe("a.jpg");
  });

  it("清除上次残留的失败标记与陈旧渲染字段", () => {
    const stale: PhotoEntry = { ...placeholder(9, "b.jpg"), thumb: "url(data:image/jpeg;base64,ZZZZ)", size: "9 MB", failed: true };
    const [restored] = rehydrateEntries([stale]);
    expect(restored.failed).toBe(false);
    expect(restored.thumb).toBe("");
    expect(restored.size).toBe("");
  });

  it("传入重建器时按 meta 内数据重建缩略图（上一会话的 Blob URL 已释放）", () => {
    const stale: PhotoEntry = { ...decrypted(11), thumb: 'url("blob:nodedata:stale")' };
    const [restored] = rehydrateEntries([stale], (b64) => `url("rebuilt:${b64}")`);
    expect(restored.thumb).toBe('url("rebuilt:AAAA")');
    expect(restored.loaded).toBe(true);
  });

  it("重建器存在但 meta 无缩略图数据时置空（不保留陈旧 URL）", () => {
    const noThumb: PhotoEntry = { ...decrypted(12), thumb: 'url("blob:nodedata:stale")' };
    noThumb.meta = { ...noThumb.meta!, thumbB64: "" };
    const [restored] = rehydrateEntries([noThumb], () => 'url("rebuilt")');
    expect(restored.thumb).toBe("");
  });

  it("瘦身布局（缩略图在独立记录）：回灌回到待解密态，等待可视区补齐", () => {
    const base = decrypted(13).meta!;
    const meta: PhotoMeta = { ...base, fmt: 2, thumbId: 42, thumbB64: "", chunkSetId: 7, chunkCount: 3 };
    const entry: PhotoEntry = { ...decrypted(13), thumb: 'url("blob:nodedata:stale")', meta };
    const [restored] = rehydrateEntries([entry], makeThumbCssValue);
    expect(restored.loaded).toBe(false);
    expect(restored.thumb).toBe("");
  });

  it("瘦身布局但无缩略图引用（thumbId 为零）：保持已加载态，不重复回源", () => {
    const base = decrypted(14).meta!;
    const meta: PhotoMeta = { ...base, fmt: 2, thumbId: 0, thumbB64: "", chunkSetId: 7, chunkCount: 3 };
    const entry: PhotoEntry = { ...decrypted(14), meta };
    const [restored] = rehydrateEntries([entry], makeThumbCssValue);
    expect(restored.loaded).toBe(true);
    expect(restored.thumb).toBe("");
  });

  it("动图标记随缓存投影保留，回灌后角标不丢失", () => {
    const entry: PhotoEntry = { ...decrypted(15), animated: true };
    const [cached] = toPhotoCacheEntries([entry]);
    expect(cached.animated).toBe(true);
    const [restored] = rehydrateEntries([cached]);
    expect(restored.animated).toBe(true);
  });
});

describe("缩略图 URL 助手", () => {
  it("base64 → Blob URL（node 环境无对象存储时返回空串而非抛错）", () => {
    const url = makeThumbBlobUrl("AAAA");
    // Node 18+ 提供 URL.createObjectURL；环境不提供时函数必须安全返回空串
    if (typeof URL.createObjectURL === "function") {
      expect(url.startsWith("blob:")).toBe(true);
      revokeThumbUrl(`url("${url}")`);
    } else {
      expect(url).toBe("");
    }
  });

  it("空输入与非法 base64 返回空串", () => {
    expect(makeThumbBlobUrl("")).toBe("");
    expect(makeThumbBlobUrl("!!!not-base64!!!")).toBe("");
  });

  it("CSS 值与 img 地址互转（兼容 data: 与 blob: 两种形态）", () => {
    expect(thumbUrlOf('url("blob:nodedata:x")')).toBe("blob:nodedata:x");
    expect(thumbUrlOf("url(data:image/jpeg;base64,AAAA)")).toBe("data:image/jpeg;base64,AAAA");
    expect(thumbUrlOf("")).toBe("");
  });

  it("revokeThumbUrl 只处理 blob: 形态（data: 形态无害跳过）", () => {
    expect(() => revokeThumbUrl("url(data:image/jpeg;base64,AAAA)")).not.toThrow();
    expect(() => revokeThumbUrl("")).not.toThrow();
  });

  it("makeThumbCssValue 统一拼接成 background-image 值", () => {
    const css = makeThumbCssValue("AAAA");
    if (css) expect(css).toMatch(/^url\("blob:/);
    else expect(css).toBe("");
    expect(makeThumbCssValue("")).toBe("");
  });
});

describe("toPhotoCacheEntries", () => {
  it("只保留跨会话成立的展示字段，丢弃 thumb/meta/尺寸（防模块缓存常驻整包数据）", () => {
    const [cached] = toPhotoCacheEntries([decrypted(21)]);
    expect(cached).toMatchObject({ id: 21, metaId: 21, name: "photo-21.jpg", thumb: "", size: "", loaded: false, failed: false });
    // meta（内联缩略图/块数据）不得进入缓存
    expect(cached.meta).toBeUndefined();
  });

  it("缓存条目回灌后仍为待解密态（缩略图由可视区按需补齐）", () => {
    const [restored] = rehydrateEntries(toPhotoCacheEntries([decrypted(22)]), makeThumbCssValue);
    expect(restored.loaded).toBe(false);
    expect(restored.thumb).toBe("");
    expect(restored.name).toBe("photo-22.jpg");
  });
});

describe("diffNewIds", () => {
  it("返回尚未装载的 ID，且保持原顺序", () => {
    expect(diffNewIds([1, 2, 3, 4], new Set([1, 3]))).toEqual([2, 4]);
  });

  it("全部已装载时返回空（重复装载为零）", () => {
    expect(diffNewIds([1, 2, 3], new Set([3, 2, 1]))).toEqual([]);
  });

  it("复用中间 ID 的新记录必须能被识别（不依赖 ID 单调分配）", () => {
    // 已装载 {1,5}，磁盘新增了复用 ID=2 的记录
    expect(diffNewIds([1, 2, 5], new Set([1, 5]))).toEqual([2]);
  });
});

describe("stripMetaRecordPrefix", () => {
  it("剥离导入侧附加的记录名前缀", () => {
    expect(stripMetaRecordPrefix("meta_a.jpg")).toBe("a.jpg");
  });

  it("其它命名原样返回", () => {
    expect(stripMetaRecordPrefix("parsed_1699999999_3")).toBe("parsed_1699999999_3");
    expect(stripMetaRecordPrefix("")).toBe("");
  });
});

describe("sortByMetaId", () => {
  it("按 metaId 升序排列，且不修改入参数组", () => {
    const input = [placeholder(3), placeholder(1), placeholder(2)];
    const sorted = sortByMetaId(input);
    expect(sorted.map(e => e.metaId)).toEqual([1, 2, 3]);
    expect(input.map(e => e.metaId)).toEqual([3, 1, 2]);
  });

  it("无 metaId 的项排在末尾", () => {
    const sorted = sortByMetaId([{ id: 99, name: "demo", thumb: "", size: "", height: 0 }, placeholder(2)]);
    expect(sorted.map(e => e.metaId)).toEqual([2, undefined]);
  });
});

describe("导出文件名净化与唯一化", () => {
  it("路径分隔符与 Windows 非法字符被隔离，空名回退占位", () => {
    expect(sanitizeFileName("a/b\\c:d*e?.jpg", 200)).toBe("a b c d e .jpg");
    expect(sanitizeFileName("   ", 200)).toBe("photo");
  });

  it("Windows 设备名前置下划线，避免 CON/LPT1 等写盘失败", () => {
    expect(sanitizeFileName("CON.venc", 200)).toBe("_CON.venc");
    expect(sanitizeFileName("lpt1.jpg", 200)).toBe("_lpt1.jpg");
    expect(sanitizeFileName("CONSOLE.jpg", 200)).toBe("CONSOLE.jpg");
  });

  it("批次内唯一化大小写不敏感，扩展名保持在末尾", () => {
    const used = new Set<string>();
    expect(uniqueFileName("A.jpg.venc", used)).toBe("A.jpg.venc");
    expect(uniqueFileName("a.JPG.venc", used)).toBe("a.JPG_1.venc");
  });
});

describe("prefetchRowIndices", () => {
  it("向下滚动：运动方向多取，反方向少量兜底", () => {
    expect(prefetchRowIndices({ startRow: 2, endRow: 6 }, 20, "down", 2, 1)).toEqual([6, 7, 1]);
  });

  it("向上滚动：行窗口方向反转", () => {
    expect(prefetchRowIndices({ startRow: 2, endRow: 6 }, 20, "up", 2, 1)).toEqual([0, 1, 6]);
  });

  it("抵达边界时截断且不产生重复行", () => {
    expect(prefetchRowIndices({ startRow: 0, endRow: 0 }, 5, "down", 2, 1)).toEqual([0, 1]);
  });

  it("总行数为 0 时返回空", () => {
    expect(prefetchRowIndices({ startRow: 0, endRow: 0 }, 0, "down", 2, 1)).toEqual([]);
  });
});

describe("媒体类型与时长", () => {
  it("视频扩展名识别大小写不敏感，图片与无扩展名不误判", () => {
    expect(isVideoFileName("a.MP4")).toBe(true);
    expect(isVideoFileName("a.mov")).toBe(true);
    expect(isVideoFileName("a.m4v")).toBe(true);
    expect(isVideoFileName("a.jpg")).toBe(false);
    expect(isVideoFileName("a")).toBe(false);
  });

  it("时长展示覆盖秒、分与小时边界", () => {
    expect(formatDuration(0)).toBe("");
    expect(formatDuration(-1)).toBe("");
    expect(formatDuration(42_000)).toBe("0:42");
    expect(formatDuration(65_000)).toBe("1:05");
    expect(formatDuration(3_723_000)).toBe("1:02:03");
  });

  it("预检上限判定覆盖被拒绝的视频容器", () => {
    expect(isVideoLikeFileName("a.mkv")).toBe(true);
    expect(isVideoLikeFileName("a.webm")).toBe(true);
    expect(isVideoLikeFileName("a.AVI")).toBe(true);
    expect(isVideoLikeFileName("a.mp4")).toBe(true);
    expect(isVideoLikeFileName("a.jpg")).toBe(false);
    /* 占位角标仍只认可播放容器，避免把不支持容器显示成视频 */
    expect(isVideoFileName("a.mkv")).toBe(false);
  });

  it("未解密占位按记录名扩展名推断媒体类型（不可判定必须返回 undefined）", () => {
    expect(inferMediaKind("meta_a.mp4")).toBe("video");
    expect(inferMediaKind("meta_a.JPG")).toBe("image");
    /* 名称缺失/扩展名未知不得默认成图片：否则视频筛选在权威值到位前为空 */
    expect(inferMediaKind("")).toBeUndefined();
    expect(inferMediaKind("meta_")).toBeUndefined();
    expect(inferMediaKind("meta_a.unknown")).toBeUndefined();
  });

  it("媒体筛选可见性：未判定项只乐观纳入照片视图", () => {
    expect(isVisibleForMediaFilter("image", "all")).toBe(true);
    expect(isVisibleForMediaFilter("video", "all")).toBe(true);
    expect(isVisibleForMediaFilter(undefined, "all")).toBe(true);

    expect(isVisibleForMediaFilter("image", "image")).toBe(true);
    expect(isVisibleForMediaFilter("video", "image")).toBe(false);
    expect(isVisibleForMediaFilter(undefined, "image")).toBe(true);

    expect(isVisibleForMediaFilter("video", "video")).toBe(true);
    expect(isVisibleForMediaFilter("image", "video")).toBe(false);
    /* 视频视图不得用乐观项凑数，必须等权威类型落定 */
    expect(isVisibleForMediaFilter(undefined, "video")).toBe(false);
  });

  it("媒体类型跨类变化才废弃视图索引", () => {
    expect(mediaKindChangeAffectsView(undefined, "image")).toBe(false);
    expect(mediaKindChangeAffectsView(undefined, "video")).toBe(true);
    expect(mediaKindChangeAffectsView("image", "video")).toBe(true);
    expect(mediaKindChangeAffectsView("video", "image")).toBe(true);
    expect(mediaKindChangeAffectsView("image", "image")).toBe(false);
    expect(mediaKindChangeAffectsView(undefined, undefined)).toBe(false);
  });

  it("导入结果携带权威媒体字段与时长", () => {
    const [entry] = importedToPhotoEntries([{
      metaId: 9,
      name: "meta_a.mp4",
      displayName: "a.mp4",
      thumbB64: "",
      size: 1024,
      mime: "video/mp4",
      fileHash: "f".repeat(64),
      mediaKind: "video",
      durationMs: 42_000,
    }]);
    expect(entry.mediaKind).toBe("video");
    expect(entry.durationMs).toBe(42_000);
  });

  it("缓存投影保留媒体类型与时长（回灌不丢筛选依据）", () => {
    const entry: PhotoEntry = {
      ...placeholder(31, "v.mp4"),
      mediaKind: "video",
      durationMs: 12_000,
    };
    const [cached] = toPhotoCacheEntries([entry]);
    expect(cached.mediaKind).toBe("video");
    expect(cached.durationMs).toBe(12_000);
    const [restored] = rehydrateEntries([cached]);
    expect(restored.mediaKind).toBe("video");
  });

  it("摘要名称回填后纠正未解密视频的类型（媒体筛选不再为空）", () => {
    const entries = [
      placeholder(1, ""),
      placeholder(2, ""),
      { ...placeholder(3, ""), loaded: true, name: "已解密.jpg", mediaKind: "image" as const },
    ];
    const names = new Map<number, string>([
      [1, "meta_clip.mp4"],
      [2, "meta_photo.jpg"],
    ]);
    const result = refineEntryKinds(entries, (metaId) => names.get(metaId) ?? "");
    expect(result.changed).toBe(true);
    expect(result.entries[0].mediaKind).toBe("video");
    expect(result.entries[0].name).toBe("clip.mp4");
    expect(result.entries[1].mediaKind).toBe("image");
    expect(result.entries[1].name).toBe("photo.jpg");
    /* 已解密条目以元数据权威值为准，不被摘要名称改写 */
    expect(result.entries[2].name).toBe("已解密.jpg");
    expect(result.entries[2].mediaKind).toBe("image");
  });

  it("摘要名称未回填时不改变条目（无名称可推断）", () => {
    const entries = [placeholder(1, "")];
    const result = refineEntryKinds(entries, () => "");
    expect(result.changed).toBe(false);
    expect(result.entries[0].mediaKind).toBeUndefined();
    expect(result.entries[0].name).toBe("");
  });
});