/*
 * photo_category_model.spec.ts — 分类纯模型回归
 *
 * 锁定：名称校验、快照清洗、版本防护、统计口径（未知分类视为未归属）。
 */
import { describe, expect, it } from "vitest";
import {
  MAX_PHOTO_CATEGORIES,
  MAX_PHOTO_CATEGORY_NAME_CHARS,
  buildPhotoCategorySnapshot,
  computePhotoCategoryStats,
  createEmptyPhotoCategorySnapshot,
  normalizePhotoCategoryName,
  parsePhotoCategorySnapshot,
  validatePhotoCategoryName,
  type PhotoCategory,
} from "./photo_category_model";

const cat = (id: string, name: string): PhotoCategory => ({ id, name, createdAt: 1 });

describe("validatePhotoCategoryName", () => {
  it("规范化空白并接受合法名称", () => {
    expect(validatePhotoCategoryName("  分类甲  ", [])).toEqual({ ok: true, name: "分类甲" });
    expect(normalizePhotoCategoryName("  Ａ  ")).toBe("A");
  });

  it("拒绝空名称、超长名称、分隔符与控制字符", () => {
    expect(validatePhotoCategoryName("   ", []).ok).toBe(false);
    expect(validatePhotoCategoryName("x".repeat(MAX_PHOTO_CATEGORY_NAME_CHARS + 1), []).ok).toBe(false);
    expect(validatePhotoCategoryName("分类甲·一", []).ok).toBe(false);
    expect(validatePhotoCategoryName("分类甲\u0000", []).ok).toBe(false);
  });

  it("按规范化与大小写折叠判重", () => {
    const others = [cat("c1", "Travel")];
    expect(validatePhotoCategoryName(" travel ", others)).toEqual({ ok: false, reason: "名称重复" });
  });
});

describe("parsePhotoCategorySnapshot", () => {
  it("缺省 v 按 1 处理，缺失字段按空处理", () => {
    const parsed = parsePhotoCategorySnapshot({});
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.snapshot).toEqual(createEmptyPhotoCategorySnapshot());
    expect(parsed.degraded).toBe(false);
  });

  it("未来版本返回 unsupported，不允许旧版本覆盖", () => {
    expect(parsePhotoCategorySnapshot({ v: 2 })).toEqual({ ok: false, kind: "unsupported" });
  });

  it("清洗分类、归属与最近集合，并标记降级", () => {
    const parsed = parsePhotoCategorySnapshot({
      v: 1,
      categories: [
        { id: "c1", name: "分类甲", createdAt: 10 },
        { id: "c1", name: "重复 id" },
        { id: "c2", name: "分类甲" },
        { id: "c3", name: "x".repeat(MAX_PHOTO_CATEGORY_NAME_CHARS + 1) },
        { id: "", name: "空 id" },
        { id: "c4", name: "  分类乙  " },
      ],
      assignments: [
        [11, "c1"],
        [11, "c4"],
        [12, "missing"],
        ["bad", "c1"],
        [13, "c1"],
      ],
      recentIds: [11, 11, 12, -1, 13],
      updatedAt: 99,
    });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.degraded).toBe(true);
    expect(parsed.snapshot.categories.map((item) => item.id)).toEqual(["c1", "c4"]);
    expect(parsed.snapshot.categories[1].name).toBe("分类乙");
    expect(parsed.snapshot.assignments).toEqual([[11, "c4"], [13, "c1"]]);
    expect(parsed.snapshot.recentIds).toEqual([11, 12, 13]);
    expect(parsed.snapshot.updatedAt).toBe(99);
  });

  it("分类数量超限时截断并标记降级", () => {
    const categories = Array.from({ length: MAX_PHOTO_CATEGORIES + 1 }, (_, i) => ({
      id: `c${i}`,
      name: `分类${i}`,
    }));
    const parsed = parsePhotoCategorySnapshot({ v: 1, categories });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.snapshot.categories).toHaveLength(MAX_PHOTO_CATEGORIES);
    expect(parsed.degraded).toBe(true);
  });
});

describe("computePhotoCategoryStats", () => {
  it("分类计数取照片交集，未知分类视为未归属并计入最近", () => {
    const stats = computePhotoCategoryStats(
      new Set([11, 12, 13, 14]),
      new Map<number, string>([[11, "c1"], [12, "gone"], [13, "c2"]]),
      new Set([11, 12, 14, 99]),
      new Set(["c1", "c2"]),
    );
    expect(stats.allCount).toBe(4);
    expect(stats.counts.get("c1")).toBe(1);
    expect(stats.counts.get("c2")).toBe(1);
    // 12 的归属指向已删除分类 → 视为未归属；14 未归属；11 已归属；13 已归属
    expect(stats.recentCount).toBe(2);
  });

  it("计数不包含已删除照片", () => {
    const stats = computePhotoCategoryStats(
      new Set([11]),
      new Map<number, string>([[11, "c1"], [12, "c1"]]),
      new Set<number>(),
      new Set(["c1"]),
    );
    expect(stats.counts.get("c1")).toBe(1);
  });
});

describe("buildPhotoCategorySnapshot", () => {
  it("输出当前版本并保持定义顺序", () => {
    const snapshot = buildPhotoCategorySnapshot(
      [cat("c1", "分类甲"), cat("c2", "分类乙")],
      new Map([[11, "c1"]]),
      new Set([11]),
      123,
    );
    expect(snapshot.v).toBe(1);
    expect(snapshot.categories.map((item) => item.id)).toEqual(["c1", "c2"]);
    expect(snapshot.assignments).toEqual([[11, "c1"]]);
    expect(snapshot.recentIds).toEqual([11]);
    expect(snapshot.updatedAt).toBe(123);
  });
});
