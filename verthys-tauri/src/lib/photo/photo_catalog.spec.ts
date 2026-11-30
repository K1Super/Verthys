import { describe, expect, it } from "vitest";
import type { PhotoCategory } from "./photo_category_model";
import {
  buildPhotoCatalog,
  parsePhotoCatalog,
  planCatalogMerge,
  type PhotoCatalog,
} from "./photo_catalog";

const hash = (char: string) => char.repeat(64);

const category = (id: string, name: string, createdAt = 1): PhotoCategory => ({
  id,
  name,
  createdAt,
});

describe("photo_catalog — 解析", () => {
  it("接受合法清单并去重同哈希", () => {
    const result = parsePhotoCatalog({
      v: 1,
      categories: [{ name: "旅行", createdAt: 10 }],
      assignments: [[hash("a"), 0], [hash("a"), 0]],
    });
    expect(result.ok).toBe(true);
    expect(result.catalog?.categories).toHaveLength(1);
    expect(result.catalog?.assignments).toEqual([[hash("a"), 0]]);
  });

  it("拒绝未知版本与空分类，越界索引按降级丢弃", () => {
    expect(parsePhotoCatalog({ v: 2, categories: [], assignments: [] }).ok).toBe(false);
    expect(parsePhotoCatalog({ v: 1, categories: [], assignments: [] }).ok).toBe(false);
    const result = parsePhotoCatalog({
      v: 1,
      categories: [{ name: "旅行", createdAt: 1 }],
      assignments: [[hash("a"), 3]],
    });
    expect(result.ok).toBe(true);
    expect(result.degraded).toBe(true);
    expect(result.catalog?.assignments).toEqual([]);
  });
});

describe("photo_catalog — 导出构建", () => {
  const categories = [category("c1", "旅行"), category("c2", "工作")];

  it("子集导出只带被引用分类", () => {
    const catalog = buildPhotoCatalog({
      categories,
      selectedMetaIds: [1, 2],
      categoryOf: (id) => (id === 1 ? "c1" : undefined),
      includeAllCategories: false,
    });
    expect(catalog?.categories.map((item) => item.name)).toEqual(["旅行"]);
    expect(catalog?.assignments).toEqual([[1, 0]]);
  });

  it("全选 single 保留空分类", () => {
    const catalog = buildPhotoCatalog({
      categories,
      selectedMetaIds: [1],
      categoryOf: () => "c1",
      includeAllCategories: true,
    });
    expect(catalog?.categories).toHaveLength(2);
  });

  it("无分类数据返回 null", () => {
    expect(buildPhotoCatalog({
      categories,
      selectedMetaIds: [1],
      categoryOf: () => undefined,
      includeAllCategories: false,
    })).toBeNull();
  });
});

describe("photo_catalog — 合并规划", () => {
  const catalog: PhotoCatalog = {
    v: 1,
    categories: [{ name: "旅行", createdAt: 10 }],
    assignments: [[hash("a"), 0]],
  };

  it("同名分类复用、未归类照片补齐", () => {
    const plan = planCatalogMerge({
      catalog,
      categories: [category("c1", "旅行")],
      assignments: new Map(),
      refs: [{ metaId: 9, fileHash: hash("a") }],
      createId: () => "new",
      now: 100,
    });
    expect(plan.categories).toHaveLength(1);
    expect(plan.assignments.get(9)).toBe("c1");
    expect(plan.stats.mergedCategories).toBe(1);
    expect(plan.stats.appliedAssignments).toBe(1);
  });

  it("已有归属不被覆盖并计入冲突", () => {
    const plan = planCatalogMerge({
      catalog,
      categories: [category("c1", "旅行"), category("c2", "工作")],
      assignments: new Map([[9, "c2"]]),
      refs: [{ metaId: 9, fileHash: hash("a") }],
      createId: () => "new",
    });
    expect(plan.assignments.get(9)).toBe("c2");
    expect(plan.stats.conflicts).toBe(1);
    expect(plan.stats.appliedAssignments).toBe(0);
  });

  it("缺失分类新建，未知哈希不落库", () => {
    const plan = planCatalogMerge({
      catalog: {
        v: 1,
        categories: [{ name: "工作", createdAt: 10 }],
        assignments: [[hash("b"), 0]],
      },
      categories: [category("c1", "旅行")],
      assignments: new Map(),
      refs: [{ metaId: 9, fileHash: hash("a") }],
      createId: () => "c_new",
    });
    expect(plan.categories.map((item) => item.name)).toEqual(["旅行", "工作"]);
    expect(plan.stats.createdCategories).toBe(1);
    expect(plan.stats.unmatched).toBe(1);
  });
});
