/*
 * media/catalog.rs — VENC 照片分类清单
 *
 * 职责：分类清单的传输结构、校验与序列化。清单只随加密容器移动，
 * 不参与照片清单（LightMeta）字段，也不进入日志。
 *
 * 身份约定：
 *   - 导出输入按 metaId 指向照片，worker 翻译为内容 BLAKE3；
 *   - 容器内与还原结果按 fileHash 指向照片；
 *   - 分类不携带本地 ID，名称是跨库合并身份。
 */

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// 清单版本（结构与语义变更时递增）
pub(crate) const PHOTO_CATALOG_VERSION: u32 = 1;
/// 分类数量传输上限（业务合并上限更小，由前端裁剪）
pub(crate) const MAX_CATALOG_CATEGORIES: usize = 256;
/// 归属条目上限（与单次导出的照片数同阶）
pub(crate) const MAX_CATALOG_ASSIGNMENTS: usize = 10_000;
/// 分类名传输上限（按 Unicode 码点）
pub(crate) const MAX_CATALOG_NAME_CHARS: usize = 64;
/// 清单 JSON 明文上限
pub(crate) const MAX_CATALOG_BYTES: usize = 8 * 1024 * 1024;

/// 分类定义
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CatalogCategory {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) created_at: i64,
}

impl Drop for CatalogCategory {
    fn drop(&mut self) {
        /* 分类名属于用户元数据：随清单释放时清零，不留在堆缓冲。 */
        self.name.zeroize();
    }
}

/// 导出输入：assignments 以 metaId 指向本次选中照片
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CatalogInput {
    pub(crate) v: u32,
    pub(crate) categories: Vec<CatalogCategory>,
    /// (metaId, category index)
    pub(crate) assignments: Vec<(u64, u32)>,
}

/// 容器清单：assignments 以内容 BLAKE3 指向照片
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PhotoCatalog {
    pub(crate) v: u32,
    pub(crate) categories: Vec<CatalogCategory>,
    /// (64 位十六进制 fileHash, category index)
    pub(crate) assignments: Vec<(String, u32)>,
}

impl CatalogCategory {
    fn validate(&self) -> Result<(), String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("分类名称不能为空".to_string());
        }
        if self.name.chars().count() > MAX_CATALOG_NAME_CHARS {
            return Err("分类名称超出长度上限".to_string());
        }
        if self.name.chars().any(|ch| (ch as u32) < 0x20 || (ch as u32) == 0x7f) {
            return Err("分类名称包含控制字符".to_string());
        }
        if self.created_at < 0 {
            return Err("分类创建时间非法".to_string());
        }
        Ok(())
    }
}

fn validate_categories(categories: &[CatalogCategory]) -> Result<(), String> {
    if categories.is_empty() {
        return Err("分类清单不能为空".to_string());
    }
    if categories.len() > MAX_CATALOG_CATEGORIES {
        return Err("分类数量超出上限".to_string());
    }
    let mut names: HashSet<&str> = HashSet::new();
    for category in categories {
        category.validate()?;
        if !names.insert(category.name.as_str()) {
            return Err("分类名称重复".to_string());
        }
    }
    Ok(())
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

impl CatalogInput {
    /// 业务校验：版本、数量、名称、索引与 metaId 唯一性。
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.v != PHOTO_CATALOG_VERSION {
            return Err("分类清单版本不支持".to_string());
        }
        validate_categories(&self.categories)?;
        if self.assignments.len() > MAX_CATALOG_ASSIGNMENTS {
            return Err("分类归属数量超出上限".to_string());
        }
        let mut seen = HashSet::with_capacity(self.assignments.len());
        for (meta_id, index) in &self.assignments {
            if *meta_id == 0 {
                return Err("分类归属照片 ID 非法".to_string());
            }
            if *index as usize >= self.categories.len() {
                return Err("分类归属索引非法".to_string());
            }
            if !seen.insert(*meta_id) {
                return Err("分类归属照片重复".to_string());
            }
        }
        Ok(())
    }

    /// 翻译为容器清单：只保留实际成功导出的项。
    pub(crate) fn to_catalog(&self, assignments: Vec<(String, u32)>) -> PhotoCatalog {
        PhotoCatalog {
            v: PHOTO_CATALOG_VERSION,
            categories: self.categories.clone(),
            assignments,
        }
    }
}

impl PhotoCatalog {
    /// 业务校验：版本、数量、名称、索引与哈希格式。
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.v != PHOTO_CATALOG_VERSION {
            return Err("分类清单版本不支持".to_string());
        }
        validate_categories(&self.categories)?;
        if self.assignments.len() > MAX_CATALOG_ASSIGNMENTS {
            return Err("分类归属数量超出上限".to_string());
        }
        for (hash, index) in &self.assignments {
            if !is_hex64(hash) {
                return Err("分类归属哈希非法".to_string());
            }
            if *index as usize >= self.categories.len() {
                return Err("分类归属索引非法".to_string());
            }
        }
        Ok(())
    }

    /// 序列化为加密帧载荷；超过明文上限拒绝。
    pub(crate) fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| "分类清单序列化失败".to_string())?;
        if bytes.len() > MAX_CATALOG_BYTES {
            return Err("分类清单超出体积上限".to_string());
        }
        Ok(Zeroizing::new(bytes))
    }

    /// 从帧载荷解析并校验；先限长再反序列化。
    pub(crate) fn from_json(payload: &[u8]) -> Result<Self, String> {
        if payload.is_empty() || payload.len() > MAX_CATALOG_BYTES {
            return Err("分类清单体积非法".to_string());
        }
        let catalog: Self =
            serde_json::from_slice(payload).map_err(|_| "分类清单结构非法".to_string())?;
        catalog.validate()?;
        Ok(catalog)
    }
}

/// 计算分类帧原始载荷的指纹（预览与还原替换检测共用）。
pub(crate) fn catalog_hash(payload: &[u8]) -> String {
    blake3::hash(payload).to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn category(name: &str) -> CatalogCategory {
        CatalogCategory {
            name: name.to_string(),
            created_at: 1,
        }
    }

    #[test]
    fn input_roundtrip_and_translation() {
        let input = CatalogInput {
            v: 1,
            categories: vec![category("旅行"), category("工作")],
            assignments: vec![(7, 0), (9, 1)],
        };
        input.validate().unwrap();
        let hash = "a".repeat(64);
        let catalog = input.to_catalog(vec![(hash.clone(), 0)]);
        catalog.validate().unwrap();
        let json = catalog.to_json().unwrap();
        let parsed = PhotoCatalog::from_json(&json).unwrap();
        assert_eq!(parsed.categories.len(), 2);
        assert_eq!(parsed.assignments, vec![(hash, 0)]);
    }

    #[test]
    fn unknown_fields_and_versions_are_rejected() {
        let payload = serde_json::json!({
            "v": 2,
            "categories": [{"name": "a", "createdAt": 1}],
            "assignments": [],
        });
        assert!(PhotoCatalog::from_json(payload.to_string().as_bytes()).is_err());

        let payload = serde_json::json!({
            "v": 1,
            "categories": [{"name": "a", "createdAt": 1}],
            "assignments": [],
            "extra": true,
        });
        assert!(PhotoCatalog::from_json(payload.to_string().as_bytes()).is_err());
    }

    #[test]
    fn duplicate_meta_ids_and_bad_indexes_are_rejected() {
        let base = CatalogInput {
            v: 1,
            categories: vec![category("a")],
            assignments: vec![(7, 0)],
        };
        assert!(base.validate().is_ok());

        let mut duplicate = base.clone();
        duplicate.assignments.push((7, 0));
        assert!(duplicate.validate().is_err());

        let mut bad_index = base.clone();
        bad_index.assignments[0].1 = 3;
        assert!(bad_index.validate().is_err());

        let mut zero_id = base.clone();
        zero_id.assignments[0].0 = 0;
        assert!(zero_id.validate().is_err());
    }

    #[test]
    fn names_and_counts_are_bounded() {
        let mut input = CatalogInput {
            v: 1,
            categories: vec![category("旅行")],
            assignments: Vec::new(),
        };
        assert!(input.validate().is_ok());

        input.categories[0].name = "  ".to_string();
        assert!(input.validate().is_err());

        input.categories[0].name = "照".repeat(MAX_CATALOG_NAME_CHARS + 1);
        assert!(input.validate().is_err());

        input.categories = vec![category("同名"), category("同名")];
        assert!(input.validate().is_err());
    }

    #[test]
    fn hash_must_be_hex64() {
        let catalog = PhotoCatalog {
            v: 1,
            categories: vec![category("a")],
            assignments: vec![("zz".repeat(32), 0)],
        };
        assert!(catalog.validate().is_err());

        let catalog = PhotoCatalog {
            v: 1,
            categories: vec![category("a")],
            assignments: vec![("a".repeat(64), 0)],
        };
        assert!(catalog.validate().is_ok());
    }
}
