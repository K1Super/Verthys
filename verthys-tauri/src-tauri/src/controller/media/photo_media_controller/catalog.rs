/*
 * 照片分类清单入参校验
 *
 * 职责边界：只校验前端传入的分类清单结构与上限，再原样转发 worker。
 * 分类语义、内容身份翻译与加密帧均由 worker 负责；本模块不接触照片
 * 内容，也不读写任何用户文件。
 */

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// 清单版本（与 worker catalog 模块一致）
const PHOTO_CATALOG_VERSION: u32 = 1;
const MAX_CATALOG_CATEGORIES: usize = 256;
const MAX_CATALOG_ASSIGNMENTS: usize = 10_000;
const MAX_CATALOG_NAME_CHARS: usize = 64;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogCategory {
    pub name: String,
    #[serde(default)]
    pub created_at: i64,
}

/// 前端导出的分类清单：assignments 以 metaId 指向本次选中的照片。
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogInput {
    pub v: u32,
    pub categories: Vec<CatalogCategory>,
    /// (metaId, category index)
    pub assignments: Vec<(u64, u32)>,
}

/// 导出命令入口校验：明文格式拒绝分类，其余做结构校验后返回。
pub fn validate_for_export(
    catalog: Option<CatalogInput>,
    ids: &[u64],
    format: &str,
) -> Result<Option<CatalogInput>, String> {
    let Some(catalog) = catalog else {
        return Ok(None);
    };
    if !matches!(format, "venc-single" | "venc-multiple") {
        return Err("原图导出不携带分类".to_string());
    }
    catalog.validate(ids)?;
    Ok(Some(catalog))
}

impl CatalogInput {
    /// 结构、上限与索引校验；ids 用于确认归属只指向本次导出的照片。
    pub fn validate(&self, ids: &[u64]) -> Result<(), String> {
        if self.v != PHOTO_CATALOG_VERSION {
            return Err("分类清单版本不支持".to_string());
        }
        if self.categories.is_empty() {
            return Err("分类清单不能为空".to_string());
        }
        if self.categories.len() > MAX_CATALOG_CATEGORIES {
            return Err("分类数量超出上限".to_string());
        }
        let mut names = HashSet::with_capacity(self.categories.len());
        for category in &self.categories {
            let name = category.name.trim();
            if name.is_empty() {
                return Err("分类名称不能为空".to_string());
            }
            if category.name.chars().count() > MAX_CATALOG_NAME_CHARS {
                return Err("分类名称超出长度上限".to_string());
            }
            if category
                .name
                .chars()
                .any(|ch| (ch as u32) < 0x20 || (ch as u32) == 0x7f)
            {
                return Err("分类名称包含控制字符".to_string());
            }
            if category.created_at < 0 {
                return Err("分类创建时间非法".to_string());
            }
            if !names.insert(category.name.as_str()) {
                return Err("分类名称重复".to_string());
            }
        }
        if self.assignments.len() > MAX_CATALOG_ASSIGNMENTS {
            return Err("分类归属数量超出上限".to_string());
        }
        let allowed: HashSet<u64> = ids.iter().copied().collect();
        let mut seen = HashSet::with_capacity(self.assignments.len());
        for (meta_id, index) in &self.assignments {
            if *meta_id == 0 || !allowed.contains(meta_id) {
                return Err("分类归属包含未选中的照片".to_string());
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
    fn validates_selected_ids_and_indexes() {
        let input = CatalogInput {
            v: 1,
            categories: vec![category("旅行")],
            assignments: vec![(3, 0)],
        };
        assert!(input.validate(&[3, 4]).is_ok());
        assert!(input.validate(&[4]).is_err());

        let bad_index = CatalogInput {
            v: 1,
            categories: vec![category("旅行")],
            assignments: vec![(3, 2)],
        };
        assert!(bad_index.validate(&[3]).is_err());
    }

    #[test]
    fn rejects_duplicates_and_invalid_names() {
        let duplicate = CatalogInput {
            v: 1,
            categories: vec![category("旅行")],
            assignments: vec![(3, 0), (3, 0)],
        };
        assert!(duplicate.validate(&[3]).is_err());

        let blank = CatalogInput {
            v: 1,
            categories: vec![category("  ")],
            assignments: Vec::new(),
        };
        assert!(blank.validate(&[]).is_err());
    }
}
