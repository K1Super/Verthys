/*
 * media/export_state.rs — 照片导出 job 状态
 *
 * 职责边界：只定义 job 与待写文件的纯状态，不含流程控制、全局表或 I/O。
 * 字段对 media 子模块可见，具体读写只由 export_job / export_single /
 * export_file 承担。
 */

use std::collections::HashMap;
use std::time::Instant;

use zeroize::Zeroizing;

use super::catalog::CatalogInput;
use super::export_common::{Format, PhotoOutcome};
use super::export_target::ExportTarget;
use super::source::PhotoMetaIn;
use super::venc::{LightMeta, VencWriter};

/// 多文件/原图：等待宿主回传目标后写入的单个文件。
pub(super) struct PendingFile {
    pub(super) id: u64,
    pub(super) file_index: u32,
    pub(super) name: String,
    pub(super) mime: String,
    pub(super) size: u64,
    pub(super) meta: PhotoMetaIn,
    /// venc 格式的容器清单；原图格式不构建
    pub(super) light: Option<LightMeta>,
    pub(super) target: Option<ExportTarget>,
    pub(super) skip: bool,
}

pub(super) struct Job {
    pub(super) ids: Vec<u64>,
    pub(super) format: Format,
    pub(super) token: Zeroizing<String>,
    pub(super) index: usize,
    /// venc-single：共享容器状态
    pub(super) container: Option<VencWriter>,
    /// venc-single：宿主创建的唯一目标
    pub(super) single_target: Option<ExportTarget>,
    pub(super) single_any_ok: bool,
    pub(super) pending: Option<PendingFile>,
    pub(super) ready_photo: Option<PhotoOutcome>,
    pub(super) finished: bool,
    pub(super) cancelled: bool,
    /// venc-single 打包/写盘失败：容器已写入部分帧，后续不得继续追加。
    pub(super) fatal: Option<String>,
    /// 分类清单输入（仅 venc 格式；original 一律为空）
    pub(super) catalog: Option<CatalogInput>,
    /// metaId → 分类索引
    pub(super) catalog_index_by_id: HashMap<u64, u32>,
    /// 已成功导出照片的 (fileHash, 分类索引)
    pub(super) catalog_exported: Vec<(String, u32)>,
    pub(super) last_touch: Instant,
}
