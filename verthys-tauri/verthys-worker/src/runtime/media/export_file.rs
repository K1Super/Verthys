/*
 * media/export_file.rs — original / venc-multiple 单文件写入策略
 *
 * 职责边界：读取单张照片元数据、等待宿主目标、逐块解密/写入（原图）或
 * 加密成帧写入（venc-multiple），并在结束时校验字节数与 BLAKE3。
 * 不管理 job 生命周期、不创建目标、不决定文件名。
 */

use crate::runtime::budget::PB_PHOTO_MAX_BYTES;
use crate::runtime::worker::Worker;

use super::catalog::{CatalogInput, PhotoCatalog, PHOTO_CATALOG_VERSION};
use super::export_common::{display_name, failure, map_chunk_reason, Format, PhotoOutcome};
use super::export_state::PendingFile;
use super::source::{self, read_meta};
use super::venc::{LightMeta, VencError, VencWriter};

pub(super) enum FileFailure {
    Photo(&'static str),
    TooLarge,
    Fatal(String),
}

/// 读取并校验单张照片的元数据；块明文在写入阶段逐块读取。
pub(super) fn prepare_file(
    worker: &Worker,
    format: Format,
    index: usize,
    id: u64,
) -> Result<PendingFile, PhotoOutcome> {
    let mut meta = match read_meta(worker, id) {
        Ok(meta) => meta,
        Err(_) => return Err(failure(index, format!("照片 #{}", id), "data-missing")),
    };
    let name = display_name(&meta);
    if source::resolve_chunk_refs(worker, &mut meta).is_err() {
        return Err(failure(index, name, "data-missing"));
    }
    if meta.size == 0 || meta.size > PB_PHOTO_MAX_BYTES {
        return Err(failure(index, name, "data-missing"));
    }
    let total = match meta.chunk_total() {
        Ok(total) => total,
        Err(_) => return Err(failure(index, name, "data-missing")),
    };
    let light = if format == Format::Original {
        None
    } else {
        let thumb_b64 = if meta.thumb_b64.is_empty() {
            source::load_thumb_b64(worker, &meta)
                .ok()
                .flatten()
                .unwrap_or_default()
        } else {
            meta.thumb_b64.clone()
        };
        let light = LightMeta {
            name: meta.name.clone(),
            mime: meta.mime.clone(),
            size: meta.size,
            thumb_b64,
            file_hash: meta.file_hash.clone(),
            created_at: meta.created_at,
            chunk_count: total,
        };
        if light.validate().is_err() {
            return Err(failure(index, name, "pack-failed"));
        }
        Some(light)
    };
    let mime = if format == Format::Original {
        meta.mime.clone()
    } else {
        "application/octet-stream".to_string()
    };
    Ok(PendingFile {
        id,
        file_index: index as u32,
        name,
        mime,
        size: meta.size,
        meta,
        light,
        target: None,
        skip: false,
    })
}

/// 按格式写入当前文件；失败只影响该文件。
pub(super) fn write_pending(
    worker: &Worker,
    format: Format,
    token: &str,
    catalog: Option<&CatalogInput>,
    category_index: Option<u32>,
    pending: &mut PendingFile,
) -> Result<u64, FileFailure> {
    match format {
        Format::Original => write_original(worker, pending),
        Format::VencMultiple => {
            write_venc_multiple(worker, token, catalog, category_index, pending)
        }
        Format::VencSingle => Err(FileFailure::Fatal("单文件导出状态非法".to_string())),
    }
}

fn write_original(worker: &Worker, pending: &mut PendingFile) -> Result<u64, FileFailure> {
    let mut target = pending
        .target
        .take()
        .ok_or_else(|| FileFailure::Fatal("导出目标未就绪".to_string()))?;
    let expected_size = pending.meta.size;
    let expected_hash = pending.meta.file_hash.clone();
    let mut hasher = blake3::Hasher::new();
    let mut io_error = false;
    let result = source::for_each_plain_chunk(worker, &mut pending.meta, |_seq, plain| {
        hasher.update(plain);
        if target.write_all(plain).is_err() {
            io_error = true;
            return Err("io".to_string());
        }
        Ok(())
    });
    if io_error {
        return Err(FileFailure::Photo("write-failed"));
    }
    let written = match result {
        Ok(written) => written,
        Err(e) => return Err(FileFailure::Photo(map_chunk_reason(&e))),
    };
    if written != expected_size || hasher.finalize().to_hex().to_string() != expected_hash {
        return Err(FileFailure::Photo("decrypt-failed"));
    }
    target
        .sync_and_close()
        .map_err(|_| FileFailure::Photo("write-failed"))
}

fn write_venc_multiple(
    worker: &Worker,
    token: &str,
    catalog: Option<&CatalogInput>,
    category_index: Option<u32>,
    pending: &mut PendingFile,
) -> Result<u64, FileFailure> {
    let created = if category_index.is_some() {
        VencWriter::new_with_catalog(token)
    } else {
        VencWriter::new(token)
    };
    let (mut writer, prefix) = created.map_err(venc_file_error)?;
    let mut target = pending
        .target
        .take()
        .ok_or_else(|| FileFailure::Fatal("导出目标未就绪".to_string()))?;
    target
        .write_all(&prefix)
        .map_err(|_| FileFailure::Photo("write-failed"))?;
    let light = pending
        .light
        .as_ref()
        .ok_or_else(|| FileFailure::Fatal("导出清单未准备".to_string()))?;
    let manifest = writer.write_manifest(light).map_err(venc_file_error)?;
    target
        .write_all(&manifest)
        .map_err(|_| FileFailure::Photo("write-failed"))?;

    let expected_size = pending.meta.size;
    let expected_hash = pending.meta.file_hash.clone();
    let mut hasher = blake3::Hasher::new();
    let mut io_error = false;
    let mut pack_error: Option<VencError> = None;
    let result = source::for_each_plain_chunk(worker, &mut pending.meta, |_seq, plain| {
        hasher.update(plain);
        let frame = match writer.write_chunk(plain) {
            Ok(frame) => frame,
            Err(e) => {
                pack_error = Some(e);
                return Err("pack".to_string());
            }
        };
        if target.write_all(&frame).is_err() {
            io_error = true;
            return Err("io".to_string());
        }
        Ok(())
    });
    if let Some(err) = pack_error {
        return Err(venc_file_error(err));
    }
    if io_error {
        return Err(FileFailure::Photo("write-failed"));
    }
    let written = match result {
        Ok(written) => written,
        Err(e) => return Err(FileFailure::Photo(map_chunk_reason(&e))),
    };
    if written != expected_size || hasher.finalize().to_hex().to_string() != expected_hash {
        return Err(FileFailure::Photo("decrypt-failed"));
    }
    if let (Some(input), Some(index)) = (catalog, category_index) {
        let per_file = PhotoCatalog {
            v: PHOTO_CATALOG_VERSION,
            categories: vec![input.categories[index as usize].clone()],
            assignments: vec![(expected_hash, 0)],
        };
        let payload = per_file
            .to_json()
            .map_err(|_| FileFailure::Photo("pack-failed"))?;
        let frame = writer.write_catalog(&payload).map_err(venc_file_error)?;
        target
            .write_all(&frame)
            .map_err(|_| FileFailure::Photo("write-failed"))?;
    }
    let trailer = writer.finish().map_err(venc_file_error)?;
    target
        .write_all(&trailer)
        .map_err(|_| FileFailure::Photo("write-failed"))?;
    target
        .sync_and_close()
        .map_err(|_| FileFailure::Photo("write-failed"))
}

fn venc_file_error(err: VencError) -> FileFailure {
    match err {
        VencError::TooLarge => FileFailure::TooLarge,
        _ => FileFailure::Photo("pack-failed"),
    }
}
