/*
 * media/source.rs — 照片索引与块引用读取（导出/还原共用）
 *
 * 只负责从容器记录还原「meta + 明文块」数据面，不决定业务动作：
 * 查看（read_job）、导出（export_job）与还原（restore_job）共用同一套
 * 布局判定与块定位，避免三处实现漂移。
 *
 * 布局边界：支持内联 `chunkDataB64`、外置 `chunkIds`，以及索引瘦身布局
 * （`fmt==2`：按 `chunkSetId` 读取块集、按 `thumbId` 读取独立缩略图）。
 * 视频复用块集作为媒体索引：meta 只存 `chunkSetId`，逐块引用在索引内。
 */

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::runtime::budget::{
    PB_VIDEO_CHUNK_SIZE_BYTES, PB_VIDEO_MAX_BYTES, PB_VIDEO_MAX_CHUNKS,
};
use crate::runtime::module_keys;
use crate::runtime::protocol::{base64_decode, base64_encode};
use crate::runtime::worker::Worker;

/// 单张照片块数硬上限：与 VENC 帧数上限一致，阻断异常索引触发的海量读取。
const MAX_PHOTO_CHUNKS: usize = 100_000;
/// 媒体索引记录类型（与宿主 TYPE_PHOTO_CHUNK_SET 同值）。
const TYPE_PHOTO_CHUNK_SET: u32 = 0x09;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PhotoMetaIn {
    pub(crate) name: String,
    pub(crate) mime: String,
    pub(crate) size: u64,
    #[serde(default)]
    pub(crate) file_hash: String,
    #[serde(default)]
    pub(crate) entry_key: String,
    #[serde(default)]
    pub(crate) thumb_b64: String,
    #[serde(default)]
    pub(crate) created_at: i64,
    #[serde(default)]
    pub(crate) animated: Option<bool>,
    #[serde(default)]
    pub(crate) chunk_ids: Vec<u64>,
    #[serde(default)]
    pub(crate) chunk_data_b64: Vec<String>,
    #[serde(default)]
    pub(crate) wrapped_file_key: Option<String>,
    #[serde(default)]
    pub(crate) fmt: Option<u32>,
    /// 索引瘦身布局：缩略图独立记录 ID
    #[serde(default)]
    pub(crate) thumb_id: u64,
    /// 索引瘦身布局：块集记录 ID（记录内容为 {ids, hashes}）
    #[serde(default)]
    pub(crate) chunk_set_id: u64,
    /// 索引瘦身布局：清单声明的块数
    #[serde(default)]
    pub(crate) chunk_count: Option<u32>,
    /// 媒体类型：缺省按图片处理；视频必须携带媒体索引。
    #[serde(default)]
    pub(crate) media_kind: Option<String>,
    /// 视频时长（毫秒）；图片为 0。
    #[serde(default)]
    pub(crate) duration_ms: u64,
    /// 显示宽度（已按旋转元数据矫正）。
    #[serde(default)]
    pub(crate) width: u32,
    /// 显示高度（已按旋转元数据矫正）。
    #[serde(default)]
    pub(crate) height: u32,
    /// 视频编码标识（如 avc1 / hvc1）。
    #[serde(default)]
    pub(crate) codec: String,
    /// 该媒体的存储分块大小；历史图片记录缺省。
    #[serde(default)]
    pub(crate) chunk_size: Option<u64>,
}

impl Drop for PhotoMetaIn {
    fn drop(&mut self) {
        self.name.zeroize();
        self.mime.zeroize();
        self.file_hash.zeroize();
        self.entry_key.zeroize();
        self.thumb_b64.zeroize();
        for chunk in self.chunk_data_b64.iter_mut() {
            chunk.zeroize();
        }
        if let Some(key) = self.wrapped_file_key.as_mut() {
            key.zeroize();
        }
    }
}

impl PhotoMetaIn {
    pub(crate) fn chunk_total(&self) -> Result<u32, String> {
        let total = if !self.chunk_data_b64.is_empty() {
            self.chunk_data_b64.len()
        } else {
            self.chunk_ids.len()
        };
        if total == 0 {
            return Err(if self.is_video() {
                "视频缺少媒体索引".to_string()
            } else {
                "照片缺少块引用".to_string()
            });
        }
        if total > self.max_chunks() {
            return Err(if self.is_video() {
                "视频块数超出上限".to_string()
            } else {
                "照片块数超出上限".to_string()
            });
        }
        Ok(total as u32)
    }

    /// 是否为索引瘦身布局（块集/缩略图独立记录）。
    pub(crate) fn slim_layout(&self) -> bool {
        self.fmt.unwrap_or(0) == 2
            || self
                .wrapped_file_key
                .as_deref()
                .map(|k| !k.is_empty())
                .unwrap_or(false)
    }

    /// 是否为视频媒体：缺省与显式 image 均按图片处理。
    pub(crate) fn is_video(&self) -> bool {
        matches!(self.media_kind.as_deref(), Some("video"))
    }

    fn max_chunks(&self) -> usize {
        if self.is_video() {
            PB_VIDEO_MAX_CHUNKS as usize
        } else {
            MAX_PHOTO_CHUNKS
        }
    }

    /// 媒体字段自洽校验；图片（含缺省）保持既有语义不变。
    ///
    /// 视频块引用只能经媒体索引解析，因此内联块与 `chunkIds` 必须为空；
    /// 分块大小、块数与文件大小三者必须自洽，避免把错位索引带入读取路径。
    pub(crate) fn validate_media(&self) -> Result<(), String> {
        match self.media_kind.as_deref() {
            None | Some("image") => Ok(()),
            Some("video") => {
                if !self.chunk_data_b64.is_empty() || !self.chunk_ids.is_empty() {
                    return Err("视频索引不得内联块引用".to_string());
                }
                if self.chunk_set_id == 0 {
                    return Err("视频缺少媒体索引".to_string());
                }
                let declared = self
                    .chunk_count
                    .ok_or_else(|| "视频索引缺少块数声明".to_string())?;
                if declared == 0 || declared as u64 > PB_VIDEO_MAX_CHUNKS {
                    return Err("视频块数超出上限".to_string());
                }
                let chunk_size = self
                    .chunk_size
                    .ok_or_else(|| "视频索引缺少分块大小".to_string())?;
                if chunk_size != PB_VIDEO_CHUNK_SIZE_BYTES {
                    return Err("视频分块大小不受支持".to_string());
                }
                if self.size == 0 || self.size > PB_VIDEO_MAX_BYTES {
                    return Err("视频大小超出上限".to_string());
                }
                if self.size.div_ceil(chunk_size) != declared as u64 {
                    return Err("视频块数与大小不自洽".to_string());
                }
                if self.codec.is_empty() || self.codec.len() > 32 {
                    return Err("视频编码标识非法".to_string());
                }
                if self.duration_ms == 0 || self.width == 0 || self.height == 0 {
                    return Err("视频显示信息不完整".to_string());
                }
                Ok(())
            }
            Some(_) => Err("未知媒体类型".to_string()),
        }
    }
}

/// 读取并解密照片索引；记录类型不符或解密失败即拒绝。
///
/// 既有布局与索引瘦身布局使用不同的内容种类标签，任一解封成功即可；
/// 两种标签都失败时返回既有布局的错误，保持调用方错误分类不变。
pub(crate) fn read_meta_from_bytes(
    worker: &Worker,
    data: &[u8],
) -> Result<PhotoMetaIn, String> {
    let plain = match module_keys::open_photo_record(worker, "meta", data) {
        Ok(plain) => plain,
        Err(first) => module_keys::open_photo_record(worker, "slim_meta", data)
            .map_err(|_| format!("解密照片索引失败: {:?}", first))?,
    };
    let meta: PhotoMetaIn =
        serde_json::from_slice(&plain).map_err(|e| format!("解析照片索引失败: {}", e))?;
    meta.validate_media()?;
    Ok(meta)
}

pub(crate) fn read_meta(worker: &Worker, meta_id: u64) -> Result<PhotoMetaIn, String> {
    let (rtype, _name, data) = worker
        .call_get_record(meta_id)
        .map_err(|rc| format!("读取照片索引失败（0x{:08X}）", rc))?;
    if rtype != 0x01 {
        return Err("目标记录不是照片索引".to_string());
    }
    read_meta_from_bytes(worker, &data)
}

/// 解析索引瘦身布局的块集记录，补齐逐块记录 ID。
///
/// 既有布局（内联密文或 chunkIds）直接返回；瘦身布局必须按 chunkSetId
/// 读取块集记录并校验声明块数/哈希项数，避免把错位块序号带入后续 AD 校验。
pub(crate) fn resolve_chunk_refs(
    worker: &Worker,
    meta: &mut PhotoMetaIn,
) -> Result<(), String> {
    if !meta.chunk_data_b64.is_empty() || !meta.chunk_ids.is_empty() {
        return Ok(());
    }
    if meta.chunk_set_id == 0 {
        return Err("照片缺少块引用".to_string());
    }
    let (rtype, _name, data) = worker
        .call_get_record(meta.chunk_set_id)
        .map_err(|rc| format!("读取块集记录失败（0x{:08X}）", rc))?;
    /* 视频索引必须是块集记录：记录 ID 混淆不得把其它布局解释成逐块引用。
     * 既有图片瘦身布局保留原行为，避免历史记录因类型差异被误判。 */
    if meta.is_video() && rtype != TYPE_PHOTO_CHUNK_SET {
        return Err("媒体索引记录类型不符".to_string());
    }
    let plain = module_keys::open_photo_record(worker, "chunkset", &data)
        .map_err(|e| format!("解密块集记录失败: {:?}", e))?;
    #[derive(Deserialize)]
    struct ChunkSet {
        ids: Vec<u64>,
        #[serde(default)]
        hashes: Vec<String>,
    }
    let set: ChunkSet = serde_json::from_slice(&plain)
        .map_err(|e| format!("解析块集记录失败: {}", e))?;
    if set.ids.is_empty() {
        return Err("块集记录为空".to_string());
    }
    if set.ids.len() > meta.max_chunks() {
        return Err("块集项数超出上限".to_string());
    }
    if set.ids.contains(&0) {
        return Err("块集包含非法记录 ID".to_string());
    }
    if let Some(declared) = meta.chunk_count {
        if declared as usize != set.ids.len() {
            return Err("块集项数与索引声明不一致".to_string());
        }
    }
    if !set.hashes.is_empty() && set.hashes.len() != set.ids.len() {
        return Err("块集哈希项数与块数不一致".to_string());
    }
    meta.chunk_ids = set.ids;
    Ok(())
}

/// 读取列表展示用缩略图：既有布局内联，瘦身布局读取独立 thumb 记录。
pub(crate) fn load_thumb_b64(
    worker: &Worker,
    meta: &PhotoMetaIn,
) -> Result<Option<String>, String> {
    if !meta.thumb_b64.is_empty() {
        return Ok(Some(meta.thumb_b64.clone()));
    }
    if meta.thumb_id == 0 {
        return Ok(None);
    }
    let (_rtype, _name, data) = worker
        .call_get_record(meta.thumb_id)
        .map_err(|rc| format!("读取缩略图记录失败（0x{:08X}）", rc))?;
    let plain = module_keys::open_photo_record(worker, "thumb", &data)
        .map_err(|e| format!("解密缩略图记录失败: {:?}", e))?;
    Ok(Some(base64_encode(&plain)))
}

/// 读取指定块序号的密文（内联优先，其次外置记录）。
pub(crate) fn load_chunk_cipher(
    worker: &Worker,
    meta: &mut PhotoMetaIn,
    seq: u32,
) -> Result<Vec<u8>, String> {
    resolve_chunk_refs(worker, meta)?;
    load_chunk_cipher_resolved(worker, meta, seq)
}

/// 已解析块引用后的密文读取：供跨调用的有界游标复用，避免逐块重复解析。
pub(crate) fn load_chunk_cipher_resolved(
    worker: &Worker,
    meta: &PhotoMetaIn,
    seq: u32,
) -> Result<Vec<u8>, String> {
    if !meta.chunk_data_b64.is_empty() {
        let b64 = meta
            .chunk_data_b64
            .get(seq as usize)
            .ok_or_else(|| "照片块引用缺失".to_string())?;
        return base64_decode(b64).map_err(|_| "照片块密文编码非法".to_string());
    }
    let id = meta
        .chunk_ids
        .get(seq as usize)
        .copied()
        .ok_or_else(|| "照片块引用缺失".to_string())?;
    let (_rtype, _name, data) = worker
        .call_get_record(id)
        .map_err(|rc| format!("读取照片块失败（0x{:08X}）", rc))?;
    Ok(data)
}

/// 读取并解密指定块；调用方须先解析块引用并跨调用维持序号与哈希。
///
/// 解密结果以 `Zeroizing` 返回，游标处理完一块即释放，避免明文堆积。
pub(crate) fn read_plain_chunk(
    worker: &Worker,
    meta: &PhotoMetaIn,
    seq: u32,
    total: u32,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let cipher = load_chunk_cipher_resolved(worker, meta, seq)?;
    let (plain, chunk_seq, chunk_total) = module_keys::open_photo_chunk_any(worker, &cipher)
        .map_err(|e| format!("解密照片块失败: {:?}", e))?;
    if chunk_seq != seq || chunk_total != total {
        return Err("照片块序号与索引声明不一致".to_string());
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::budget::PB_PHOTO_MAX_BYTES;

    fn meta(chunk_ids: Vec<u64>, inline: Vec<String>) -> PhotoMetaIn {
        PhotoMetaIn {
            name: "a.jpg".to_string(),
            mime: "image/jpeg".to_string(),
            size: 10,
            file_hash: "a".repeat(64),
            entry_key: "e".repeat(64),
            thumb_b64: String::new(),
            created_at: 1,
            animated: None,
            chunk_ids,
            chunk_data_b64: inline,
            wrapped_file_key: None,
            fmt: None,
            thumb_id: 0,
            chunk_set_id: 0,
            chunk_count: None,
            media_kind: None,
            duration_ms: 0,
            width: 0,
            height: 0,
            codec: String::new(),
            chunk_size: None,
        }
    }

    fn video_meta() -> PhotoMetaIn {
        let mut m = meta(Vec::new(), Vec::new());
        m.mime = "video/mp4".to_string();
        m.size = PB_VIDEO_CHUNK_SIZE_BYTES + 1;
        m.chunk_set_id = 9;
        m.chunk_count = Some(2);
        m.chunk_size = Some(PB_VIDEO_CHUNK_SIZE_BYTES);
        m.media_kind = Some("video".to_string());
        m.codec = "avc1".to_string();
        m.duration_ms = 1_000;
        m.width = 1_920;
        m.height = 1_080;
        m
    }

    #[test]
    fn slim_layout_detection_covers_fmt_and_wrapped_key() {
        let mut m = meta(vec![1], Vec::new());
        assert!(!m.slim_layout());

        m.wrapped_file_key = Some("wrapped".into());
        assert!(m.slim_layout());

        let mut m = meta(vec![1], Vec::new());
        m.fmt = Some(2);
        assert!(m.slim_layout());
    }

    #[test]
    fn chunk_total_prefers_inline_and_rejects_empty() {
        let mut m = meta(Vec::new(), Vec::new());
        assert!(m.chunk_total().is_err());
        m.chunk_data_b64 = vec!["x".into(), "y".into()];
        assert_eq!(m.chunk_total().unwrap(), 2);
    }

    #[test]
    fn video_media_fields_are_self_consistent() {
        let m = video_meta();
        assert!(m.is_video());
        assert!(m.validate_media().is_ok());

        let mut missing_index = video_meta();
        missing_index.chunk_set_id = 0;
        assert!(missing_index.validate_media().is_err());

        let mut inline_ids = video_meta();
        inline_ids.chunk_ids = vec![1];
        assert!(inline_ids.validate_media().is_err());

        let mut wrong_count = video_meta();
        wrong_count.chunk_count = Some(1);
        assert!(wrong_count.validate_media().is_err());

        let mut wrong_size = video_meta();
        wrong_size.chunk_size = Some(PB_PHOTO_MAX_BYTES);
        assert!(wrong_size.validate_media().is_err());

        let mut unknown = video_meta();
        unknown.media_kind = Some("audio".to_string());
        assert!(unknown.validate_media().is_err());
    }

    #[test]
    fn image_meta_keeps_legacy_semantics() {
        let mut m = meta(vec![1], Vec::new());
        assert!(!m.is_video());
        assert!(m.validate_media().is_ok());

        // 显式 image 与缺省等价
        m.media_kind = Some("image".to_string());
        assert!(m.validate_media().is_ok());
    }
}
