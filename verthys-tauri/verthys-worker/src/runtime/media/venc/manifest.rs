/*
 * media/venc/manifest — VENC 清单结构
 *
 * 单一职责：清单字段、业务校验与 JSON 编解码。
 * 不负责：容器头、帧密码学、流式读写。
 */

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::runtime::budget::{
    PB_PHOTO_CHUNK_SIZE_BYTES, PB_PHOTO_MAX_BYTES, PB_VIDEO_CHUNK_SIZE_BYTES, PB_VIDEO_MAX_BYTES,
    PB_VIDEO_MAX_CHUNKS,
};

use super::format::{VencError, VENC_MAX_FRAME_COUNT};

/// 清单名称/类型/缩略图边界
const LIGHT_META_NAME_MAX_BYTES: usize = 1024;
const LIGHT_META_MIME_MAX_BYTES: usize = 128;
const LIGHT_META_THUMB_MAX_BYTES: usize = 2 * 1024 * 1024;

/// 容器清单：字段集合严格为 7 个，未知字段一律拒绝。
///
/// 字段声明顺序与前端 `toLightMeta` 的对象键顺序一致，序列化产物与
/// `JSON.stringify` 同序（便于诊断与测试向量比对）。
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LightMeta {
    pub(crate) name: String,
    pub(crate) mime: String,
    pub(crate) size: u64,
    pub(crate) thumb_b64: String,
    pub(crate) file_hash: String,
    pub(crate) created_at: i64,
    pub(crate) chunk_count: u32,
}

impl LightMeta {
    /// 清单业务校验：与前端 `assertLightMetaShape` 同一契约。
    pub(crate) fn validate(&self) -> Result<(), VencError> {
        if self.name.is_empty() || self.name.len() > LIGHT_META_NAME_MAX_BYTES {
            return Err(VencError::Corrupt);
        }
        if self.mime.len() > LIGHT_META_MIME_MAX_BYTES {
            return Err(VencError::Corrupt);
        }
        if self.size == 0 || self.size > PB_PHOTO_MAX_BYTES {
            return Err(VencError::Corrupt);
        }
        if self.created_at < 0 {
            return Err(VencError::Corrupt);
        }
        if self.chunk_count == 0 || self.chunk_count > VENC_MAX_FRAME_COUNT {
            return Err(VencError::Corrupt);
        }
        if !is_hex64(&self.file_hash) {
            return Err(VencError::Corrupt);
        }
        if !self.thumb_b64.is_empty() {
            let bytes = crate::runtime::protocol::base64_decode(&self.thumb_b64)
                .map_err(|_| VencError::Corrupt)?;
            if bytes.len() > LIGHT_META_THUMB_MAX_BYTES {
                return Err(VencError::Corrupt);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, VencError> {
        self.validate()?;
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| VencError::Internal)
    }

    pub(crate) fn from_json(payload: &[u8]) -> Result<Self, VencError> {
        let meta: LightMeta =
            serde_json::from_slice(payload).map_err(|_| VencError::Corrupt)?;
        meta.validate()?;
        Ok(meta)
    }
}

/// 媒体版本清单：在既有 7 字段后追加媒体字段，未知字段一律拒绝。
///
/// 字段顺序固定，序列化产物稳定；图片 `mediaKind="image"`、`chunkSize=0`，
/// 视频 `chunkSize` 必须与块数/大小自洽。
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct MediaLightMeta {
    pub(crate) name: String,
    pub(crate) mime: String,
    pub(crate) size: u64,
    pub(crate) thumb_b64: String,
    pub(crate) file_hash: String,
    pub(crate) created_at: i64,
    pub(crate) chunk_count: u32,
    pub(crate) media_kind: String,
    pub(crate) duration_ms: u64,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) codec: String,
    pub(crate) chunk_size: u64,
}

impl MediaLightMeta {
    pub(crate) fn validate(&self) -> Result<(), VencError> {
        if self.name.is_empty() || self.name.len() > LIGHT_META_NAME_MAX_BYTES {
            return Err(VencError::Corrupt);
        }
        if self.mime.len() > LIGHT_META_MIME_MAX_BYTES {
            return Err(VencError::Corrupt);
        }
        if self.created_at < 0 {
            return Err(VencError::Corrupt);
        }
        if !is_hex64(&self.file_hash) {
            return Err(VencError::Corrupt);
        }
        if !self.thumb_b64.is_empty() {
            let bytes = crate::runtime::protocol::base64_decode(&self.thumb_b64)
                .map_err(|_| VencError::Corrupt)?;
            if bytes.len() > LIGHT_META_THUMB_MAX_BYTES {
                return Err(VencError::Corrupt);
            }
        }
        if self.chunk_count == 0 {
            return Err(VencError::Corrupt);
        }
        match self.media_kind.as_str() {
            "image" => {
                if self.size == 0 || self.size > PB_PHOTO_MAX_BYTES {
                    return Err(VencError::Corrupt);
                }
                if self.chunk_size != 0 && self.chunk_size != PB_PHOTO_CHUNK_SIZE_BYTES {
                    return Err(VencError::Corrupt);
                }
                let max_chunks = PB_PHOTO_MAX_BYTES.div_ceil(PB_PHOTO_CHUNK_SIZE_BYTES) as u32;
                if self.chunk_count > max_chunks {
                    return Err(VencError::Corrupt);
                }
                Ok(())
            }
            "video" => {
                if self.size == 0 || self.size > PB_VIDEO_MAX_BYTES {
                    return Err(VencError::Corrupt);
                }
                if self.chunk_size != PB_VIDEO_CHUNK_SIZE_BYTES {
                    return Err(VencError::Corrupt);
                }
                if self.chunk_count as u64 > PB_VIDEO_MAX_CHUNKS
                    || self.size.div_ceil(self.chunk_size) != self.chunk_count as u64
                {
                    return Err(VencError::Corrupt);
                }
                if self.codec.is_empty() || self.codec.len() > 32 {
                    return Err(VencError::Corrupt);
                }
                if self.duration_ms == 0 || self.width == 0 || self.height == 0 {
                    return Err(VencError::Corrupt);
                }
                Ok(())
            }
            _ => Err(VencError::Corrupt),
        }
    }

    pub(crate) fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, VencError> {
        self.validate()?;
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| VencError::Internal)
    }

    pub(crate) fn from_json(payload: &[u8]) -> Result<Self, VencError> {
        let meta: MediaLightMeta =
            serde_json::from_slice(payload).map_err(|_| VencError::Corrupt)?;
        meta.validate()?;
        Ok(meta)
    }
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn photo() -> MediaLightMeta {
        MediaLightMeta {
            name: "a.jpg".to_string(),
            mime: "image/jpeg".to_string(),
            size: 10,
            thumb_b64: String::new(),
            file_hash: "a".repeat(64),
            created_at: 1,
            chunk_count: 1,
            media_kind: "image".to_string(),
            duration_ms: 0,
            width: 0,
            height: 0,
            codec: String::new(),
            chunk_size: 0,
        }
    }

    fn video() -> MediaLightMeta {
        MediaLightMeta {
            name: "v.mp4".to_string(),
            mime: "video/mp4".to_string(),
            size: PB_VIDEO_CHUNK_SIZE_BYTES + 1,
            thumb_b64: String::new(),
            file_hash: "b".repeat(64),
            created_at: 1,
            chunk_count: 2,
            media_kind: "video".to_string(),
            duration_ms: 1000,
            width: 1920,
            height: 1080,
            codec: "avc1".to_string(),
            chunk_size: PB_VIDEO_CHUNK_SIZE_BYTES,
        }
    }

    #[test]
    fn media_manifest_roundtrips_and_rejects_unknown_fields() {
        let meta = video();
        let json = meta.to_json().unwrap();
        let parsed = MediaLightMeta::from_json(&json).unwrap();
        assert_eq!(parsed.media_kind, "video");
        assert_eq!(parsed.chunk_count, 2);

        let mut value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        value["unknown"] = serde_json::json!(1);
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(matches!(
            MediaLightMeta::from_json(&bytes),
            Err(VencError::Corrupt)
        ));
    }

    #[test]
    fn media_manifest_enforces_media_invariants() {
        assert!(photo().validate().is_ok());
        assert!(video().validate().is_ok());

        let mut wrong_count = video();
        wrong_count.chunk_count = 1;
        assert!(wrong_count.validate().is_err());

        let mut wrong_size = video();
        wrong_size.chunk_size = 4_194_304;
        assert!(wrong_size.validate().is_err());

        let mut missing_codec = video();
        missing_codec.codec.clear();
        assert!(missing_codec.validate().is_err());

        let mut unknown = video();
        unknown.media_kind = "audio".to_string();
        assert!(unknown.validate().is_err());

        let mut too_many = photo();
        too_many.chunk_count = 26;
        assert!(too_many.validate().is_err());
    }
}
