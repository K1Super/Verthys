/*
 * media/venc/writer — VENC 流式打包器
 *
 * 单一职责：外层头/包裹密钥产出与清单、数据块、分类、尾部帧的逐段写出。
 * 不负责：清单结构定义、容器解析。
 */

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use zeroize::Zeroizing;

use crate::runtime::content_crypto;

use super::format::{
    build_header, derive_kek, encrypt_frame, VencError, VencLimits,
    VENC_FRAME_TYPE_CATALOG, VENC_FRAME_TYPE_CHUNK, VENC_FRAME_TYPE_LIGHT_META,
    VENC_FRAME_TYPE_TRAILER, VENC_IV_LEN, VENC_KEY_LEN, VENC_KDF_ITERATIONS,
    VENC_PREFIX_BYTES, VENC_SALT_LEN, VENC_TRAILER_PAYLOAD_BYTES,
    VENC_VERSION_BASE, VENC_VERSION_CATALOG, VENC_VERSION_MEDIA, VENC_WRAPPED_KEY_BYTES,
};
#[cfg(test)]
use super::manifest::LightMeta;
use super::manifest::MediaLightMeta;

/// 媒体清单序列化。
fn media_manifest_json(meta: &MediaLightMeta) -> Result<Zeroizing<Vec<u8>>, VencError> {
    meta.to_json()
}

/// 流式打包器：外层头/包裹密钥一次产出，帧逐段产出。
///
/// 容器总字节在每次产出前累计校验；超限返回 `TooLarge`，调用方中止
/// 暂存文件，不会留下超限产物。
#[derive(Clone)]
pub(crate) struct VencWriter {
    content_key: Zeroizing<[u8; VENC_KEY_LEN]>,
    salt: [u8; VENC_SALT_LEN],
    version: u16,
    seq: u32,
    frame_count: u32,
    body_bytes: u64,
    produced: u64,
    max_bytes: u64,
    limits: VencLimits,
    catalog_written: bool,
}

impl VencWriter {
    /// 创建基础版本打包器（仅格式测试使用；生产统一写媒体版本）。
    #[cfg(test)]
    pub(crate) fn new(token: &str) -> Result<(Self, Vec<u8>), VencError> {
        Self::new_with_version(token, VENC_VERSION_BASE)
    }

    /// 创建分类版本打包器（仅格式测试使用；生产统一写媒体版本）。
    #[cfg(test)]
    pub(crate) fn new_with_catalog(token: &str) -> Result<(Self, Vec<u8>), VencError> {
        Self::new_with_version(token, VENC_VERSION_CATALOG)
    }

    /// 创建媒体版本打包器（照片与视频统一清单；分类帧可选）。
    pub(crate) fn new_media(token: &str) -> Result<(Self, Vec<u8>), VencError> {
        Self::new_with_version(token, VENC_VERSION_MEDIA)
    }

    fn new_with_version(token: &str, version: u16) -> Result<(Self, Vec<u8>), VencError> {
        if token.is_empty() {
            return Err(VencError::Invalid);
        }
        if !(VENC_VERSION_BASE..=VENC_VERSION_MEDIA).contains(&version) {
            return Err(VencError::Invalid);
        }
        let limits = VencLimits::for_version(version)?;
        let salt: [u8; VENC_SALT_LEN] =
            content_crypto::random_bytes().map_err(|_| VencError::Internal)?;
        let iv: [u8; VENC_IV_LEN] =
            content_crypto::random_bytes().map_err(|_| VencError::Internal)?;
        let content_key: Zeroizing<[u8; VENC_KEY_LEN]> =
            Zeroizing::new(content_crypto::random_bytes().map_err(|_| VencError::Internal)?);

        let header = build_header(version, &salt, &iv);
        let kek = derive_kek(token, &salt, VENC_KDF_ITERATIONS)?;
        let cipher = Aes256Gcm::new_from_slice(&kek[..]).map_err(|_| VencError::Internal)?;
        let wrapped = cipher
            .encrypt(
                AesNonce::from_slice(&iv),
                Payload {
                    msg: &content_key[..],
                    aad: &header,
                },
            )
            .map_err(|_| VencError::Internal)?;
        if wrapped.len() != VENC_WRAPPED_KEY_BYTES {
            return Err(VencError::Internal);
        }

        let mut prefix = Vec::with_capacity(VENC_PREFIX_BYTES);
        prefix.extend_from_slice(&header);
        prefix.extend_from_slice(&wrapped);

        Ok((
            VencWriter {
                content_key,
                salt,
                version,
                seq: 0,
                frame_count: 0,
                body_bytes: 0,
                produced: VENC_PREFIX_BYTES as u64,
                max_bytes: limits.max_container_bytes,
                limits,
                catalog_written: false,
            },
            prefix,
        ))
    }

    /// 写出旧版 7 字段清单帧（仅供旧格式测试构造样本）。
    #[cfg(test)]
    pub(crate) fn write_manifest(&mut self, meta: &LightMeta) -> Result<Vec<u8>, VencError> {
        let payload = meta.to_json()?;
        self.write_frame(VENC_FRAME_TYPE_LIGHT_META, &payload)
    }

    /// 媒体版本清单：仅媒体版本可写。
    pub(crate) fn write_media_manifest(
        &mut self,
        meta: &MediaLightMeta,
    ) -> Result<Vec<u8>, VencError> {
        if self.version != VENC_VERSION_MEDIA {
            return Err(VencError::Invalid);
        }
        let payload = media_manifest_json(meta)?;
        self.write_frame(VENC_FRAME_TYPE_LIGHT_META, &payload)
    }

    /// 写出数据块帧。
    pub(crate) fn write_chunk(&mut self, chunk: &[u8]) -> Result<Vec<u8>, VencError> {
        if chunk.is_empty() {
            return Err(VencError::Invalid);
        }
        self.write_frame(VENC_FRAME_TYPE_CHUNK, chunk)
    }

    /// 写出加密分类帧；仅分类版本可用，且必须位于尾部帧之前。
    pub(crate) fn write_catalog(&mut self, payload: &[u8]) -> Result<Vec<u8>, VencError> {
        if self.version < VENC_VERSION_CATALOG {
            return Err(VencError::Invalid);
        }
        if self.catalog_written || payload.is_empty() {
            return Err(VencError::Invalid);
        }
        let frame = self.write_frame(VENC_FRAME_TYPE_CATALOG, payload)?;
        self.catalog_written = true;
        Ok(frame)
    }

    /// 写出尾部校验帧；返回的字节必须是容器最后一段。
    pub(crate) fn finish(&mut self) -> Result<Vec<u8>, VencError> {
        /* v4 的分类帧是版本契约的一部分；媒体版本的分类帧可选
         * （无分类的媒体备份不强制写入空分类清单）。 */
        if self.version == VENC_VERSION_CATALOG && !self.catalog_written {
            return Err(VencError::Invalid);
        }
        let mut payload = Zeroizing::new([0u8; VENC_TRAILER_PAYLOAD_BYTES]);
        payload[..4].copy_from_slice(&self.frame_count.to_be_bytes());
        payload[4..].copy_from_slice(&self.body_bytes.to_be_bytes());
        let frame = encrypt_frame(
            &self.content_key,
            &self.salt,
            VENC_FRAME_TYPE_TRAILER,
            self.seq,
            &payload[..],
        )?;
        self.reserve(frame.len() as u64)?;
        self.seq = self.seq.wrapping_add(1);
        Ok(frame)
    }

    fn write_frame(&mut self, frame_type: u8, payload: &[u8]) -> Result<Vec<u8>, VencError> {
        if payload.len() > self.limits.max_frame_bytes {
            return Err(VencError::TooLarge);
        }
        if self.frame_count >= self.limits.max_frame_count {
            return Err(VencError::Invalid);
        }
        let frame = encrypt_frame(
            &self.content_key,
            &self.salt,
            frame_type,
            self.seq,
            payload,
        )?;
        self.reserve(frame.len() as u64)?;
        self.seq = self.seq.wrapping_add(1);
        self.frame_count += 1;
        self.body_bytes = self
            .body_bytes
            .checked_add(payload.len() as u64)
            .ok_or(VencError::TooLarge)?;
        Ok(frame)
    }

    fn reserve(&mut self, bytes: u64) -> Result<(), VencError> {
        let next = self
            .produced
            .checked_add(bytes)
            .ok_or(VencError::TooLarge)?;
        if next > self.max_bytes {
            return Err(VencError::TooLarge);
        }
        self.produced = next;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn set_max_bytes(&mut self, max: u64) {
        self.max_bytes = max;
    }

    #[cfg(test)]
    pub(super) fn write_catalog_unchecked(
        &mut self,
        payload: &[u8],
    ) -> Result<Vec<u8>, VencError> {
        self.write_frame(VENC_FRAME_TYPE_CATALOG, payload)
    }
}
