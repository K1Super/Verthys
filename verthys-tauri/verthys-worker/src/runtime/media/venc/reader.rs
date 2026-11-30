/*
 * media/venc/reader — VENC 流式解析器
 *
 * 单一职责：容器头校验、内容密钥解封、逐帧解密与尾部队列校验。
 * 不负责：容器打包、清单业务定义。
 */

use std::io::{Read, Seek, SeekFrom};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::runtime::budget::PB_VENC_MEDIA_MAX_CONTAINER_BYTES;

use super::format::{
    derive_kek, frame_ad, VencError, VencLimits,
    VENC_FRAME_HEADER_BYTES, VENC_FRAME_OVERHEAD, VENC_FRAME_TYPE_CATALOG,
    VENC_FRAME_TYPE_CHUNK, VENC_FRAME_TYPE_LIGHT_META, VENC_FRAME_TYPE_TRAILER,
    VENC_KEY_LEN, VENC_KDF_ID_PBKDF2_SHA256, VENC_MAGIC, VENC_NONCE_LEN,
    VENC_OUTER_HEADER_BYTES, VENC_PREFIX_BYTES, VENC_SALT_LEN, VENC_TAG_LEN,
    VENC_TRAILER_PAYLOAD_BYTES, VENC_VERSION_CATALOG, VENC_VERSION_MAX_SUPPORTED,
    VENC_VERSION_MEDIA, VENC_VERSION_MIN_SUPPORTED, VENC_WRAPPED_KEY_BYTES,
};
use super::manifest::{LightMeta, MediaLightMeta};

/// 解析产出的单帧。
pub(crate) enum VencFrame {
    /// 旧版本（v3/v4）清单
    Manifest(LightMeta),
    /// 媒体版本（v5）清单
    MediaManifest(MediaLightMeta),
    Chunk(Zeroizing<Vec<u8>>),
    /// 浅扫描跳过的块帧（未认证；仅备份预览 deep=false 使用）
    ChunkSkipped,
    /// 分类帧原始明文（由上层解析为 PhotoCatalog）
    Catalog(Zeroizing<Vec<u8>>),
    Trailer { frame_count: u32, body_bytes: u64 },
}

/// 流式解析器：只驻留当前帧，不把整包读入内存。
pub(crate) struct VencReader<R: Read + Seek> {
    reader: R,
    content_key: Zeroizing<[u8; VENC_KEY_LEN]>,
    salt: [u8; VENC_SALT_LEN],
    version: u16,
    seq: u32,
    bytes_read: u64,
    total_bytes: u64,
    frame_count: u32,
    body_bytes: u64,
    trailer_seen: bool,
    catalog_seen: bool,
    limits: VencLimits,
}

impl<R: Read + Seek> VencReader<R> {
    /// 打开容器：校验头部/封装密钥并解封内容密钥。
    pub(crate) fn open(mut reader: R, total_bytes: u64, token: &str) -> Result<Self, VencError> {
        if token.is_empty() {
            return Err(VencError::Invalid);
        }
        if total_bytes < (VENC_PREFIX_BYTES + VENC_FRAME_OVERHEAD) as u64 {
            return Err(VencError::Corrupt);
        }
        /* 外层先按最高版本上限粗筛，解析版本后再按该版本精确校验。 */
        if total_bytes > PB_VENC_MEDIA_MAX_CONTAINER_BYTES {
            return Err(VencError::TooLarge);
        }

        let mut header = [0u8; VENC_OUTER_HEADER_BYTES];
        reader.read_exact(&mut header).map_err(|_| VencError::Corrupt)?;
        if &header[..4] != VENC_MAGIC {
            return Err(VencError::Corrupt);
        }
        let version = u16::from_be_bytes([header[4], header[5]]);
        if !(VENC_VERSION_MIN_SUPPORTED..=VENC_VERSION_MAX_SUPPORTED).contains(&version) {
            return Err(VencError::Unsupported);
        }
        let limits = VencLimits::for_version(version)?;
        if total_bytes > limits.max_container_bytes {
            return Err(VencError::TooLarge);
        }
        let flags = u16::from_be_bytes([header[6], header[7]]);
        if flags != 0 {
            return Err(VencError::Corrupt);
        }
        let kdf_id = u16::from_be_bytes([header[8], header[9]]);
        if kdf_id != VENC_KDF_ID_PBKDF2_SHA256 {
            return Err(VencError::Unsupported);
        }
        let iterations = u32::from_be_bytes([header[10], header[11], header[12], header[13]]);
        if !(100_000..=10_000_000).contains(&iterations) {
            return Err(VencError::Corrupt);
        }

        let mut salt = [0u8; VENC_SALT_LEN];
        salt.copy_from_slice(&header[14..30]);
        let iv = &header[30..42];

        let mut wrapped = [0u8; VENC_WRAPPED_KEY_BYTES];
        reader.read_exact(&mut wrapped).map_err(|_| VencError::Corrupt)?;

        let kek = derive_kek(token, &salt, iterations)?;
        let cipher = Aes256Gcm::new_from_slice(&kek[..]).map_err(|_| VencError::Internal)?;
        let plain = cipher
            .decrypt(
                AesNonce::from_slice(iv),
                Payload {
                    msg: &wrapped,
                    aad: &header,
                },
            )
            .map_err(|_| VencError::Auth)?;
        if plain.len() != VENC_KEY_LEN {
            return Err(VencError::Corrupt);
        }
        let mut content_key = Zeroizing::new([0u8; VENC_KEY_LEN]);
        content_key.copy_from_slice(&plain);

        Ok(VencReader {
            reader,
            content_key,
            salt,
            version,
            seq: 0,
            bytes_read: VENC_PREFIX_BYTES as u64,
            total_bytes,
            frame_count: 0,
            body_bytes: 0,
            trailer_seen: false,
            catalog_seen: false,
            limits,
        })
    }

    /// 已读取的容器字节数（含前缀与帧头/帧体）。
    pub(crate) fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    pub(crate) fn version(&self) -> u16 {
        self.version
    }

    /// 读取下一帧；尾部帧之后返回 None。
    pub(crate) fn next_frame(&mut self) -> Result<Option<VencFrame>, VencError> {
        self.next_frame_mode(false)
    }

    /// 浅扫描读取：块帧只校验结构与边界后 seek 跳过，不做解密。
    ///
    /// 仅用于媒体版本备份的快速预览；清单/分类/尾部帧仍完整认证。
    pub(crate) fn next_frame_shallow(&mut self) -> Result<Option<VencFrame>, VencError> {
        self.next_frame_mode(true)
    }

    fn next_frame_mode(&mut self, shallow: bool) -> Result<Option<VencFrame>, VencError> {
        if self.trailer_seen {
            // 尾部帧必须是最后一帧：任何尾随字节都视为结构损坏
            let mut probe = [0u8; 1];
            return match self.reader.read(&mut probe) {
                Ok(0) => Ok(None),
                Ok(_) => Err(VencError::Corrupt),
                Err(_) => Err(VencError::Corrupt),
            };
        }
        if self.bytes_read >= self.total_bytes {
            return Err(VencError::Corrupt);
        }

        let mut header = [0u8; VENC_FRAME_HEADER_BYTES];
        self.reader
            .read_exact(&mut header)
            .map_err(|_| VencError::Corrupt)?;
        self.bytes_read += VENC_FRAME_HEADER_BYTES as u64;

        let frame_type = header[0];
        let seq = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
        if !matches!(
            frame_type,
            VENC_FRAME_TYPE_LIGHT_META
                | VENC_FRAME_TYPE_CHUNK
                | VENC_FRAME_TYPE_TRAILER
                | VENC_FRAME_TYPE_CATALOG
        ) {
            return Err(VencError::Corrupt);
        }
        /* 分类帧只属于版本 4，且全容器至多一帧。 */
        if frame_type == VENC_FRAME_TYPE_CATALOG {
            if self.version < VENC_VERSION_CATALOG || self.catalog_seen {
                return Err(VencError::Corrupt);
            }
            self.catalog_seen = true;
        }
        if seq != self.seq {
            return Err(VencError::Corrupt);
        }
        if len as usize > self.limits.max_frame_bytes {
            return Err(VencError::Corrupt);
        }
        let frame_body = (VENC_NONCE_LEN + VENC_TAG_LEN) as u64 + len as u64;
        if self
            .bytes_read
            .checked_add(frame_body)
            .map(|end| end > self.total_bytes)
            .unwrap_or(true)
        {
            return Err(VencError::Corrupt);
        }

        /* 浅扫描：块帧只做结构与边界校验后跳过帧体，不解密也不认证。
         * 尾部计数仍按实际帧数与负载累计，最终与尾部帧交叉校验。 */
        if shallow && frame_type == VENC_FRAME_TYPE_CHUNK {
            self.reader
                .seek(SeekFrom::Current(frame_body as i64))
                .map_err(|_| VencError::Corrupt)?;
            self.bytes_read += frame_body;
            self.frame_count = self
                .frame_count
                .checked_add(1)
                .ok_or(VencError::Corrupt)?;
            if self.frame_count > self.limits.max_frame_count {
                return Err(VencError::Corrupt);
            }
            self.body_bytes = self
                .body_bytes
                .checked_add(len as u64)
                .ok_or(VencError::Corrupt)?;
            self.seq = self.seq.wrapping_add(1);
            return Ok(Some(VencFrame::ChunkSkipped));
        }

        let mut nonce = [0u8; VENC_NONCE_LEN];
        self.reader
            .read_exact(&mut nonce)
            .map_err(|_| VencError::Corrupt)?;
        let mut ciphertext = vec![0u8; len as usize + VENC_TAG_LEN];
        self.reader
            .read_exact(&mut ciphertext)
            .map_err(|_| VencError::Corrupt)?;
        self.bytes_read += (VENC_NONCE_LEN + VENC_TAG_LEN) as u64 + len as u64;

        let ad = frame_ad(frame_type, seq, len, &self.salt);
        let cipher = XChaCha20Poly1305::new_from_slice(&self.content_key[..])
            .map_err(|_| VencError::Internal)?;
        let plain = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &ad,
                },
            )
            .map_err(|_| VencError::Auth)?;
        if plain.len() != len as usize {
            return Err(VencError::Corrupt);
        }

        if frame_type == VENC_FRAME_TYPE_TRAILER {
            if plain.len() != VENC_TRAILER_PAYLOAD_BYTES {
                return Err(VencError::Corrupt);
            }
            self.seq = self.seq.wrapping_add(1);
            self.trailer_seen = true;
            let frame_count = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
            let body_bytes = u64::from_be_bytes([
                plain[4], plain[5], plain[6], plain[7], plain[8], plain[9], plain[10], plain[11],
            ]);
            return Ok(Some(VencFrame::Trailer {
                frame_count,
                body_bytes,
            }));
        }

        self.frame_count = self
            .frame_count
            .checked_add(1)
            .ok_or(VencError::Corrupt)?;
        if self.frame_count > self.limits.max_frame_count {
            return Err(VencError::Corrupt);
        }
        self.body_bytes = self
            .body_bytes
            .checked_add(len as u64)
            .ok_or(VencError::Corrupt)?;
        self.seq = self.seq.wrapping_add(1);

        match frame_type {
            VENC_FRAME_TYPE_LIGHT_META => {
                let plain = Zeroizing::new(plain);
                if self.version == VENC_VERSION_MEDIA {
                    Ok(Some(VencFrame::MediaManifest(MediaLightMeta::from_json(
                        &plain,
                    )?)))
                } else {
                    Ok(Some(VencFrame::Manifest(LightMeta::from_json(&plain)?)))
                }
            }
            VENC_FRAME_TYPE_CATALOG => Ok(Some(VencFrame::Catalog(Zeroizing::new(plain)))),
            _ => Ok(Some(VencFrame::Chunk(Zeroizing::new(plain)))),
        }
    }

    /// 尾部帧声明的计数与实际累计值必须一致。
    pub(crate) fn verify_trailer(&self, frame_count: u32, body_bytes: u64) -> Result<(), VencError> {
        if frame_count != self.frame_count || body_bytes != self.body_bytes {
            return Err(VencError::Corrupt);
        }
        if !self.trailer_seen {
            return Err(VencError::Corrupt);
        }
        if self.version == VENC_VERSION_CATALOG && !self.catalog_seen {
            return Err(VencError::Corrupt);
        }
        Ok(())
    }
}
