/*
 * media/venc/format — VENC 容器格式常量与帧密码学
 *
 * 单一职责：格式常量、错误类型、外层头、KDF、帧头/AD 与帧加密。
 * 不负责：清单结构、流式打包器与解析器。
 */

use aes_gcm::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::runtime::budget::{
    PB_VENC_MEDIA_MAX_CONTAINER_BYTES, PB_VENC_MEDIA_MAX_FRAME_BYTES,
    PB_VENC_MEDIA_MAX_FRAMES,
};
use crate::runtime::content_crypto;

pub(crate) const VENC_MAGIC: &[u8; 4] = b"VENC";
/// 无分类清单的基础版本
pub(crate) const VENC_VERSION_BASE: u16 = 3;
/// 含加密分类帧的版本
pub(crate) const VENC_VERSION_CATALOG: u16 = 4;
/// 媒体版本：清单含媒体字段，上限按媒体预算放宽
pub(crate) const VENC_VERSION_MEDIA: u16 = 5;
/// 读取侧最低支持版本（存量备份继续可读）
pub(crate) const VENC_VERSION_MIN_SUPPORTED: u16 = 3;
/// 读取侧最高支持版本；高于此值明确拒绝，不部分解析
pub(crate) const VENC_VERSION_MAX_SUPPORTED: u16 = VENC_VERSION_MEDIA;
pub(crate) const VENC_KDF_ID_PBKDF2_SHA256: u16 = 1;
pub(crate) const VENC_KDF_ITERATIONS: u32 = 600_000;
pub(crate) const VENC_OUTER_HEADER_BYTES: usize = 42;
pub(crate) const VENC_WRAPPED_KEY_BYTES: usize = 48;
pub(crate) const VENC_FRAME_HEADER_BYTES: usize = 9;
pub(crate) const VENC_NONCE_LEN: usize = 24;
pub(crate) const VENC_TAG_LEN: usize = 16;
pub(crate) const VENC_SALT_LEN: usize = 16;
pub(crate) const VENC_IV_LEN: usize = 12;
pub(crate) const VENC_KEY_LEN: usize = 32;
pub(crate) const VENC_TRAILER_PAYLOAD_BYTES: usize = 12;

pub(crate) const VENC_FRAME_TYPE_LIGHT_META: u8 = 1;
pub(crate) const VENC_FRAME_TYPE_CHUNK: u8 = 2;
pub(crate) const VENC_FRAME_TYPE_TRAILER: u8 = 3;
/// 加密分类帧（仅版本 4；至多一帧，位于尾部帧之前）
pub(crate) const VENC_FRAME_TYPE_CATALOG: u8 = 4;

/// 单帧负载上限（与前端 PARSE_MAX_FRAME_BYTES 一致）
pub(crate) const VENC_MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// 帧数上限（清单帧 + 块帧，不含尾部帧）
pub(crate) const VENC_MAX_FRAME_COUNT: u32 = 100_000;
/// 容器总字节上限（与 MAX_EXPORT_SINGLE_BYTES 一致）
pub(crate) const VENC_MAX_CONTAINER_BYTES: u64 = 2_147_483_648;
/// 容器前缀（外层头 + 包裹密钥）
pub(crate) const VENC_PREFIX_BYTES: usize = VENC_OUTER_HEADER_BYTES + VENC_WRAPPED_KEY_BYTES;
/// 单帧固定开销
pub(crate) const VENC_FRAME_OVERHEAD: usize = VENC_FRAME_HEADER_BYTES + VENC_NONCE_LEN + VENC_TAG_LEN;

/// 版本相关上限：旧版本保持既有上限，媒体版本按 4.5 节冻结预算。
#[derive(Clone, Copy, Debug)]
pub(crate) struct VencLimits {
    pub(crate) max_frame_bytes: usize,
    pub(crate) max_frame_count: u32,
    pub(crate) max_container_bytes: u64,
}

impl VencLimits {
    pub(crate) fn for_version(version: u16) -> Result<Self, VencError> {
        match version {
            VENC_VERSION_BASE | VENC_VERSION_CATALOG => Ok(Self {
                max_frame_bytes: VENC_MAX_FRAME_BYTES,
                max_frame_count: VENC_MAX_FRAME_COUNT,
                max_container_bytes: VENC_MAX_CONTAINER_BYTES,
            }),
            VENC_VERSION_MEDIA => Ok(Self {
                max_frame_bytes: PB_VENC_MEDIA_MAX_FRAME_BYTES as usize,
                max_frame_count: PB_VENC_MEDIA_MAX_FRAMES as u32,
                max_container_bytes: PB_VENC_MEDIA_MAX_CONTAINER_BYTES,
            }),
            _ => Err(VencError::Unsupported),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VencError {
    /// 入参缺失或取值非法
    Invalid,
    /// AEAD 认证失败：令牌错误或数据被篡改
    Auth,
    /// 结构不自洽：长度、序号、字段集合非法
    Corrupt,
    /// 版本或 KDF 标识不支持
    Unsupported,
    /// 容器超过单文件上限
    TooLarge,
    /// 随机源或密码学后端不可用
    Internal,
}

pub(super) fn build_header(
    version: u16,
    salt: &[u8; VENC_SALT_LEN],
    iv: &[u8; VENC_IV_LEN],
) -> [u8; VENC_OUTER_HEADER_BYTES] {
    let mut header = [0u8; VENC_OUTER_HEADER_BYTES];
    header[..4].copy_from_slice(VENC_MAGIC);
    header[4..6].copy_from_slice(&version.to_be_bytes());
    header[6..8].copy_from_slice(&0u16.to_be_bytes());
    header[8..10].copy_from_slice(&VENC_KDF_ID_PBKDF2_SHA256.to_be_bytes());
    header[10..14].copy_from_slice(&VENC_KDF_ITERATIONS.to_be_bytes());
    header[14..30].copy_from_slice(salt);
    header[30..42].copy_from_slice(iv);
    header
}

pub(super) fn derive_kek(
    token: &str,
    salt: &[u8; VENC_SALT_LEN],
    iterations: u32,
) -> Result<Zeroizing<[u8; VENC_KEY_LEN]>, VencError> {
    if token.is_empty() || iterations == 0 {
        return Err(VencError::Invalid);
    }
    let mut out = Zeroizing::new([0u8; VENC_KEY_LEN]);
    pbkdf2_hmac::<Sha256>(token.as_bytes(), salt, iterations, &mut out[..]);
    Ok(out)
}

pub(super) fn frame_header(frame_type: u8, seq: u32, len: u32) -> [u8; VENC_FRAME_HEADER_BYTES] {
    let mut out = [0u8; VENC_FRAME_HEADER_BYTES];
    out[0] = frame_type;
    out[1..5].copy_from_slice(&seq.to_be_bytes());
    out[5..9].copy_from_slice(&len.to_be_bytes());
    out
}

pub(super) fn frame_ad(
    frame_type: u8,
    seq: u32,
    len: u32,
    salt: &[u8; VENC_SALT_LEN],
) -> [u8; VENC_FRAME_HEADER_BYTES + VENC_SALT_LEN] {
    let mut ad = [0u8; VENC_FRAME_HEADER_BYTES + VENC_SALT_LEN];
    ad[..VENC_FRAME_HEADER_BYTES].copy_from_slice(&frame_header(frame_type, seq, len));
    ad[VENC_FRAME_HEADER_BYTES..].copy_from_slice(salt);
    ad
}

pub(super) fn encrypt_frame(
    content_key: &[u8; VENC_KEY_LEN],
    salt: &[u8; VENC_SALT_LEN],
    frame_type: u8,
    seq: u32,
    payload: &[u8],
) -> Result<Vec<u8>, VencError> {
    if payload.len() > u32::MAX as usize {
        return Err(VencError::TooLarge);
    }
    let nonce: [u8; VENC_NONCE_LEN] =
        content_crypto::random_bytes().map_err(|_| VencError::Internal)?;
    let ad = frame_ad(frame_type, seq, payload.len() as u32, salt);
    let cipher = XChaCha20Poly1305::new_from_slice(content_key).map_err(|_| VencError::Internal)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: payload,
                aad: &ad,
            },
        )
        .map_err(|_| VencError::Internal)?;

    let mut out = Vec::with_capacity(VENC_FRAME_OVERHEAD + ciphertext.len());
    out.extend_from_slice(&frame_header(frame_type, seq, payload.len() as u32));
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}
