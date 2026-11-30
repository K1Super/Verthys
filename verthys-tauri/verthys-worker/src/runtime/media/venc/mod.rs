/*
 * media/venc — VENC 可移植备份容器（原生实现）
 *
 * 布局与前端 `src/lib/crypto.ts` 逐字节一致：
 *   [Outer Header 42B 明文] magic(4) version(2 BE) flags(2 BE) kdf_id(2 BE)
 *                           iterations(4 BE) salt(16) iv(12)
 *   [Wrapped Content Key 48B] AES-256-GCM(content_key, nonce=iv, AD=header)
 *   [Frame]* 帧头 type(1) seq(4 BE) len(4 BE) + nonce(24) + ciphertext+tag(16)
 *            帧密钥 XChaCha20-Poly1305，AD = 帧头(9B) || salt(16B)
 *   [Trailer 帧] frame_count(4 BE) + body_bytes(8 BE)
 *
 * 子模块边界：
 *   format    格式常量、错误、外层头/KDF/帧头与帧加密
 *   manifest  清单结构与业务校验
 *   writer    流式打包器
 *   reader    流式解析器
 *
 * 本模块只做格式与密码学，不访问容器记录；导出与还原 job 负责数据来源。
 * 令牌与内容密钥只在本次调用/本次 job 内驻留，随 Zeroizing 释放清零。
 */

mod format;
mod manifest;
mod reader;
mod writer;

pub(crate) use format::{VencError, VencLimits, VENC_PREFIX_BYTES, VENC_VERSION_MEDIA};
/* 其余格式常量仅由本模块单测与 venc 子模块直接引用：测试期再重导出，
 * 避免非测试构建出现未使用导入警告。 */
#[cfg(test)]
pub(crate) use format::{
    VENC_FRAME_HEADER_BYTES, VENC_FRAME_OVERHEAD, VENC_FRAME_TYPE_LIGHT_META,
    VENC_KDF_ID_PBKDF2_SHA256, VENC_KDF_ITERATIONS, VENC_MAGIC, VENC_MAX_CONTAINER_BYTES,
    VENC_NONCE_LEN, VENC_VERSION_BASE, VENC_VERSION_CATALOG, VENC_VERSION_MAX_SUPPORTED,
};
pub(crate) use manifest::{LightMeta, MediaLightMeta};
pub(crate) use reader::{VencFrame, VencReader};
pub(crate) use writer::VencWriter;

/* ------------------------------------------------------------------ *
 * 单测                                                                *
 * ------------------------------------------------------------------ */

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::protocol::base64_decode;
    use std::io::Cursor;

    const TOKEN: &str = "phase3-venc-test-token";

    fn meta(name: &str, chunk_count: u32, thumb: &str) -> LightMeta {
        LightMeta {
            name: name.to_string(),
            mime: "image/jpeg".to_string(),
            size: 10,
            thumb_b64: thumb.to_string(),
            file_hash: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
                .to_string(),
            created_at: 1_763_500_000_000,
            chunk_count,
        }
    }

    fn pack() -> Vec<u8> {
        let (mut w, prefix) = VencWriter::new(TOKEN).unwrap();
        let mut out = prefix;
        out.extend_from_slice(&w.write_manifest(&meta("a.jpg", 2, "")).unwrap());
        out.extend_from_slice(&w.write_chunk(b"hello-").unwrap());
        out.extend_from_slice(&w.write_chunk(b"world").unwrap());
        out.extend_from_slice(&w.finish().unwrap());
        out
    }

    fn read_all(bytes: &[u8], token: &str) -> Result<(Vec<LightMeta>, Vec<Vec<u8>>), VencError> {
        let mut reader = VencReader::open(Cursor::new(bytes), bytes.len() as u64, token)?;
        let mut metas = Vec::new();
        let mut chunks = Vec::new();
        loop {
            match reader.next_frame()? {
                Some(VencFrame::Manifest(m)) => metas.push(m),
                Some(VencFrame::MediaManifest(_)) => {
                    panic!("v3 容器不应解析出媒体清单")
                }
                Some(VencFrame::Chunk(c)) => chunks.push(c.to_vec()),
                Some(VencFrame::ChunkSkipped) => panic!("完整扫描不应出现跳过帧"),
                Some(VencFrame::Catalog(_)) => {}
                Some(VencFrame::Trailer {
                    frame_count,
                    body_bytes,
                }) => {
                    reader.verify_trailer(frame_count, body_bytes)?;
                    assert!(reader.next_frame()?.is_none());
                    break;
                }
                None => break,
            }
        }
        Ok((metas, chunks))
    }

    #[test]
    fn header_layout_matches_frontend_contract() {
        let bytes = pack();
        assert_eq!(&bytes[..4], VENC_MAGIC);
        assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), VENC_VERSION_BASE);
        assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 0);
        assert_eq!(
            u16::from_be_bytes([bytes[8], bytes[9]]),
            VENC_KDF_ID_PBKDF2_SHA256
        );
        assert_eq!(
            u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]),
            VENC_KDF_ITERATIONS
        );
        assert!(bytes.len() > VENC_PREFIX_BYTES);

        // 第一帧头：type=1、seq=0、len=清单 JSON 长度
        let frame = &bytes[VENC_PREFIX_BYTES..];
        assert_eq!(frame[0], VENC_FRAME_TYPE_LIGHT_META);
        assert_eq!(u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]), 0);
        let len = u32::from_be_bytes([frame[5], frame[6], frame[7], frame[8]]) as usize;
        let json = &frame[VENC_FRAME_HEADER_BYTES + VENC_NONCE_LEN
            ..VENC_FRAME_HEADER_BYTES + VENC_NONCE_LEN + len];
        assert!(!json.is_empty());
    }

    fn pack_with_catalog(catalog: &[u8]) -> Vec<u8> {
        let (mut w, prefix) = VencWriter::new_with_catalog(TOKEN).unwrap();
        let mut out = prefix;
        out.extend_from_slice(&w.write_manifest(&meta("a.jpg", 1, "")).unwrap());
        out.extend_from_slice(&w.write_chunk(b"payload").unwrap());
        out.extend_from_slice(&w.write_catalog(catalog).unwrap());
        out.extend_from_slice(&w.finish().unwrap());
        out
    }

    #[test]
    fn catalog_payload_roundtrip_through_encrypted_frame() {
        use crate::runtime::media::catalog::{
            CatalogCategory, CatalogInput, PhotoCatalog,
        };
        let input = CatalogInput {
            v: 1,
            categories: vec![CatalogCategory {
                name: "旅行".to_string(),
                created_at: 1_763_500_000_000,
            }],
            assignments: vec![(7, 0)],
        };
        input.validate().unwrap();
        let catalog = input.to_catalog(vec![(
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262".to_string(),
            0,
        )]);
        let payload = catalog.to_json().unwrap();
        let bytes = pack_with_catalog(&payload);

        let mut reader = VencReader::open(Cursor::new(&bytes), bytes.len() as u64, TOKEN).unwrap();
        let mut parsed = None;
        loop {
            match reader.next_frame().unwrap() {
                Some(VencFrame::Catalog(payload)) => {
                    parsed = Some(PhotoCatalog::from_json(&payload).unwrap());
                }
                Some(VencFrame::Trailer {
                    frame_count,
                    body_bytes,
                }) => {
                    reader.verify_trailer(frame_count, body_bytes).unwrap();
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
        let parsed = parsed.expect("必须读到分类帧");
        assert_eq!(parsed.categories, catalog.categories);
        assert_eq!(parsed.assignments, catalog.assignments);
    }

    #[test]
    fn catalog_frame_roundtrip_and_version() {
        let bytes = pack_with_catalog(br#"{"v":1,"categories":[],"assignments":[]}"#);
        assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), VENC_VERSION_CATALOG);
        let mut reader = VencReader::open(Cursor::new(&bytes), bytes.len() as u64, TOKEN).unwrap();
        let mut catalog = None;
        loop {
            match reader.next_frame().unwrap() {
                Some(VencFrame::Manifest(_))
                | Some(VencFrame::MediaManifest(_))
                | Some(VencFrame::Chunk(_))
                | Some(VencFrame::ChunkSkipped) => {}
                Some(VencFrame::Catalog(payload)) => catalog = Some(payload.to_vec()),
                Some(VencFrame::Trailer {
                    frame_count,
                    body_bytes,
                }) => {
                    reader.verify_trailer(frame_count, body_bytes).unwrap();
                    break;
                }
                None => break,
            }
        }
        assert_eq!(
            catalog.unwrap(),
            br#"{"v":1,"categories":[],"assignments":[]}"#.to_vec()
        );
    }

    #[test]
    fn catalog_requires_version_and_single_frame() {
        let (mut base, _prefix) = VencWriter::new(TOKEN).unwrap();
        assert_eq!(base.write_catalog(b"{}").unwrap_err(), VencError::Invalid);

        let (mut writer, prefix) = VencWriter::new_with_catalog(TOKEN).unwrap();
        assert_eq!(writer.finish().unwrap_err(), VencError::Invalid);
        writer.write_manifest(&meta("a.jpg", 1, "")).unwrap();
        writer.write_chunk(b"x").unwrap();
        writer.write_catalog(b"{}").unwrap();
        assert_eq!(writer.write_catalog(b"{}").unwrap_err(), VencError::Invalid);
        let mut bytes = prefix;
        bytes.extend_from_slice(&writer.finish().unwrap());
        assert!(bytes.len() > VENC_PREFIX_BYTES);
    }

    #[test]
    fn v3_catalog_frame_is_rejected() {
        /* 版本 3 容器内出现分类帧：读取侧必须拒绝，而不是当作块帧。 */
        let (mut writer, prefix) = VencWriter::new(TOKEN).unwrap();
        writer.write_manifest(&meta("a.jpg", 1, "")).unwrap();
        writer.write_chunk(b"x").unwrap();
        let catalog_frame = writer.write_catalog_unchecked(b"{}").unwrap();
        let trailer = writer.finish().unwrap();
        let mut bytes = prefix;
        bytes.extend_from_slice(&catalog_frame);
        bytes.extend_from_slice(&trailer);

        let mut reader = VencReader::open(Cursor::new(&bytes), bytes.len() as u64, TOKEN).unwrap();
        let mut rejected = false;
        loop {
            match reader.next_frame() {
                Ok(Some(VencFrame::Trailer { .. })) | Ok(None) => break,
                Ok(Some(_)) => {}
                Err(VencError::Corrupt) => {
                    rejected = true;
                    break;
                }
                Err(_) => break,
            }
        }
        assert!(rejected, "版本 3 必须拒绝分类帧");
    }

    #[test]
    fn roundtrip_returns_manifest_and_chunks() {
        let bytes = pack();
        let (metas, chunks) = read_all(&bytes, TOKEN).unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].name, "a.jpg");
        assert_eq!(chunks, vec![b"hello-".to_vec(), b"world".to_vec()]);
    }

    #[test]
    fn wrong_token_fails_authentication() {
        let bytes = pack();
        assert_eq!(read_all(&bytes, "wrong-token").unwrap_err(), VencError::Auth);
    }

    #[test]
    fn tampering_any_frame_byte_fails_authentication() {
        let mut bytes = pack();
        let index = VENC_PREFIX_BYTES + VENC_FRAME_HEADER_BYTES + VENC_NONCE_LEN + 2;
        bytes[index] ^= 0x01;
        assert_eq!(read_all(&bytes, TOKEN).unwrap_err(), VencError::Auth);
    }

    #[test]
    fn truncated_and_trailing_bytes_are_rejected() {
        let mut bytes = pack();
        bytes.pop();
        assert!(read_all(&bytes, TOKEN).is_err());

        let mut appended = pack();
        appended.push(0);
        assert_eq!(read_all(&appended, TOKEN).unwrap_err(), VencError::Corrupt);
    }

    #[test]
    fn trailer_counts_mismatch_is_rejected() {
        let bytes = pack();
        let mut reader = VencReader::open(Cursor::new(&bytes), bytes.len() as u64, TOKEN).unwrap();
        let mut trailer = None;
        while let Some(frame) = reader.next_frame().unwrap() {
            if let VencFrame::Trailer {
                frame_count,
                body_bytes,
            } = frame
            {
                trailer = Some((frame_count, body_bytes));
            }
        }
        let (count, body) = trailer.expect("必须有尾部帧");
        assert!(reader.verify_trailer(count + 1, body).is_err());
        assert!(reader.verify_trailer(count, body + 1).is_err());
    }

    #[test]
    fn manifest_shape_rejects_unknown_or_missing_fields() {
        let mut value = serde_json::json!({
            "name": "a.jpg",
            "mime": "image/jpeg",
            "size": 10,
            "thumbB64": "",
            "fileHash": "a".repeat(64),
            "createdAt": 1,
            "chunkCount": 1,
        });
        assert!(LightMeta::from_json(value.to_string().as_bytes()).is_ok());

        value["extra"] = serde_json::json!(1);
        assert_eq!(
            LightMeta::from_json(value.to_string().as_bytes()).unwrap_err(),
            VencError::Corrupt
        );
        value.as_object_mut().unwrap().remove("extra");
        value.as_object_mut().unwrap().remove("mime");
        assert_eq!(
            LightMeta::from_json(value.to_string().as_bytes()).unwrap_err(),
            VencError::Corrupt
        );
    }

    #[test]
    fn manifest_limits_match_frontend_contract() {
        let mut m = meta("a.jpg", 1, "");
        assert!(m.validate().is_ok());

        m.name = String::new();
        assert_eq!(m.validate().unwrap_err(), VencError::Corrupt);
        m = meta("a.jpg", 1, "");
        m.mime = "m".repeat(129);
        assert_eq!(m.validate().unwrap_err(), VencError::Corrupt);
        m = meta("a.jpg", 1, "");
        m.size = 0;
        assert_eq!(m.validate().unwrap_err(), VencError::Corrupt);
        m = meta("a.jpg", 1, "");
        m.file_hash = "zz".repeat(32);
        assert_eq!(m.validate().unwrap_err(), VencError::Corrupt);
        m = meta("a.jpg", 0, "");
        assert_eq!(m.validate().unwrap_err(), VencError::Corrupt);
        m = meta("a.jpg", 1, "not-base64!");
        assert_eq!(m.validate().unwrap_err(), VencError::Corrupt);
    }

    #[test]
    fn chunk_and_whitespace_thumbnail_are_accepted() {
        let thumb = crate::runtime::protocol::base64_encode(b"thumb");
        let m = meta("a.jpg", 1, &thumb);
        assert!(m.validate().is_ok());
        assert_eq!(base64_decode(&m.thumb_b64).unwrap(), b"thumb");
    }

    #[test]
    fn sequential_frame_sequence_is_enforced() {
        let bytes = pack();
        let mut corrupted = bytes.clone();
        // 第二帧（第一个块帧）的 seq 改为 9：帧头在 AD 内，必然认证失败
        let first_frame_len = {
            let f = &bytes[VENC_PREFIX_BYTES..];
            let len = u32::from_be_bytes([f[5], f[6], f[7], f[8]]) as usize;
            VENC_FRAME_OVERHEAD + len
        };
        let second = VENC_PREFIX_BYTES + first_frame_len;
        corrupted[second + 1..second + 5].copy_from_slice(&9u32.to_be_bytes());
        assert_eq!(read_all(&corrupted, TOKEN).unwrap_err(), VencError::Corrupt);
    }

    #[test]
    fn media_version_roundtrips_manifest_and_chunks() {
        use crate::runtime::budget::PB_VIDEO_CHUNK_SIZE_BYTES;
        let (mut writer, prefix) = VencWriter::new_media(TOKEN).unwrap();
        let manifest = MediaLightMeta {
            name: "v.mp4".to_string(),
            mime: "video/mp4".to_string(),
            size: PB_VIDEO_CHUNK_SIZE_BYTES + 1,
            thumb_b64: String::new(),
            file_hash: "c".repeat(64),
            created_at: 1,
            chunk_count: 2,
            media_kind: "video".to_string(),
            duration_ms: 1_000,
            width: 1_920,
            height: 1_080,
            codec: "avc1".to_string(),
            chunk_size: PB_VIDEO_CHUNK_SIZE_BYTES,
        };
        let mut bytes = prefix;
        bytes.extend(writer.write_media_manifest(&manifest).unwrap());
        bytes.extend(
            writer
                .write_chunk(&vec![1u8; PB_VIDEO_CHUNK_SIZE_BYTES as usize])
                .unwrap(),
        );
        bytes.extend(writer.write_chunk(&[2u8; 1]).unwrap());
        bytes.extend(writer.write_catalog(br#"{"categories":[]}"#).unwrap());
        bytes.extend(writer.finish().unwrap());

        let mut reader =
            VencReader::open(Cursor::new(&bytes), bytes.len() as u64, TOKEN).unwrap();
        let mut manifest_seen = false;
        let mut chunks = 0u32;
        loop {
            match reader.next_frame().unwrap() {
                Some(VencFrame::MediaManifest(meta)) => {
                    assert_eq!(meta.chunk_count, 2);
                    assert_eq!(meta.media_kind, "video");
                    manifest_seen = true;
                }
                Some(VencFrame::Chunk(_)) => chunks += 1,
                Some(VencFrame::Catalog(_)) => {}
                Some(VencFrame::Trailer {
                    frame_count,
                    body_bytes,
                }) => {
                    reader.verify_trailer(frame_count, body_bytes).unwrap();
                    break;
                }
                Some(VencFrame::Manifest(_)) => panic!("媒体版本不应解析出旧清单"),
                Some(VencFrame::ChunkSkipped) => panic!("完整扫描不应出现跳过帧"),
                None => panic!("缺少尾部帧"),
            }
        }
        assert!(manifest_seen);
        assert_eq!(chunks, 2);
    }

    #[test]
    fn shallow_scan_skips_chunk_auth_and_still_verifies_trailer() {
        use crate::runtime::budget::PB_VIDEO_CHUNK_SIZE_BYTES;
        let (mut writer, prefix) = VencWriter::new_media(TOKEN).unwrap();
        let manifest = MediaLightMeta {
            name: "v.mp4".to_string(),
            mime: "video/mp4".to_string(),
            size: PB_VIDEO_CHUNK_SIZE_BYTES + 1,
            thumb_b64: String::new(),
            file_hash: "c".repeat(64),
            created_at: 1,
            chunk_count: 2,
            media_kind: "video".to_string(),
            duration_ms: 1_000,
            width: 1_920,
            height: 1_080,
            codec: "avc1".to_string(),
            chunk_size: PB_VIDEO_CHUNK_SIZE_BYTES,
        };
        let mut bytes = prefix;
        bytes.extend(writer.write_media_manifest(&manifest).unwrap());
        bytes.extend(
            writer
                .write_chunk(&vec![1u8; PB_VIDEO_CHUNK_SIZE_BYTES as usize])
                .unwrap(),
        );
        bytes.extend(writer.write_chunk(&[2u8; 1]).unwrap());
        /* 媒体版本分类帧可选：无分类容器也必须能通过尾部校验。 */
        bytes.extend(writer.finish().unwrap());

        let manifest_len = u32::from_be_bytes([
            bytes[VENC_PREFIX_BYTES + 5],
            bytes[VENC_PREFIX_BYTES + 6],
            bytes[VENC_PREFIX_BYTES + 7],
            bytes[VENC_PREFIX_BYTES + 8],
        ]) as usize;
        let chunk_start = VENC_PREFIX_BYTES + VENC_FRAME_OVERHEAD + manifest_len;
        let chunk_len = u32::from_be_bytes([
            bytes[chunk_start + 5],
            bytes[chunk_start + 6],
            bytes[chunk_start + 7],
            bytes[chunk_start + 8],
        ]) as usize;
        /* 篡改第一个块帧的密文区：浅扫描不认证块体，必须仍成功。 */
        let mut tampered = bytes.clone();
        let offset = chunk_start + VENC_FRAME_HEADER_BYTES + VENC_NONCE_LEN + chunk_len / 2;
        tampered[offset] ^= 0xff;

        let mut reader =
            VencReader::open(Cursor::new(&tampered), tampered.len() as u64, TOKEN).unwrap();
        let mut manifests = 0u32;
        let mut skipped = 0u32;
        loop {
            match reader.next_frame_shallow().unwrap() {
                Some(VencFrame::MediaManifest(_)) => manifests += 1,
                Some(VencFrame::ChunkSkipped) => skipped += 1,
                Some(VencFrame::Trailer {
                    frame_count,
                    body_bytes,
                }) => {
                    reader.verify_trailer(frame_count, body_bytes).unwrap();
                    assert_eq!(reader.bytes_read(), tampered.len() as u64);
                    break;
                }
                _ => panic!("浅扫描出现意外帧"),
            }
        }
        assert_eq!(manifests, 1);
        assert_eq!(skipped, 2);

        /* 深度扫描必须认证块帧并拒绝同一篡改样本。 */
        let mut deep =
            VencReader::open(Cursor::new(&tampered), tampered.len() as u64, TOKEN).unwrap();
        let mut rejected = false;
        loop {
            match deep.next_frame() {
                Ok(Some(VencFrame::Trailer { .. })) => break,
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(VencError::Auth) => {
                    rejected = true;
                    break;
                }
                Err(_) => break,
            }
        }
        assert!(rejected, "深度扫描必须发现块帧篡改");
    }

    #[test]
    fn container_limit_is_enforced_before_emitting() {
        let (mut w, _prefix) = VencWriter::new(TOKEN).unwrap();
        w.set_max_bytes(VENC_PREFIX_BYTES as u64 + 10);
        assert_eq!(
            w.write_manifest(&meta("a.jpg", 1, "")).unwrap_err(),
            VencError::TooLarge
        );
    }

    #[test]
    fn unsupported_version_and_kdf_are_rejected() {
        let bytes = pack();
        let mut version = bytes.clone();
        version[4..6].copy_from_slice(&(VENC_VERSION_MAX_SUPPORTED + 1).to_be_bytes());
        assert_eq!(
            read_all(&version, TOKEN).unwrap_err(),
            VencError::Unsupported
        );

        let mut kdf = bytes.clone();
        kdf[8..10].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(read_all(&kdf, TOKEN).unwrap_err(), VencError::Unsupported);

        let mut iterations = bytes.clone();
        iterations[10..14].copy_from_slice(&99_999u32.to_be_bytes());
        assert_eq!(
            read_all(&iterations, TOKEN).unwrap_err(),
            VencError::Corrupt
        );
    }

    #[test]
    fn oversized_container_is_rejected_before_parsing() {
        let bytes = pack();
        assert!(matches!(
            VencReader::open(
                Cursor::new(&bytes),
                VENC_MAX_CONTAINER_BYTES + 1,
                TOKEN
            ),
            Err(VencError::TooLarge)
        ));
    }
}
