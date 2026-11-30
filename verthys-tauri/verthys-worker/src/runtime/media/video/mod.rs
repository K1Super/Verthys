/*
 * media/video — 视频容器识别与系统解码探测
 *
 * 单一职责：按内容识别视频容器，调用 Media Foundation 探测元数据并抽取
 * 封面帧。不负责分块、加密、落库与播放。
 *
 * 准入边界：v1 只接受 MP4/MOV 家族（ISO BMFF 顶层 box：ftyp/styp/moov/
 * mdat/moof/sidx）；MKV/AVI/TS/WMV/FLV/WebM 按容器显式拒绝并提示转封装。
 * 内容嗅探是准入的唯一依据；扩展名只在嗅探失败时决定错误语义，保证视频
 * 文件不会被照片管线接管并误报为“超过单张照片上限”。
 */

#[cfg(windows)]
mod mf;
pub(crate) mod stream_job;
mod thumb;

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// 探测结果：尺寸已按容器旋转元数据矫正为显示方向。
pub(crate) struct VideoProbe {
    pub(crate) duration_ms: u64,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) codec: String,
    pub(crate) thumb_jpeg: Vec<u8>,
    pub(crate) preview_jpeg: Vec<u8>,
}

/// 容器识别结果。
pub(crate) enum ContainerKind {
    /// MP4/MOV 家族：交由系统解码器严格探测。
    Mp4,
    /// 已知视频容器但 v1 不支持：携带面向用户的转封装提示。
    Rejected(&'static str),
    /// 不是视频容器：按照片链路继续处理。
    NotVideo,
}

/// 魔数嗅探头部字节数：覆盖 WebM/AVI/ASF/FLV/TS 判定所需的最长前缀。
const SNIFF_HEAD_BYTES: usize = 512;
/// 顶层 box 扫描上限：正常 MP4/MOV 的 ftyp/styp 位于最前几个 box 内。
const MAX_TOP_LEVEL_BOXES: u32 = 16;
/// 顶层 box 扫描跨度上限：超出仍无定论即判为非视频，避免照片为嗅探付大范围 I/O。
const MAX_TOP_LEVEL_SPAN: u64 = 16 * 1024 * 1024;

pub(crate) fn detect_container(path: &Path) -> Result<ContainerKind, String> {
    let mut file = File::open(path).map_err(|e| format!("打开文件失败: {}", e))?;
    let size = file
        .metadata()
        .map_err(|e| format!("读取文件属性失败: {}", e))?
        .len();
    let mut head = [0u8; SNIFF_HEAD_BYTES];
    let mut filled = 0usize;
    while filled < head.len() {
        let read = file
            .read(&mut head[filled..])
            .map_err(|e| format!("读取文件失败: {}", e))?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    if is_mp4_family(&mut file, size)? {
        return Ok(ContainerKind::Mp4);
    }
    Ok(classify_known_rejections(&head[..filled]))
}

fn classify_known_rejections(data: &[u8]) -> ContainerKind {
    if data.len() >= 4 && data[..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return ContainerKind::Rejected("视频容器暂不支持（WebM/MKV），请先转封装为 MP4");
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"AVI " {
        return ContainerKind::Rejected("AVI 容器暂不支持，请先转封装为 MP4");
    }
    if data.len() >= 4 && data[..4] == [0x30, 0x26, 0xB2, 0x75] {
        return ContainerKind::Rejected("WMV/ASF 容器暂不支持，请先转封装为 MP4");
    }
    if data.len() >= 3 && &data[..3] == b"FLV" {
        return ContainerKind::Rejected("FLV 容器暂不支持，请先转封装为 MP4");
    }
    if data.len() >= 377 && data[0] == 0x47 && data[188] == 0x47 && data[376] == 0x47 {
        return ContainerKind::Rejected("TS 容器暂不支持，请先转封装为 MP4");
    }
    ContainerKind::NotVideo
}

/// ISO BMFF 识别：按顶层 box 头逐级推进，不假设 ftyp 固定在第 4 字节。
///
/// 部分导出工具会在 ftyp 前插入 free/skip/wide/uuid，QuickTime 常以 mdat
/// 开头、moov 置尾，碎片封装则以 styp/moof/sidx 开头。只检查前 8 字节会
/// 把这些文件误判为照片，最终撞上 100 MiB 照片上限并掩盖真实原因。
///
/// 命中即归入 MP4 家族；能否解码仍由 Media Foundation 严格探测决定。
/// 采用 seek 读取 box 头而非固定缓冲，前置填充 box 再大也不会漏判。
fn is_mp4_family(file: &mut File, size: u64) -> Result<bool, String> {
    const MEDIA_BOXES: [&[u8; 4]; 6] = [b"ftyp", b"styp", b"moov", b"mdat", b"moof", b"sidx"];
    const SKIPPABLE_BOXES: [&[u8; 4]; 4] = [b"free", b"skip", b"wide", b"uuid"];

    let mut offset = 0u64;
    for _ in 0..MAX_TOP_LEVEL_BOXES {
        if offset + 8 > size || offset > MAX_TOP_LEVEL_SPAN {
            return Ok(false);
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("文件定位失败: {}", e))?;
        let mut header = [0u8; 16];
        let mut filled = 0usize;
        while filled < header.len() {
            let read = file
                .read(&mut header[filled..])
                .map_err(|e| format!("读取文件失败: {}", e))?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        if filled < 8 {
            return Ok(false);
        }
        let size32 = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as u64;
        let box_type = &header[4..8];
        if MEDIA_BOXES.iter().any(|kind| *kind == box_type) {
            return Ok(true);
        }
        if !SKIPPABLE_BOXES.iter().any(|kind| *kind == box_type) {
            return Ok(false);
        }
        let step = if size32 == 1 {
            /* largesize：box 头扩展为 16 字节。 */
            if filled < 16 {
                return Ok(false);
            }
            u64::from_be_bytes([
                header[8], header[9], header[10], header[11],
                header[12], header[13], header[14], header[15],
            ])
        } else if size32 == 0 {
            /* size=0 表示延伸到文件末尾，不可能再跟出 ftyp/styp。 */
            return Ok(false);
        } else {
            size32
        };
        if step < 8 {
            return Ok(false);
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => return Ok(false),
        };
    }
    Ok(false)
}

/// 用户意图为视频的扩展名。
///
/// 只决定嗅探失败时的错误语义：必须显式按视频拒绝，绝不能落入照片管线
/// 并报出“超过单张照片上限”这类误导性错误。准入仍由内容嗅探决定。
pub(crate) fn has_video_extension(path: &Path) -> bool {
    const VIDEO_EXTENSIONS: [&str; 21] = [
        "mp4", "mov", "m4v", "mkv", "webm", "avi", "ts", "m2ts", "mts", "wmv", "asf", "flv",
        "mpg", "mpeg", "mpe", "3gp", "3g2", "ogv", "vob", "rm", "rmvb",
    ];
    let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
        return false;
    };
    let extension = extension.to_ascii_lowercase();
    VIDEO_EXTENSIONS.contains(&extension.as_str())
}

/// 系统解码探测与封面抽取；非 Windows 目标显式失败，不静默降级。
pub(crate) fn probe(path: &Path) -> Result<VideoProbe, String> {
    #[cfg(windows)]
    {
        mf::probe(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err("视频探测仅支持 Windows".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn classify_bytes(bytes: &[u8]) -> ContainerKind {
        let dir = std::env::temp_dir().join(format!(
            "vty-video-sniff-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("probe.bin");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(bytes).unwrap();
        drop(file);
        let result = detect_container(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        result
    }

    #[test]
    fn mp4_ftyp_is_recognized_by_content() {
        let mut bytes = vec![0u8; 24];
        bytes[4..8].copy_from_slice(b"ftyp");
        bytes[8..12].copy_from_slice(b"isom");
        assert!(matches!(classify_bytes(&bytes), ContainerKind::Mp4));
    }

    #[test]
    fn known_rejected_containers_carry_hints() {
        let ebml = [0x1A, 0x45, 0xDF, 0xA3, 0, 0, 0, 0];
        assert!(matches!(
            classify_bytes(&ebml),
            ContainerKind::Rejected(reason) if reason.contains("WebM")
        ));

        let mut avi = vec![0u8; 16];
        avi[..4].copy_from_slice(b"RIFF");
        avi[8..12].copy_from_slice(b"AVI ");
        assert!(matches!(
            classify_bytes(&avi),
            ContainerKind::Rejected(reason) if reason.contains("AVI")
        ));

        assert!(matches!(
            classify_bytes(b"FLV\x01\x05\x00"),
            ContainerKind::Rejected(reason) if reason.contains("FLV")
        ));

        let mut ts = vec![0u8; 512];
        ts[0] = 0x47;
        ts[188] = 0x47;
        ts[376] = 0x47;
        assert!(matches!(
            classify_bytes(&ts),
            ContainerKind::Rejected(reason) if reason.contains("TS")
        ));
    }

    #[test]
    fn mp4_with_leading_free_box_is_recognized() {
        /* 真实存在的封装：ftyp 前插入 free 填充 box，旧的 8 字节判定
         * 会把它当照片并撞上 100 MiB 上限。 */
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&32u32.to_be_bytes());
        bytes.extend_from_slice(b"free");
        bytes.extend_from_slice(&[0u8; 24]);
        bytes.extend_from_slice(&24u32.to_be_bytes());
        bytes.extend_from_slice(b"ftyp");
        bytes.extend_from_slice(b"isom");
        bytes.extend_from_slice(&[0u8; 12]);
        assert!(matches!(classify_bytes(&bytes), ContainerKind::Mp4));
    }

    #[test]
    fn mp4_without_ftyp_but_moov_first_is_recognized() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&16u32.to_be_bytes());
        bytes.extend_from_slice(b"moov");
        bytes.extend_from_slice(&[0u8; 8]);
        assert!(matches!(classify_bytes(&bytes), ContainerKind::Mp4));
    }

    #[test]
    fn quicktime_with_mdat_first_is_recognized() {
        /* QuickTime 常见布局：mdat 在前、moov 置尾。 */
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&16u32.to_be_bytes());
        bytes.extend_from_slice(b"mdat");
        bytes.extend_from_slice(&[0u8; 8]);
        assert!(matches!(classify_bytes(&bytes), ContainerKind::Mp4));
    }

    #[test]
    fn fragmented_mp4_segment_is_recognized() {
        /* 碎片封装（styp/moof/sidx）没有前置 ftyp，同样必须归入视频链路。 */
        for box_type in [b"styp", b"moof", b"sidx"] {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&16u32.to_be_bytes());
            bytes.extend_from_slice(box_type);
            bytes.extend_from_slice(&[0u8; 8]);
            assert!(
                matches!(classify_bytes(&bytes), ContainerKind::Mp4),
                "{} 开头的碎片封装应识别为视频",
                String::from_utf8_lossy(box_type)
            );
        }
    }

    #[test]
    fn mp4_with_leading_box_beyond_fixed_buffer_is_recognized() {
        /* 前置 free box 超过任何固定读取缓冲（这里 128 KiB）也不得漏判：
         * box 扫描按真实 box 头 seek，而不是依赖一次性读入的头部窗口。 */
        let filler = 128 * 1024usize;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(filler as u32).to_be_bytes());
        bytes.extend_from_slice(b"free");
        bytes.resize(filler, 0);
        bytes.extend_from_slice(&24u32.to_be_bytes());
        bytes.extend_from_slice(b"ftyp");
        bytes.extend_from_slice(b"isom");
        bytes.extend_from_slice(&[0u8; 12]);
        assert!(matches!(classify_bytes(&bytes), ContainerKind::Mp4));
    }

    #[test]
    fn video_extension_detection_is_case_insensitive() {
        assert!(has_video_extension(Path::new(r"D:\媒体\片段.MP4")));
        assert!(has_video_extension(Path::new("a.mov")));
        assert!(has_video_extension(Path::new("a.mkv")));
        assert!(!has_video_extension(Path::new("a.jpg")));
        assert!(!has_video_extension(Path::new("no-extension")));
    }

    #[test]
    fn unknown_bytes_are_not_treated_as_mp4() {
        let mut bytes = vec![0u8; 32];
        bytes[4..8].copy_from_slice(b"junk");
        assert!(matches!(classify_bytes(&bytes), ContainerKind::NotVideo));
    }

    #[test]
    fn jpeg_header_is_not_a_video_container() {
        assert!(matches!(
            classify_bytes(&[0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, b'J', b'F']),
            ContainerKind::NotVideo
        ));
    }
}
