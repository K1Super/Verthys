/*
 * media/video/mf — Media Foundation 探测、解码与封面抽帧
 *
 * 单一职责：COM/MF 生命周期、源读取器配置、元数据读取与指定时刻取帧。
 * 不负责容器识别、缩放编码与导入状态。
 *
 * 失败语义：任何一步失败都返回可读原因，由导入侧归类为 unsupported-codec
 * 或 probe-failed；不允许无封面入库，也不把不可解码伪装成成功。
 */

use std::path::Path;

use image::RgbImage;
use windows::core::{GUID, HSTRING, PROPVARIANT};
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::Media::MediaFoundation::*;
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};

use crate::runtime::budget::{PB_PHOTO_THUMB_MAX_CHARS, PB_VIDEO_PREVIEW_JPEG_MAX_BYTES};

use super::thumb;
use super::VideoProbe;

const VIDEO_STREAM: u32 = MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32;
const AUDIO_STREAM: u32 = MF_SOURCE_READER_FIRST_AUDIO_STREAM.0 as u32;
const MEDIA_SOURCE: u32 = MF_SOURCE_READER_MEDIASOURCE.0 as u32;

/// 400px 封面质量序列：按序降质直到落入 meta 字符预算。
const THUMB_QUALITIES: &[u8] = &[70, 50, 40];
/// 1280px 预览质量序列：按序降质直到落入 2MiB 预算。
const PREVIEW_QUALITIES: &[u8] = &[80, 70, 60, 50, 40];
/// 黑帧判定阈值（0–255 平均亮度）。
const BLACK_FRAME_LUMA: u64 = 24;
/// 单次取帧的最大样本读取次数：异常文件不得让导入无限等待。
const MAX_SAMPLES_PER_SEEK: usize = 120;

/// COM/MF 作用域：每个探测线程独立初始化，Drop 时按引用计数退出。
struct ComScope {
    mf: bool,
    com: bool,
}

impl ComScope {
    fn enter() -> Result<Self, String> {
        unsafe {
            let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
            let com = if hr.is_ok() {
                true
            } else if hr == RPC_E_CHANGED_MODE {
                /* 线程已以其它套间模型初始化：沿用现有套间，不重复计数。 */
                false
            } else {
                return Err(format!(
                    "COM 初始化失败: {}",
                    windows::core::Error::from(hr)
                ));
            };
            if let Err(e) = MFStartup(MF_VERSION, MFSTARTUP_LITE) {
                if com {
                    CoUninitialize();
                }
                return Err(format!("Media Foundation 初始化失败: {}", e));
            }
            Ok(Self { mf: true, com })
        }
    }
}

impl Drop for ComScope {
    fn drop(&mut self) {
        unsafe {
            if self.mf {
                let _ = MFShutdown();
            }
            if self.com {
                CoUninitialize();
            }
        }
    }
}

pub(crate) fn probe(path: &Path) -> Result<VideoProbe, String> {
    let _com = ComScope::enter()?;
    /* 源读取器必须显式启用视频处理：H.264/HEVC 解码器输出 NV12，
     * 转 RGB32 与缩放依赖内部视频处理器，未启用时 SetCurrentMediaType
     * 会以 0xC00D36B4 拒绝。 */
    let mut attributes: Option<IMFAttributes> = None;
    unsafe { MFCreateAttributes(&mut attributes, 1) }
        .map_err(|e| format!("初始化视频读取属性失败: {}", e))?;
    let attributes = attributes.ok_or_else(|| "初始化视频读取属性失败".to_string())?;
    unsafe { attributes.SetUINT32(&MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, 1) }
        .map_err(|e| format!("启用视频处理失败: {}", e))?;
    let url = HSTRING::from(file_url(path));
    let reader = unsafe { MFCreateSourceReaderFromURL(&url, &attributes) }
        .map_err(|e| format!("打开视频失败: {}", e))?;

    let native = unsafe { reader.GetNativeMediaType(VIDEO_STREAM, 0) }
        .map_err(|e| format!("视频轨不可用: {}", e))?;
    let subtype = unsafe { native.GetGUID(&MF_MT_SUBTYPE) }
        .map_err(|e| format!("读取视频编码失败: {}", e))?;
    let codec = if subtype == MFVideoFormat_H264 {
        "avc1"
    } else if subtype == MFVideoFormat_HEVC {
        "hvc1"
    } else {
        return Err("视频编码不受支持（仅 H.264 / HEVC）".to_string());
    };

    let packed = unsafe { native.GetUINT64(&MF_MT_FRAME_SIZE) }
        .map_err(|e| format!("读取视频尺寸失败: {}", e))?;
    let (width, height) = ((packed >> 32) as u32, packed as u32);
    if width == 0 || height == 0 {
        return Err("视频尺寸非法".to_string());
    }
    let rotation = unsafe { native.GetUINT32(&MF_MT_VIDEO_ROTATION) }.unwrap_or(0);
    let transfer = unsafe { native.GetUINT32(&MF_MT_TRANSFER_FUNCTION) }.unwrap_or(0);
    let primaries = unsafe { native.GetUINT32(&MF_MT_VIDEO_PRIMARIES) }.unwrap_or(0);
    if has_hdr(transfer, primaries) {
        return Err("HDR 视频暂未开放准入（需播放色彩验证）".to_string());
    }
    /* 显示尺寸取原始分辨率并矫正旋转；解码输出限制在 1280 内，
     * 由系统视频处理器缩放，避免 4K/8K 帧按全尺寸驻留内存。 */
    let (display_width, display_height) = if rotation == 90 || rotation == 270 {
        (height, width)
    } else {
        (width, height)
    };
    let (frame_width, frame_height) = thumb::fit_dimensions(width, height, 1280);

    let duration_pv = unsafe { reader.GetPresentationAttribute(MEDIA_SOURCE, &MF_PD_DURATION) }
        .map_err(|e| format!("读取视频时长失败: {}", e))?;
    let duration_100ns =
        u64::try_from(&duration_pv).map_err(|_| "视频时长格式非法".to_string())?;
    let duration_ms = duration_100ns / 10_000;
    if duration_ms == 0 {
        return Err("视频时长非法".to_string());
    }

    verify_audio_decode(&reader)?;
    /* 优先请求 1280 输出限制内存；部分编码/分辨率组合不接受显式尺寸，
     * 回退到解码器原生输出，再按实际尺寸读取并由缩略图阶段缩放。 */
    let (frame_width, frame_height, stride) =
        match configure_rgb32(&reader, Some((frame_width, frame_height))) {
            Ok(value) => value,
            Err(first) => match configure_rgb32(&reader, None) {
                Ok(value) => value,
                Err(_) => return Err(first),
            },
        };

    /* 10% / 25% / 50% 三帧采样，选首帧非黑画面；全黑时回退首帧。 */
    let mut fallback: Option<RgbImage> = None;
    let mut chosen: Option<RgbImage> = None;
    for ratio in [10u64, 25, 50] {
        let position = duration_100ns.saturating_mul(ratio) / 100;
        let Ok(frame) = read_frame(&reader, position, frame_width, frame_height, stride) else {
            continue;
        };
        let (oriented, _, _) = thumb::orient(frame, rotation);
        if thumb::average_luma(&oriented) > BLACK_FRAME_LUMA {
            chosen = Some(oriented);
            break;
        }
        if fallback.is_none() {
            fallback = Some(oriented);
        }
    }
    let frame = chosen
        .or(fallback)
        .ok_or_else(|| "无法解码视频帧，已拒绝导入".to_string())?;

    let thumb_budget = (PB_PHOTO_THUMB_MAX_CHARS as usize) / 4 * 3;
    let thumb_jpeg = thumb::fit_jpeg(&frame, 400, thumb_budget, THUMB_QUALITIES)?;
    let preview_jpeg = thumb::fit_jpeg(
        &frame,
        1280,
        PB_VIDEO_PREVIEW_JPEG_MAX_BYTES as usize,
        PREVIEW_QUALITIES,
    )?;

    Ok(VideoProbe {
        duration_ms,
        width: display_width,
        height: display_height,
        codec: codec.to_string(),
        thumb_jpeg,
        preview_jpeg,
    })
}

/// 有音频轨时尝试配置 PCM 输出：解码器缺失即拒绝，避免“有画面无声音”。
fn verify_audio_decode(reader: &IMFSourceReader) -> Result<(), String> {
    let native = match unsafe { reader.GetNativeMediaType(AUDIO_STREAM, 0) } {
        Ok(native) => native,
        Err(_) => return Ok(()),
    };
    let channels = unsafe { native.GetUINT32(&MF_MT_AUDIO_NUM_CHANNELS) }
        .unwrap_or(2)
        .clamp(1, 8);
    let rate = unsafe { native.GetUINT32(&MF_MT_AUDIO_SAMPLES_PER_SECOND) }.unwrap_or(48_000);
    if !(8_000..=192_000).contains(&rate) {
        return Err("音频采样率非法".to_string());
    }

    let pcm = unsafe { MFCreateMediaType() }.map_err(|e| format!("创建音频输出失败: {}", e))?;
    unsafe { pcm.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Audio) }
        .map_err(|e| format!("配置音频输出失败: {}", e))?;
    unsafe { pcm.SetGUID(&MF_MT_SUBTYPE, &MFAudioFormat_PCM) }
        .map_err(|e| format!("配置音频输出失败: {}", e))?;
    unsafe { pcm.SetUINT32(&MF_MT_AUDIO_NUM_CHANNELS, channels) }
        .map_err(|e| format!("配置音频输出失败: {}", e))?;
    unsafe { pcm.SetUINT32(&MF_MT_AUDIO_SAMPLES_PER_SECOND, rate) }
        .map_err(|e| format!("配置音频输出失败: {}", e))?;
    unsafe { pcm.SetUINT32(&MF_MT_AUDIO_BITS_PER_SAMPLE, 16) }
        .map_err(|e| format!("配置音频输出失败: {}", e))?;
    unsafe { reader.SetCurrentMediaType(AUDIO_STREAM, None, &pcm) }
        .map_err(|_| "音频轨不可解码，已拒绝导入".to_string())?;
    Ok(())
}

/// 把视频流输出配置为 RGB32：由系统视频处理器完成色彩转换与缩放。
///
/// `size` 为期望输出尺寸；`None` 表示让解码器选择原生尺寸。返回实际输出
/// 尺寸与行跨度，调用方必须按实际尺寸分配/读取帧缓冲。
fn configure_rgb32(
    reader: &IMFSourceReader,
    size: Option<(u32, u32)>,
) -> Result<(u32, u32, i32), String> {
    let out = unsafe { MFCreateMediaType() }.map_err(|e| format!("创建视频输出失败: {}", e))?;
    unsafe { out.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video) }
        .map_err(|e| format!("配置视频输出失败: {}", e))?;
    unsafe { out.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_RGB32) }
        .map_err(|e| format!("配置视频输出失败: {}", e))?;
    if let Some((width, height)) = size {
        unsafe { out.SetUINT64(&MF_MT_FRAME_SIZE, ((width as u64) << 32) | height as u64) }
            .map_err(|e| format!("配置视频输出失败: {}", e))?;
    }
    unsafe { reader.SetCurrentMediaType(VIDEO_STREAM, None, &out) }
        .map_err(|e| format!("视频解码不可用: {}", e))?;

    let current = unsafe { reader.GetCurrentMediaType(VIDEO_STREAM) }
        .map_err(|e| format!("读取解码输出失败: {}", e))?;
    let packed = unsafe { current.GetUINT64(&MF_MT_FRAME_SIZE) }.unwrap_or(0);
    let (width, height) = if packed != 0 {
        ((packed >> 32) as u32, packed as u32)
    } else {
        size.ok_or_else(|| "解码输出缺少尺寸声明".to_string())?
    };
    if width == 0 || height == 0 {
        return Err("解码输出尺寸非法".to_string());
    }
    let stride = unsafe { current.GetUINT32(&MF_MT_DEFAULT_STRIDE) }
        .map(|value| value as i32)
        .unwrap_or((width * 4) as i32);
    Ok((width, height, stride))
}

/// 本地路径转 file URL：MF 按 URL 解析，路径中的 `#`、空格等必须转义。
fn file_url(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let raw = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let text = raw.replace('\\', "/");
    let mut url = String::with_capacity(text.len() + 16);
    url.push_str("file:///");
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric()
            || matches!(ch, '/' | ':' | '-' | '_' | '.' | '~')
        {
            url.push(ch);
        } else if ch.is_ascii() {
            url.push_str(&format!("%{:02X}", ch as u32));
        } else {
            url.push(ch);
        }
    }
    url
}

fn has_hdr(transfer: u32, primaries: u32) -> bool {
    /* PQ(15)/HLG(16)/BT.2020 传输(12/13) 或 BT.2020/P3/ACES 原色：
     * 在播放色彩验证缺失时按不可准入处理，避免带病入库。 */
    matches!(transfer, 12 | 13 | 15 | 16) || matches!(primaries, 9 | 11 | 12)
}

/// 定位并读取一帧；返回原始帧缓冲（显示方向旋转由调用方处理）。
fn read_frame(
    reader: &IMFSourceReader,
    position_100ns: u64,
    width: u32,
    height: u32,
    stride: i32,
) -> Result<RgbImage, String> {
    let time_format = GUID::zeroed();
    /* SetCurrentPosition 的 PROPVARIANT 必须是 VT_I8；
     * VT_UI8 会被拒绝为 E_INVALIDARG。 */
    let position = PROPVARIANT::from(position_100ns as i64);
    unsafe { reader.SetCurrentPosition(&time_format, &position) }
        .map_err(|e| format!("视频定位失败: {}", e))?;

    for _ in 0..MAX_SAMPLES_PER_SEEK {
        let mut flags = 0u32;
        let mut sample: Option<IMFSample> = None;
        unsafe {
            reader.ReadSample(
                VIDEO_STREAM,
                0,
                None,
                Some(&mut flags),
                None,
                Some(&mut sample),
            )
        }
        .map_err(|e| format!("视频帧读取失败: {}", e))?;
        if flags & (MF_SOURCE_READERF_ENDOFSTREAM.0 as u32) != 0 {
            return Err("视频定位后无可用帧".to_string());
        }
        if flags & (MF_SOURCE_READERF_ERROR.0 as u32) != 0 {
            return Err("视频解码失败".to_string());
        }
        let Some(sample) = sample else {
            continue;
        };
        return sample_to_rgb(&sample, width, height, stride);
    }
    Err("视频帧读取超出重试上限".to_string())
}

/// 样本缓冲转 RGB：RGB32 在内存中按 B,G,R,A 排列，stride 符号表示行方向。
fn sample_to_rgb(
    sample: &IMFSample,
    width: u32,
    height: u32,
    stride: i32,
) -> Result<RgbImage, String> {
    let buffer = unsafe { sample.ConvertToContiguousBuffer() }
        .map_err(|e| format!("读取视频帧缓冲失败: {}", e))?;
    let mut ptr: *mut u8 = std::ptr::null_mut();
    unsafe { buffer.Lock(&mut ptr, None, None) }
        .map_err(|e| format!("锁定视频帧缓冲失败: {}", e))?;
    let length = unsafe { buffer.GetCurrentLength() }
        .map_err(|e| format!("读取视频帧长度失败: {}", e))? as usize;

    let result = (|| {
        if ptr.is_null() || length == 0 {
            return Err("视频帧缓冲为空".to_string());
        }
        let stride = if stride == 0 {
            (width * 4) as i32
        } else {
            stride
        };
        let row_bytes = stride.unsigned_abs() as usize;
        if row_bytes < width as usize * 4 {
            return Err("视频帧行跨度非法".to_string());
        }
        let needed = row_bytes
            .checked_mul(height as usize)
            .ok_or_else(|| "视频帧尺寸溢出".to_string())?;
        if length < needed {
            return Err("视频帧缓冲尺寸不符".to_string());
        }
        let data = unsafe { std::slice::from_raw_parts(ptr, length) };
        let mut out = RgbImage::new(width, height);
        for y in 0..height as usize {
            let source_row = if stride < 0 {
                height as usize - 1 - y
            } else {
                y
            };
            let row = &data[source_row * row_bytes..source_row * row_bytes + width as usize * 4];
            for x in 0..width as usize {
                let offset = x * 4;
                out.put_pixel(
                    x as u32,
                    y as u32,
                    image::Rgb([row[offset + 2], row[offset + 1], row[offset]]),
                );
            }
        }
        Ok(out)
    })();

    let _ = unsafe { buffer.Unlock() };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hdr_detection_covers_pq_hlg_and_wide_primaries() {
        assert!(has_hdr(15, 0));
        assert!(has_hdr(16, 0));
        assert!(has_hdr(0, 9));
        assert!(!has_hdr(0, 0));
        assert!(!has_hdr(5, 2));
    }

    #[test]
    fn local_paths_become_escaped_file_urls() {
        assert_eq!(
            file_url(Path::new(r"C:\videos\a b#1.mp4")),
            "file:///C:/videos/a%20b%231.mp4"
        );
        /* 非 ASCII 字符保持原文：Media Foundation 的 URL 处理器按 UTF-16
         * 解析路径，逐字节百分号编码会被当成字面文件名并报路径不存在。 */
        assert_eq!(
            file_url(Path::new(r"\\?\D:\媒体\片段.mp4")),
            "file:///D:/媒体/片段.mp4"
        );
    }
}
