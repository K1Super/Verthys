/*
 * media/video/thumb — 视频封面旋转、缩放与 JPEG 预算编码
 *
 * 单一职责：把解码得到的 RGB 帧转到显示方向，按像素上限缩放，并在
 * 字节预算内选择 JPEG 质量。不负责容器识别、解码与导入状态。
 */

use image::{imageops, RgbImage};

/// 帧平均亮度（0–255）：用于跳过片头黑帧。
///
/// 大图按约 1/64 网格抽样，避免为亮度检测再整帧扫描一遍。
pub(crate) fn average_luma(img: &RgbImage) -> u64 {
    let (width, height) = (img.width(), img.height());
    if width == 0 || height == 0 {
        return 0;
    }
    let step_x = (width / 64).max(1) as usize;
    let step_y = (height / 64).max(1) as usize;
    let mut sum = 0u64;
    let mut count = 0u64;
    for y in (0..height as usize).step_by(step_y) {
        for x in (0..width as usize).step_by(step_x) {
            let pixel = img.get_pixel(x as u32, y as u32);
            sum += (pixel[0] as u64 * 299 + pixel[1] as u64 * 587 + pixel[2] as u64 * 114) / 1000;
            count += 1;
        }
    }
    sum / count.max(1)
}

/// 按容器旋转元数据转到显示方向（顺时针角度）。
///
/// 返回显示方向下的图像与尺寸；未知角度按 0 处理。
pub(crate) fn orient(img: RgbImage, rotation: u32) -> (RgbImage, u32, u32) {
    let img = match rotation {
        90 => imageops::rotate90(&img),
        180 => imageops::rotate180(&img),
        270 => imageops::rotate270(&img),
        _ => img,
    };
    let (width, height) = (img.width(), img.height());
    (img, width, height)
}

/// 缩放并编码到字节预算内；全部质量档仍超预算即失败。
pub(crate) fn fit_jpeg(
    img: &RgbImage,
    max_px: u32,
    max_bytes: usize,
    qualities: &[u8],
) -> Result<Vec<u8>, String> {
    let resized = resize_max(img, max_px);
    for &quality in qualities {
        let mut out = Vec::new();
        let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality);
        encoder
            .encode_image(&resized)
            .map_err(|e| format!("封面编码失败: {}", e))?;
        if out.len() <= max_bytes {
            return Ok(out);
        }
    }
    Err("封面编码超出预算，已拒绝该文件".to_string())
}

/// 等比缩放到最长边不超过 `max_px`；短边至少 1 像素。
fn resize_max(img: &RgbImage, max_px: u32) -> RgbImage {
    let (target_w, target_h) = fit_dimensions(img.width(), img.height(), max_px);
    if (target_w, target_h) == (img.width(), img.height()) {
        return img.clone();
    }
    imageops::resize(img, target_w, target_h, imageops::FilterType::Lanczos3)
}

/// 等比缩放后的尺寸：用于让解码器直接输出不超过预算的画面。
pub(crate) fn fit_dimensions(width: u32, height: u32, max_px: u32) -> (u32, u32) {
    if width == 0 || height == 0 {
        return (1, 1);
    }
    let longest = width.max(height);
    if longest <= max_px {
        return (width, height);
    }
    let scale = max_px as f64 / longest as f64;
    (
        ((width as f64 * scale).round() as u32).max(1),
        ((height as f64 * scale).round() as u32).max(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgb;

    fn gradient(width: u32, height: u32) -> RgbImage {
        RgbImage::from_fn(width, height, |x, y| {
            Rgb([
                (x % 256) as u8,
                (y % 256) as u8,
                ((x + y) % 256) as u8,
            ])
        })
    }

    #[test]
    fn orientation_swaps_dimensions_for_quarter_turns() {
        let img = RgbImage::from_pixel(40, 20, Rgb([200, 100, 50]));
        let (rotated, width, height) = orient(img, 90);
        assert_eq!((width, height), (20, 40));
        assert_eq!((rotated.width(), rotated.height()), (20, 40));
    }

    #[test]
    fn black_frame_detection_distinguishes_content() {
        let black = RgbImage::from_pixel(32, 32, Rgb([0, 0, 0]));
        assert_eq!(average_luma(&black), 0);
        let bright = RgbImage::from_pixel(32, 32, Rgb([255, 255, 255]));
        assert!(average_luma(&bright) > 250);
    }

    #[test]
    fn jpeg_fits_thumb_budget_and_is_jpeg() {
        let img = gradient(1920, 1080);
        let jpeg = fit_jpeg(&img, 400, 33_750, &[70, 50, 40]).unwrap();
        assert!(jpeg.len() <= 33_750);
        assert_eq!(&jpeg[..2], &[0xFF, 0xD8]);
    }

    #[test]
    fn impossible_budget_is_rejected() {
        let img = gradient(320, 240);
        assert!(fit_jpeg(&img, 400, 8, &[70, 50, 40]).is_err());
    }

    #[test]
    fn resize_preserves_aspect_ratio() {
        let img = gradient(3840, 2160);
        let resized = resize_max(&img, 1280);
        assert_eq!(resized.width(), 1280);
        assert_eq!(resized.height(), 720);
    }
}
