/*
 * video_media_controller/range — HTTP Range 解析（纯函数）
 *
 * 单一职责：把单区间 `bytes=` 头解析为闭区间并截断到 8MiB 窗口。
 * 不访问 worker、不写响应；非法/越界由调用方映射为 416。
 */

/// 闭区间 [start, end]。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ByteRange {
    pub(crate) start: u64,
    pub(crate) end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RangeError {
    /// 头格式非法（缺前缀、多区间、非数字）
    Malformed,
    /// 区间与资源不相交或资源为空
    Unsatisfiable,
}

/// 解析 `bytes=` 单区间；`end` 同时受资源大小与 `max_window` 截断。
pub(crate) fn parse_range(
    header: &str,
    size: u64,
    max_window: u64,
) -> Result<ByteRange, RangeError> {
    if size == 0 || max_window == 0 {
        return Err(RangeError::Unsatisfiable);
    }
    let value = header
        .strip_prefix("bytes=")
        .ok_or(RangeError::Malformed)?
        .trim();
    if value.is_empty() || value.contains(',') {
        return Err(RangeError::Malformed);
    }
    let (start_text, end_text) = value.split_once('-').ok_or(RangeError::Malformed)?;
    let start_text = start_text.trim();
    let end_text = end_text.trim();

    if start_text.is_empty() {
        let suffix = end_text
            .parse::<u64>()
            .map_err(|_| RangeError::Malformed)?;
        if suffix == 0 {
            return Err(RangeError::Unsatisfiable);
        }
        let start = size.saturating_sub(suffix);
        let end = start
            .saturating_add(max_window)
            .saturating_sub(1)
            .min(size - 1);
        return Ok(ByteRange { start, end });
    }

    let start = start_text
        .parse::<u64>()
        .map_err(|_| RangeError::Malformed)?;
    let requested_end = if end_text.is_empty() {
        size - 1
    } else {
        end_text
            .parse::<u64>()
            .map_err(|_| RangeError::Malformed)?
    };
    if start >= size || requested_end < start {
        return Err(RangeError::Unsatisfiable);
    }
    let end = requested_end
        .min(size - 1)
        .min(start.saturating_add(max_window).saturating_sub(1));
    Ok(ByteRange { start, end })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: u64 = 8 * 1024 * 1024;

    #[test]
    fn closed_range_is_clamped_to_window_and_size() {
        assert_eq!(
            parse_range("bytes=0-99", 1000, MAX),
            Ok(ByteRange { start: 0, end: 99 })
        );
        // 尾端越界截断到 size-1
        assert_eq!(
            parse_range("bytes=900-2000", 1000, MAX),
            Ok(ByteRange { start: 900, end: 999 })
        );
        // 窗口上限截断
        assert_eq!(
            parse_range("bytes=0-99999999", 100_000_000, MAX),
            Ok(ByteRange {
                start: 0,
                end: MAX - 1
            })
        );
    }

    #[test]
    fn open_ended_and_suffix_ranges_are_supported() {
        assert_eq!(
            parse_range("bytes=500-", 1000, MAX),
            Ok(ByteRange { start: 500, end: 999 })
        );
        assert_eq!(
            parse_range("bytes=-200", 1000, MAX),
            Ok(ByteRange { start: 800, end: 999 })
        );
        // 后缀超过资源大小：从 0 开始
        assert_eq!(
            parse_range("bytes=-5000", 1000, MAX),
            Ok(ByteRange { start: 0, end: 999 })
        );
    }

    #[test]
    fn malformed_and_unsatisfiable_inputs_are_rejected() {
        assert_eq!(parse_range("items=0-1", 100, MAX), Err(RangeError::Malformed));
        assert_eq!(parse_range("bytes=0-1,2-3", 100, MAX), Err(RangeError::Malformed));
        assert_eq!(parse_range("bytes=a-b", 100, MAX), Err(RangeError::Malformed));
        assert_eq!(parse_range("bytes=100-", 100, MAX), Err(RangeError::Unsatisfiable));
        assert_eq!(parse_range("bytes=9-3", 100, MAX), Err(RangeError::Unsatisfiable));
        assert_eq!(parse_range("bytes=-0", 100, MAX), Err(RangeError::Unsatisfiable));
        assert_eq!(parse_range("bytes=0-1", 0, MAX), Err(RangeError::Unsatisfiable));
        // 溢出解析失败按非法输入处理
        assert_eq!(
            parse_range("bytes=18446744073709551616-", 100, MAX),
            Err(RangeError::Malformed)
        );
    }
}
