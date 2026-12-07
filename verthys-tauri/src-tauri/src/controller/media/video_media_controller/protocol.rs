/*
 * video_media_controller/protocol — 播放自定义协议（HTTP Range 适配）
 *
 * 单一职责：解析请求方法/令牌/Range，调用会话与流读取，组装 206/416/405/404。
 * 不做解密、不决定会话生命周期（stream/session 负责）。
 *
 * 传输冻结：只服务单区间 Range；无 Range 的 GET 返回 416，
 * 不实现“声明总长但只返回首段”的伪 200。
 */

use tauri::http::{header, Method, Request, Response, StatusCode};

use crate::infrastructure::shm_schema::PB_VIDEO_RANGE_MAX_BYTES;

use super::range::{parse_range, RangeError};
use super::{session, stream};

/// 自定义协议入口（由异步 responder 在独立线程调用）。
pub fn handle_protocol(app: &tauri::AppHandle, request: Request<Vec<u8>>) -> Response<Vec<u8>> {
    let method = request.method().clone();
    if method != Method::GET && method != Method::HEAD {
        return simple(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "GET, HEAD")
            .body(Vec::new())
            .unwrap_or_else(|_| simple(StatusCode::INTERNAL_SERVER_ERROR).body(Vec::new()).unwrap());
    }

    let token = request
        .uri()
        .path()
        .trim_start_matches('/')
        .split('?')
        .next()
        .unwrap_or("")
        .to_string();
    if token.is_empty() {
        return not_found();
    }
    let Some(info) = session::get(&token) else {
        return not_found();
    };
    /* 每次 Range 读取都复核 stream grant：12 小时 TTL 到期、会话切换或
     * 主动吊销后，即使令牌仍在会话表中也不得继续读出明文。 */
    if !crate::security::gateway::stream_grant_valid(
        app,
        &token,
        crate::security::gateway::StreamDirection::Read,
    ) {
        return not_found();
    }

    let range_header = request
        .headers()
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);

    let Some(range_header) = range_header else {
        /* 无 Range：HEAD 返回资源头；GET 明确 416（协议只服务 Range）。 */
        if method == Method::HEAD {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_TYPE, info.mime.as_str())
                .header(header::CONTENT_LENGTH, info.size.to_string())
                .header(header::CACHE_CONTROL, "no-store")
                .header("X-Content-Type-Options", "nosniff")
                .body(Vec::new())
                .unwrap_or_else(|_| simple(StatusCode::INTERNAL_SERVER_ERROR).body(Vec::new()).unwrap());
        }
        return unsatisfiable(info.size);
    };

    let range = match parse_range(&range_header, info.size, PB_VIDEO_RANGE_MAX_BYTES) {
        Ok(range) => range,
        Err(RangeError::Malformed | RangeError::Unsatisfiable) => {
            return unsatisfiable(info.size);
        }
    };
    let length = range.end - range.start + 1;
    let content_range = format!("bytes {}-{}/{}", range.start, range.end, info.size);

    if method == Method::HEAD {
        return Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_RANGE, content_range)
            .header(header::CONTENT_LENGTH, length.to_string())
            .header(header::CONTENT_TYPE, info.mime.as_str())
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::CACHE_CONTROL, "no-store")
            .header("X-Content-Type-Options", "nosniff")
            .body(Vec::new())
            .unwrap_or_else(|_| simple(StatusCode::INTERNAL_SERVER_ERROR).body(Vec::new()).unwrap());
    }

    let len = u32::try_from(length).unwrap_or(u32::MAX);
    match stream::read_range_blocking(app, &info, range.start, len) {
        Ok((bytes, _eof)) => Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_RANGE, content_range)
            .header(header::CONTENT_LENGTH, bytes.len().to_string())
            .header(header::CONTENT_TYPE, info.mime.as_str())
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::CACHE_CONTROL, "no-store")
            .header("X-Content-Type-Options", "nosniff")
            .body(bytes)
            .unwrap_or_else(|_| simple(StatusCode::INTERNAL_SERVER_ERROR).body(Vec::new()).unwrap()),
        Err(_) => {
            /* 解密/读取失败：吊销会话，避免播放器持续重试损坏数据。 */
            if let Some(failed) = session::remove(&token) {
                stream::end_job_blocking(app, &failed.job_id);
            }
            simple(StatusCode::INTERNAL_SERVER_ERROR)
                .header(header::CACHE_CONTROL, "no-store")
                .body(Vec::new())
                .unwrap_or_else(|_| simple(StatusCode::INTERNAL_SERVER_ERROR).body(Vec::new()).unwrap())
        }
    }
}

fn simple(status: StatusCode) -> tauri::http::response::Builder {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Content-Type-Options", "nosniff")
}

fn not_found() -> Response<Vec<u8>> {
    simple(StatusCode::NOT_FOUND)
        .body(Vec::new())
        .unwrap_or_else(|_| simple(StatusCode::INTERNAL_SERVER_ERROR).body(Vec::new()).unwrap())
}

fn unsatisfiable(size: u64) -> Response<Vec<u8>> {
    Response::builder()
        .status(StatusCode::RANGE_NOT_SATISFIABLE)
        .header(header::CONTENT_RANGE, format!("bytes */{}", size))
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .body(Vec::new())
        .unwrap_or_else(|_| simple(StatusCode::INTERNAL_SERVER_ERROR).body(Vec::new()).unwrap())
}
