/*
 * media/import — 原生照片导入 job
 *
 * 数据面：worker 负责读文件、哈希、400px 缩略图、动图探测、分块封装；
 * 宿主按拉取节奏取走密文块并写入容器。2048px 预览不进入导入关键路径，
 * 由首次查看的读取 job 懒生成。job 状态只驻留内存，进程退出即失效；
 * 已写入的块由宿主台账/WAL 与孤儿 GC 结算。
 *
 * 子模块边界：
 *   job     job 注册表、文件游标与预取、begin/next/cancel/end、响应装配
 *   photo   单文件打开、哈希、MIME/缩略图/动图探测与游标构造
 *   keys    分块数、条目键、分块键、媒体索引键、记录名与文件名派生
 *   index   视频媒体索引封装与暂存（宿主据此上传块集记录）
 *   finish  内容校验、meta 记录封装与收尾响应
 */

mod finish;
mod index;
mod job;
mod keys;
mod photo;
mod video;

pub(crate) use finish::handle_finish;
pub(crate) use index::{build_index_payload, handle_index};
pub(crate) use job::{handle_begin, handle_cancel, handle_end, handle_next};
pub(crate) use keys::media_index_key;

#[cfg(test)]
mod tests {
    use super::job::{next_payload, open_media_file, open_next, Job};
    use super::keys::{
        chunk_count, chunk_count_for, chunk_key, entry_key, media_index_key, meta_record_name,
        CHUNK_BYTES,
    };
    use crate::runtime::budget::{PB_MAX_RECORD_NAME_BYTES, PB_PHOTO_MAX_BYTES};
    use crate::runtime::path_grants;
    use std::collections::{HashSet, VecDeque};
    use std::time::Instant;

    #[test]
    fn chunk_count_covers_product_boundaries() {
        let mib = 1024 * 1024u64;
        assert_eq!(chunk_count(1), 1);
        assert_eq!(chunk_count(CHUNK_BYTES as u64), 1);
        assert_eq!(chunk_count(CHUNK_BYTES as u64 + 1), 2);
        assert_eq!(chunk_count(18_591_252), 5);
        assert_eq!(chunk_count(25_616_712), 7);
        assert_eq!(chunk_count(50 * mib), 13);
        assert_eq!(chunk_count(PB_PHOTO_MAX_BYTES), 25);
        assert_eq!(chunk_count(PB_PHOTO_MAX_BYTES + 1), 26);
    }

    #[test]
    fn video_chunk_count_matches_frozen_limits() {
        use crate::runtime::budget::{
            PB_VIDEO_CHUNK_SIZE_BYTES, PB_VIDEO_MAX_BYTES, PB_VIDEO_MAX_CHUNKS,
        };
        let chunk_bytes = PB_VIDEO_CHUNK_SIZE_BYTES as usize;
        assert_eq!(chunk_count_for(PB_VIDEO_CHUNK_SIZE_BYTES, chunk_bytes), 1);
        assert_eq!(chunk_count_for(PB_VIDEO_CHUNK_SIZE_BYTES + 1, chunk_bytes), 2);
        assert_eq!(chunk_count_for(PB_VIDEO_MAX_BYTES, chunk_bytes) as u64, PB_VIDEO_MAX_CHUNKS);
    }

    #[test]
    fn entry_and_chunk_keys_are_stable_and_metadata_bound() {
        let a = entry_key("a.jpg", 10, 1000);
        let b = entry_key("a.jpg", 10, 1000);
        let c = entry_key("a.jpg", 10, 1001);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(chunk_key(&a, 0), chunk_key(&b, 0));
        assert_ne!(chunk_key(&a, 0), chunk_key(&a, 1));
    }

    #[test]
    fn media_index_key_is_stable_and_entry_bound() {
        let a = entry_key("v.mp4", 10, 1000);
        let b = entry_key("v.mp4", 10, 1001);
        assert_eq!(media_index_key(&a), media_index_key(&a));
        assert_ne!(media_index_key(&a), media_index_key(&b));
        assert_eq!(media_index_key(&a).len(), 64);
        assert_ne!(media_index_key(&a), chunk_key(&a, 0));
    }

    #[test]
    fn meta_record_name_is_bounded() {
        assert_eq!(meta_record_name("a.jpg").unwrap(), "meta_a.jpg");
        let long = "x".repeat(PB_MAX_RECORD_NAME_BYTES as usize);
        assert!(meta_record_name(&long).is_err());
    }

    #[test]
    fn prefetch_serves_next_file_in_order() {
        let dir = std::env::temp_dir().join(format!("vty-prefetch-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let a = dir.join("a.jpg");
        let b = dir.join("b.jpg");
        let c = dir.join("c.jpg");
        let img = image::RgbImage::from_fn(8, 8, |x, y| {
            image::Rgb([(x * 20) as u8, (y * 20) as u8, 128])
        });
        img.save(&a).unwrap();
        img.save(&b).unwrap();
        img.save(&c).unwrap();

        let job_id = format!("prefetch-test-{}", std::process::id());
        let paths = vec![
            a.to_string_lossy().to_string(),
            b.to_string_lossy().to_string(),
            c.to_string_lossy().to_string(),
        ];
        path_grants::authorize_job_target("photo_import", &job_id, &paths).unwrap();

        let mut job = Job {
            job_id: job_id.clone(),
            paths,
            committed: HashSet::new(),
            next_path: 0,
            current: None,
            prefetch: VecDeque::new(),
            cancelled: false,
            last_touch: Instant::now(),
        };

        assert!(open_next(&mut job).unwrap().is_none(), "首个文件应打开成功");
        assert_eq!(job.current.as_ref().unwrap().name, "a.jpg");
        assert_eq!(job.prefetch.len(), 2, "打开首文件后应填满 2 路预取");

        // 模拟宿主写完首文件后继续拉取：预取结果直接就绪，不重复读盘
        job.current = None;
        assert!(open_next(&mut job).unwrap().is_none(), "预取命中应直接就绪");
        assert_eq!(job.current.as_ref().unwrap().name, "b.jpg");
        assert_eq!(job.prefetch.len(), 1, "消费一个槽后应只剩末文件");

        job.current = None;
        assert!(open_next(&mut job).unwrap().is_none(), "末文件应正常打开");
        assert_eq!(job.current.as_ref().unwrap().name, "c.jpg");
        assert!(job.prefetch.is_empty(), "末文件不产生预取");

        path_grants::revoke_job(&job_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn staged_next_payload_has_no_inline_ciphertext() {
        let mut payload = next_payload("job-1", "chunk");
        payload.chunk_key = Some("a".repeat(64));
        payload.chunk_hash = Some("b".repeat(64));
        payload.chunk_staged = Some(true);
        let json = serde_json::to_value(&payload).unwrap();
        assert!(json.get("chunk_b64").is_none());
        assert_eq!(
            json.get("chunk_staged").and_then(|value| value.as_bool()),
            Some(true)
        );
    }

    #[test]
    fn unrecognized_video_container_is_rejected_as_video_not_photo() {
        /* 超过照片上限的视频扩展名文件：旧路由会落入照片管线并误报
         * “超过单张照片上限”，掩盖真正原因（容器无法识别）。 */
        let dir = std::env::temp_dir().join(format!("vty-import-route-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("clip.mp4");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(110 * 1024 * 1024).unwrap();
        drop(file);

        let error = match open_media_file(&path) {
            Ok(_) => panic!("无法识别的视频容器必须被拒绝"),
            Err(error) => error,
        };
        assert!(error.contains("视频容器"), "错误应指出视频容器: {}", error);
        assert!(!error.contains("单张照片上限"), "不得误报照片上限: {}", error);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
