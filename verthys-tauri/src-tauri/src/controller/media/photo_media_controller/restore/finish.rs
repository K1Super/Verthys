/*
 * controller/media/photo_media_controller/restore/finish — 单文件收尾与落库
 *
 * 职责边界：worker 单文件收尾、meta 记录写入与批次结果归类。
 * 不负责还原主循环、命令入口与结果契约拼装。
 */

use crate::controller::vault::verthys_batch_controller::submit_writer_cmd;
use crate::state::import_writer::{self, BatchAppendOutcome, WriterCommand};
use crate::util::contracts::BatchRecordInput;
use std::time::Duration;

use super::super::*;

const RESTORE_FINISH_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) async fn finish_restore_photo(
    app: &tauri::AppHandle,
    job_id: &str,
    chunk_ids: &[u64],
    chunk_set_id: Option<u64>,
    skip_photo: bool,
) -> Result<PhotoFinishPayload, String> {
    let raw = send_worker(
        app,
        serde_json::json!({
            "op": "photo_restore_photo_finish",
            "job_id": job_id,
            "chunk_ids": chunk_ids,
            "chunk_set_id": chunk_set_id.unwrap_or(0),
            "skip_photo": skip_photo,
        }),
        RESTORE_FINISH_TIMEOUT,
    )
    .await?;
    let reply = parse_reply("photo_restore_photo_finish", &raw)?;
    if !reply.ok {
        return Err(reply
            .error
            .unwrap_or_else(|| "照片收尾失败".to_string()));
    }
    reply
        .photo_finish
        .ok_or_else(|| "照片收尾响应缺少结果".to_string())
}

pub(super) async fn append_restored_meta(
    app: &tauri::AppHandle,
    record_name: &str,
    entry_key: &str,
    meta_b64: &str,
    chunk_ids: &[u64],
    chunk_hashes: &[String],
) -> MetaAppend {
    let writer = match import_writer::ensure(app) {
        Ok(w) => w,
        Err(e) => return MetaAppend::Failed(e),
    };
    let record = BatchRecordInput {
        rtype: PHOTO_META_RTYPE,
        name: record_name.to_string(),
        entry_key: entry_key.to_string(),
        data_b64: meta_b64.to_string(),
        chunk_ids: Some(chunk_ids.to_vec()),
        chunk_hashes: Some(chunk_hashes.to_vec()),
    };
    let (reply_tx, reply_rx) =
        tokio::sync::oneshot::channel::<Result<BatchAppendOutcome, String>>();
    let cmd = WriterCommand::AppendPending {
        records: vec![record],
        progress: None,
        reply: reply_tx,
    };
    let outcome = match submit_writer_cmd(&writer, cmd, reply_rx).await {
        Ok(o) => o,
        Err(e) => return MetaAppend::Failed(e),
    };
    let id = outcome.ids.first().copied().unwrap_or(0);
    if id > 0 {
        MetaAppend::Imported(id)
    } else if outcome.failed_indices.is_empty() {
        MetaAppend::Skipped
    } else {
        MetaAppend::Failed("照片索引写入被拒绝".to_string())
    }
}
