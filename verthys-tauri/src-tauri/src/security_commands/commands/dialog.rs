/*
 * security_commands/commands/dialog.rs — 宿主原生文件对话框与凭证签发
 *
 * 安全边界：
 *   - 文件选择只由 host 调起原生对话框；前端不持有签发能力
 *   - unlock/create 对话框同时签发 30 秒 dialog grant 与 10 分钟路径选择记录
 *   - 打开文件默认签发 read 路径凭证；保存文件默认签发 write/append/overwrite
 *   - 选择结果不写日志；凭证签发审计只记录路径哈希
 */
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt;

use crate::security::gateway::{
    issue_dialog_grant, issue_path_grant, issue_path_grants_batch, renew_dialog_grant,
    DialogOperation, PathOps,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DialogFilter {
    pub name: String,
    #[serde(default)]
    pub extensions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DialogRequest {
    pub title: Option<String>,
    #[serde(default)]
    pub filters: Vec<DialogFilter>,
    pub default_path: Option<String>,
    #[serde(default)]
    pub multiple: bool,
    #[serde(default)]
    pub directory: bool,
    /// unlock | create | read | write | none
    pub purpose: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DialogResult {
    pub paths: Vec<String>,
    /// 仅 unlock/create 返回 dialog grant；read/write 选择返回 None。
    pub grant_id: Option<u64>,
}

#[tauri::command]
pub async fn verthys_dialog_open(
    app: AppHandle,
    request: DialogRequest,
) -> Result<DialogResult, String> {
    let paths = pick_paths(&app, &request, false).await?;
    let purpose = request.purpose.as_deref().unwrap_or("read");
    let grant_id = match purpose {
        "unlock" | "create" => {
            let Some(path) = paths.first() else {
                return Ok(DialogResult {
                    paths,
                    grant_id: None,
                });
            };
            let operation = if purpose == "unlock" {
                DialogOperation::Unlock
            } else {
                DialogOperation::Create
            };
            let id = issue_dialog_grant(&app, path, operation)?;
            /* 选择记录：允许失败重试/重绑确认时续期，不扩大路径授权面。 */
            let selection_ops = if purpose == "unlock" {
                PathOps::READ.union(PathOps::SELECT_UNLOCK)
            } else {
                PathOps::READ
                    .union(PathOps::WRITE)
                    .union(PathOps::APPEND)
                    .union(PathOps::OVERWRITE)
                    .union(PathOps::SELECT_CREATE)
            };
            let _ = issue_path_grant(&app, path, selection_ops, false);
            Some(id)
        }
        _ => None,
    };

    if grant_id.is_none() && !request.directory {
        let operations = if purpose == "write" {
            PathOps::WRITE.union(PathOps::APPEND).union(PathOps::OVERWRITE)
        } else {
            PathOps::READ
        };
        if purpose != "none" {
            issue_path_grants_batch(&app, &paths, operations)?;
        }
    }

    Ok(DialogResult { paths, grant_id })
}

#[tauri::command]
pub async fn verthys_dialog_save(
    app: AppHandle,
    request: DialogRequest,
) -> Result<DialogResult, String> {
    let mut paths = pick_paths(&app, &request, true).await?;
    let purpose = request.purpose.as_deref().unwrap_or("write");
    let grant_id = match purpose {
        "create" => {
            let Some(first_path) = paths.first_mut() else {
                return Ok(DialogResult {
                    paths,
                    grant_id: None,
                });
            };
            /* 扩展名在签发 grant 前补齐：先发 grant 再改路径会让续期与
             * 消费都失配，前端也不得在授权后自行改写路径。 */
            if !first_path.to_lowercase().ends_with(".verthys") {
                first_path.push_str(".verthys");
            }
            let path = first_path.clone();
            let id = issue_dialog_grant(&app, &path, DialogOperation::Create)?;
            let _ = issue_path_grant(
                &app,
                &path,
                PathOps::READ
                    .union(PathOps::WRITE)
                    .union(PathOps::APPEND)
                    .union(PathOps::OVERWRITE)
                    .union(PathOps::SELECT_CREATE),
                false,
            );
            Some(id)
        }
        "none" => None,
        _ => {
            issue_path_grants_batch(
                &app,
                &paths,
                PathOps::WRITE.union(PathOps::APPEND).union(PathOps::OVERWRITE),
            )?;
            None
        }
    };
    Ok(DialogResult { paths, grant_id })
}

/// 续期 unlock/create 的 dialog grant。
///
/// 只对用户在前 10 分钟内通过原生对话框选择过的同一路径生效；
/// 用于失败重试与 USB 重绑确认，不重新弹出文件选择。
#[tauri::command]
pub async fn verthys_dialog_renew(
    app: AppHandle,
    path: String,
    operation: String,
) -> Result<u64, String> {
    let operation = match operation.as_str() {
        "unlock" => DialogOperation::Unlock,
        "create" => DialogOperation::Create,
        other => return Err(format!("未知的 dialog 操作: {other}")),
    };
    renew_dialog_grant(&app, &path, operation).map_err(String::from)
}

async fn pick_paths(
    app: &AppHandle,
    request: &DialogRequest,
    save: bool,
) -> Result<Vec<String>, String> {
    let app = app.clone();
    let request = request.clone();
    tokio::task::spawn_blocking(move || {
        let mut builder = app.dialog().file();
        if let Some(title) = request.title.as_deref() {
            builder = builder.set_title(title);
        }
        for filter in &request.filters {
            let extensions: Vec<&str> = filter
                .extensions
                .iter()
                .map(String::as_str)
                .filter(|value| !value.is_empty())
                .collect();
            if !extensions.is_empty() {
                builder = builder.add_filter(&filter.name, &extensions);
            }
        }
        if let Some(default_path) = request.default_path.as_deref() {
            if let Some(parent) = Path::new(default_path).parent() {
                if !parent.as_os_str().is_empty() {
                    builder = builder.set_directory(parent);
                }
            }
            if let Some(name) = Path::new(default_path).file_name() {
                builder = builder.set_file_name(name.to_string_lossy().to_string());
            }
        }

        let picked: Vec<PathBuf> = if save {
            builder
                .blocking_save_file()
                .and_then(|file| file.into_path().ok())
                .into_iter()
                .collect()
        } else if request.directory {
            if request.multiple {
                builder
                    .blocking_pick_folders()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|folder| folder.into_path().ok())
                    .collect()
            } else {
                builder
                    .blocking_pick_folder()
                    .and_then(|folder| folder.into_path().ok())
                    .into_iter()
                    .collect()
            }
        } else if request.multiple {
            builder
                .blocking_pick_files()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|file| file.into_path().ok())
                .collect()
        } else {
            builder
                .blocking_pick_file()
                .and_then(|file| file.into_path().ok())
                .into_iter()
                .collect()
        };

        picked
            .into_iter()
            .map(|path| path.to_string_lossy().to_string())
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|error| format!("文件对话框任务失败: {error}"))
}
