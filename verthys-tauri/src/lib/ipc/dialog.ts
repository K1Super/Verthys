/*
 * ipc/dialog.ts — 宿主原生文件对话框与授权凭证
 *
 * 安全边界：
 *   - 文件选择只经 host 的 verthys_dialog_* 命令调起原生对话框
 *   - open 默认签发 read 路径凭证；save 默认签发 write/append/overwrite
 *   - unlock/create 使用专用入口取得 30 秒 dialog grant；前端不缓存凭证
 *
 * 本模块只返回路径与一次性 grant 编号，不保存、不写入任何持久状态。
 */
import { ipc } from "./internal";

export interface DialogFilter {
  name: string;
  extensions: string[];
}

type DialogPurpose = "unlock" | "create" | "read" | "write" | "none";

export interface OpenDialogOptions {
  title?: string;
  filters?: DialogFilter[];
  defaultPath?: string;
  multiple?: boolean;
  directory?: boolean;
  /** 默认 read；unlock/create 仅供专用入口使用。 */
  purpose?: DialogPurpose;
}

export interface SaveDialogOptions {
  title?: string;
  filters?: DialogFilter[];
  defaultPath?: string;
  purpose?: DialogPurpose;
}

interface DialogCommandResult {
  paths: string[];
  grantId?: number | null;
}

function requestBody(options: OpenDialogOptions | SaveDialogOptions) {
  return {
    title: options.title ?? null,
    filters: options.filters ?? [],
    defaultPath: options.defaultPath ?? null,
    multiple: "multiple" in options ? Boolean(options.multiple) : false,
    directory: "directory" in options ? Boolean(options.directory) : false,
    purpose: options.purpose ?? null,
  };
}

async function rawOpen(options: OpenDialogOptions = {}): Promise<DialogCommandResult> {
  return await ipc<DialogCommandResult>("verthys_dialog_open", {
    request: requestBody(options),
  });
}

async function rawSave(options: SaveDialogOptions = {}): Promise<DialogCommandResult> {
  return await ipc<DialogCommandResult>("verthys_dialog_save", {
    request: requestBody(options),
  });
}

/** 兼容 @tauri-apps/plugin-dialog 的 open 返回形状。 */
export async function open(
  options: OpenDialogOptions = {},
): Promise<string | string[] | null> {
  const result = await rawOpen(options);
  if (result.paths.length === 0) return null;
  return options.multiple ? result.paths : result.paths[0];
}

/** 兼容 @tauri-apps/plugin-dialog 的 save 返回形状。 */
export async function save(options: SaveDialogOptions = {}): Promise<string | null> {
  const result = await rawSave(options);
  return result.paths[0] ?? null;
}

/** 选择要解锁的容器；返回路径与 30 秒 dialog grant。 */
export async function openForUnlock(
  options: Omit<OpenDialogOptions, "purpose" | "multiple"> = {},
): Promise<{ path: string; grantId: number } | null> {
  const result = await rawOpen({ ...options, multiple: false, purpose: "unlock" });
  const path = result.paths[0];
  if (!path || result.grantId == null) return null;
  return { path, grantId: result.grantId };
}

/** 选择新容器保存位置；返回路径与 30 秒 dialog grant。 */
export async function saveForCreate(
  options: Omit<SaveDialogOptions, "purpose"> = {},
): Promise<{ path: string; grantId: number } | null> {
  const result = await rawSave({ ...options, purpose: "create" });
  const path = result.paths[0];
  if (!path || result.grantId == null) return null;
  return { path, grantId: result.grantId };
}

/**
 * 续期 unlock/create 的 dialog grant。
 *
 * 仅对用户在前 10 分钟内通过原生对话框选择过的同一路径有效；
 * 用于失败重试与 USB 重绑确认，不重新弹出文件选择。
 * 续期失败（选择记录过期）时调用方应提示用户重新选择文件。
 */
export async function renewDialogGrant(
  path: string,
  operation: "unlock" | "create",
): Promise<number> {
  return await ipc<number>("verthys_dialog_renew", { path, operation });
}
