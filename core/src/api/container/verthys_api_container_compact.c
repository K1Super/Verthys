/*
 * verthys_api_container_compact.c — 存储压实公共入口
 *
 * 压实沿用当前 K_c/epoch/模块密钥重建容器，成功后把新会话接管到句柄并
 * 立即重建空闲区表；失败时源库保持（必要时锁定会话），绝不留下半替换态。
 */
#include "verthys_api_container_internal.h"

#include "vty_rotate.h"
#include "vty_repo.h"

VerthysResult Verthys_Compact(VerthysHandle handle)
{
    struct VerthysContext *ctx = vty_api_module_ctx(handle);
    VtyVault *newv = NULL;
    int rc;

    if (ctx == NULL) return VERTHYS_ERR_LOCKED;

    vty_api_module_lock_ctx(ctx);
    if (ctx->vault == NULL || !ctx->vault->unlocked || ctx->vault->store == NULL) {
        vty_api_module_unlock_ctx(ctx);
        return VERTHYS_ERR_LOCKED;
    }
    if (verthys_bulk_defer_active(ctx)) {
        vty_api_module_unlock_ctx(ctx);
        return VERTHYS_ERR_POLICY;
    }

    rc = vty_vault_compact(ctx->vault, &newv);
    if (rc == VTY_OK && newv != NULL) {
        /* vty_vault_compact 已释放源库实例：只接管指针，禁止再次释放。 */
        vault_session_replace_externally_freed(ctx, newv);
        (void)vty_repo_space_sync(ctx->vault);
    }
    vty_api_module_unlock_ctx(ctx);
    return verthys_api_container_map(rc);
}
