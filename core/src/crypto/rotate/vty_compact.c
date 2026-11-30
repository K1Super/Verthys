/*
 * vty_compact.c — 存储压实（同密钥全量重建）
 *
 * 与全库轮换共用“临时库构建 + 单次原子替换 + 回退锚点推进”的提交路径；
 * 差别只在密钥：压实沿用 K_c/epoch/模块密钥，不重封槽、不改变恢复码。
 * 复制必须保留记录 ID（外置块台账、WAL 与 meta 内的块引用都依赖 ID），
 * 因此逐条使用 forced_id 写入并回读校验。
 */

#include "vty_rotate_internal.h"
#include "vty_keymanager.h"
#include "vty_module_internal.h"

typedef struct {
    VtyVault *old;
    VtyVault *newv;
    VtyRotateStats *stats;
    VtyRotateProgressFn cb;
    void *user;
} CompactFileCtx;

/* 进度回调：持有句柄内部锁时同步调用，仅传统计计数。返回非 0 表示
 * 取消，压实按 POLICY 失败并清理临时库。 */
static int compact_report(VtyRotateProgressFn cb, void *user,
                          const VtyRotateStats *stats, uint32_t stage)
{
    VtyRotateStats snapshot;

    if (cb == NULL) return VTY_OK;
    snapshot = *stats;
    snapshot.stage = stage;
    return cb(user, &snapshot) != 0 ? VTY_E_POLICY : VTY_OK;
}

static void compact_free_record(VtyRepoRecord *rec)
{
    if (rec->name != NULL) {
        vty_secure_zero(rec->name, rec->name_len != 0 ? rec->name_len : 1u);
        vty_free(rec->name, rec->name_len != 0 ? rec->name_len : 1u);
        rec->name = NULL;
    }
    if (rec->data != NULL) {
        vty_secure_zero(rec->data, rec->data_len != 0 ? rec->data_len : 1u);
        vty_free(rec->data, rec->data_len != 0 ? rec->data_len : 1u);
        rec->data = NULL;
    }
}

static int compact_records_equal(const VtyRepoRecord *a, const VtyRepoRecord *b)
{
    if (a->type != b->type || a->name_len != b->name_len ||
        a->data_len != b->data_len) {
        return 0;
    }
    if (a->name_len != 0u && memcmp(a->name, b->name, a->name_len) != 0) {
        return 0;
    }
    if (a->data_len != 0u && memcmp(a->data, b->data, a->data_len) != 0) {
        return 0;
    }
    return 1;
}

/* 模块描述符位于独立 keyspace（VTY_KS_MODULE），不属于记录树；
 * 不复制会让新库解锁时 vty_module_table_load 判定结构损坏。 */
static int compact_copy_modules(VtyVault *old, VtyVault *newv)
{
    uint32_t i;

    for (i = 0; i < VTY_MODULE_COUNT; i++) {
        ModuleDesc desc;
        int rc;

        memset(&desc, 0, sizeof(desc));
        rc = vty_mod_desc_load(old, i, &desc);
        if (rc == VTY_OK) {
            rc = vty_mod_desc_store(newv, i, &desc);
        }
        vty_mod_desc_clear(&desc);
        if (rc != VTY_OK) return rc;
    }
    return VTY_OK;
}

static int compact_copy_records(VtyVault *old, VtyVault *newv,
                                VtyRotateStats *stats,
                                VtyRotateProgressFn cb, void *user)
{
    VtyRepoIter *it = NULL;
    int rc;

    rc = vty_repo_iter_open(old, 0u, &it);
    if (rc != VTY_OK) return rc;

    for (;;) {
        VtyRepoLeaf leaf;
        VtyRepoRecord rec;
        VtyRepoRecord check;
        uint64_t new_id = 0;
        int done = 0;

        memset(&leaf, 0, sizeof(leaf));
        memset(&rec, 0, sizeof(rec));
        memset(&check, 0, sizeof(check));
        rc = vty_repo_iter_next(it, &leaf, &done);
        if (rc != VTY_OK || done) break;

        rc = vty_repo_read(old, &leaf, &rec);
        if (rc == VTY_OK) {
            rc = vty_repo_add_ex(newv, rec.type, rec.name, rec.name_len,
                                 rec.data, rec.data_len, leaf.record_id,
                                 leaf.created_time, &new_id);
        }
        if (rc != VTY_OK) {
            compact_free_record(&rec);
            break;
        }
        if (new_id != leaf.record_id) {
            compact_free_record(&rec);
            rc = VTY_E_VERIFY;
            break;
        }
        rc = vty_repo_get(newv, new_id, &check);
        if (rc == VTY_OK && !compact_records_equal(&rec, &check)) {
            rc = VTY_E_VERIFY;
        }
        compact_free_record(&check);
        if (rc != VTY_OK) {
            compact_free_record(&rec);
            break;
        }
        stats->records++;
        stats->bytes += (uint64_t)rec.name_len + (uint64_t)rec.data_len;
        rc = compact_report(cb, user, stats, VTY_ROTATE_STAGE_COPIED);
        compact_free_record(&rec);
        if (rc != VTY_OK) break;
    }

    vty_repo_iter_close(it);
    return rc;
}

static int compact_copy_file(void *user, const uint8_t file_uuid[VTY_UUID_BYTES],
                             const VtyRepoFile *file)
{
    CompactFileCtx *ctx = (CompactFileCtx *)user;
    VtyRepoFile check_file;
    uint32_t seq;
    int rc;

    rc = vty_repo_file_put_ex(ctx->newv, file_uuid, file->pt_hash,
                              file->total, file->created_time);
    if (rc != VTY_OK) return rc;
    memset(&check_file, 0, sizeof(check_file));
    rc = vty_repo_file_get(ctx->newv, file_uuid, &check_file);
    if (rc == VTY_OK &&
        (check_file.total != file->total ||
         check_file.created_time != file->created_time ||
         memcmp(check_file.pt_hash, file->pt_hash, VTY_HASH_BYTES) != 0)) {
        rc = VTY_E_VERIFY;
    }
    if (rc != VTY_OK) return rc;

    for (seq = 0; seq < file->total; seq++) {
        uint8_t *pt = NULL;
        size_t pt_len = 0;
        uint8_t *rt = NULL;
        size_t rt_len = 0;

        rc = vty_repo_chunk_get(ctx->old, file_uuid, seq, &pt, &pt_len);
        if (rc == VTY_OK) {
            rc = vty_repo_chunk_add(ctx->newv, file_uuid, seq, pt, pt_len);
        }
        if (rc == VTY_OK) {
            rc = vty_repo_chunk_get(ctx->newv, file_uuid, seq, &rt, &rt_len);
            if (rc == VTY_OK &&
                (rt_len != pt_len || memcmp(rt, pt, pt_len) != 0)) {
                rc = VTY_E_VERIFY;
            }
        }
        if (rt != NULL) {
            vty_secure_zero(rt, rt_len != 0 ? rt_len : 1u);
            vty_free(rt, rt_len != 0 ? rt_len : 1u);
        }
        if (pt != NULL) {
            vty_secure_zero(pt, pt_len != 0 ? pt_len : 1u);
            vty_free(pt, pt_len != 0 ? pt_len : 1u);
        }
        if (rc != VTY_OK) return rc;
        ctx->stats->chunks++;
        rc = compact_report(ctx->cb, ctx->user, ctx->stats,
                            VTY_ROTATE_STAGE_COPIED);
        if (rc != VTY_OK) return rc;
    }
    ctx->stats->files++;
    return compact_report(ctx->cb, ctx->user, ctx->stats,
                          VTY_ROTATE_STAGE_COPIED);
}

static int compact_verify(VtyVault *old, VtyVault *newv,
                          const VtyRotateStats *stats)
{
    uint64_t old_count = 0;
    uint64_t new_count = 0;
    uint64_t old_files = 0;
    uint64_t new_files = 0;
    int rc;

    rc = vty_repo_count(old, &old_count);
    if (rc != VTY_OK) return rc;
    rc = vty_repo_count(newv, &new_count);
    if (rc != VTY_OK) return rc;
    if (old_count != new_count || new_count != stats->records) {
        return VTY_E_VERIFY;
    }

    if (old->modules[2].deleted) {
        uint64_t live = 0;
        rc = vty_repo_file_count_live(old, &live);
        if (rc != VTY_OK) return rc;
        if (live != 0) return VTY_E_CORRUPT;
        /* 文件模块已删除：新库不应存在文件叶，也不调用需要模块密钥的
         * vty_repo_file_list（删除后的模块无可用 MDEK）。 */
        new_files = 0;
    } else {
        rc = vty_repo_file_list(old, NULL, NULL, &old_files);
        if (rc != VTY_OK) return rc;
        rc = vty_repo_file_list(newv, NULL, NULL, &new_files);
        if (rc != VTY_OK) return rc;
    }
    if (old_files != new_files || new_files != stats->files) {
        return VTY_E_VERIFY;
    }
    return VTY_OK;
}

static int compact_modules_ready(const VtyVault *v)
{
    uint32_t i;

    for (i = 0; i < VTY_MODULE_COUNT; i++) {
        if (v->modules[i].deleted || !v->modules[i].enabled) continue;
        if (!v->modules[i].unlocked) return 0;
    }
    return 1;
}

int vty_vault_compact_ex(VtyVault *old, VtyVault **out_new,
                         VtyRotateProgressFn cb, void *user)
{
    VtyRotateJob *job = NULL;
    VtyVault *newv = NULL;
    char tmp_path[VTY_ROTATE_PATH_MAX];
    VtyRotateStats stats;
    uint64_t src_next = 0;
    int rc;

    if (out_new != NULL) *out_new = NULL;
    if (old == NULL || out_new == NULL) return VTY_E_INVALID;
    if (!old->unlocked || old->store == NULL) return VTY_E_POLICY;
    if (old->rotate_pending) return VTY_E_ROTATE_PENDING;
    if (!compact_modules_ready(old)) return VTY_E_MODULE_LOCKED;
    if (old->path[0] == '\0') return VTY_E_INVALID;
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.vtycompact.tmp",
                 old->path) >= (int)sizeof(tmp_path)) {
        return VTY_E_INVALID;
    }

    memset(&stats, 0, sizeof(stats));
    /* 首个进度无条件上报：宿主据此把调用切换为进度感知等待，
     * 避免超大容器在复制期间被固定超时强杀。 */
    rc = compact_report(cb, user, &stats, VTY_ROTATE_STAGE_BEGUN);
    if (rc != VTY_OK) return rc;

    /* 上一轮中断残留的临时库必须先安全删除；否则 clone 的独占创建会失败。 */
    if (vty_rot_file_exists(tmp_path) && !vty_rot_delete(tmp_path)) {
        return VTY_E_IO;
    }

    rc = vty_vault_clone_for_compaction(old, tmp_path, &newv);
    if (rc != VTY_OK) return rc;

    /* 克隆库只有空数据区，没有记录分配器；不先建立分配器，forced_id
     * 复制会被 repo_ready 以“空库缺分配器”判为结构损坏。 */
    rc = vty_repo_init_allocator(newv);
    if (rc == VTY_OK) rc = compact_copy_modules(old, newv);
    if (rc == VTY_OK) {
        rc = compact_copy_records(old, newv, &stats, cb, user);
    }
    if (rc == VTY_OK && !old->modules[2].deleted) {
        CompactFileCtx ctx;
        ctx.old = old;
        ctx.newv = newv;
        ctx.stats = &stats;
        ctx.cb = cb;
        ctx.user = user;
        rc = vty_repo_file_list(old, compact_copy_file, &ctx, NULL);
    }
    if (rc == VTY_OK && old->modules[2].deleted) {
        uint64_t live = 0;
        rc = vty_repo_file_count_live(old, &live);
        if (rc == VTY_OK && live != 0) rc = VTY_E_CORRUPT;
    }
    if (rc == VTY_OK) {
        rc = vty_repo_next_id(old, &src_next);
    }
    if (rc == VTY_OK && src_next != 0u) {
        uint64_t new_next = 0;
        rc = vty_repo_next_id(newv, &new_next);
        if (rc == VTY_OK && src_next > new_next) {
            rc = vty_repo_set_next_id(newv, src_next);
        }
    }
    if (rc == VTY_OK) rc = vty_store_verify(newv->store);
    if (rc == VTY_OK) rc = compact_verify(old, newv, &stats);
    if (rc == VTY_OK) {
        rc = compact_report(cb, user, &stats, VTY_ROTATE_STAGE_COPIED);
    }
    if (rc == VTY_OK) rc = vty_vault_save(newv);
    if (rc != VTY_OK) {
        vty_vault_free(newv);
        (void)vty_rot_delete(tmp_path);
        return rc;
    }

    job = (VtyRotateJob *)vty_alloc(sizeof(*job));
    if (job == NULL) {
        vty_vault_free(newv);
        (void)vty_rot_delete(tmp_path);
        return VTY_E_RESOURCE;
    }
    memset(job, 0, sizeof(*job));
    job->old = old;
    job->newv = newv;
    job->stage = VTY_ROTATE_STAGE_COPIED;
    job->source_next_id = src_next;
    job->stats = stats;
    memcpy(job->old_path, old->path, strlen(old->path) + 1u);
    memcpy(job->new_path, tmp_path, strlen(tmp_path) + 1u);

    rc = vty_rotate_commit(job, 0, out_new);
    if (rc != VTY_OK) {
        /* 提交失败：abort 负责释放新会话、按安全条件清理临时库并释放作业。
         * 成功后 vty_rotate_commit 已释放作业，禁止再次访问 job。 */
        (void)vty_rotate_abort(job);
        return rc;
    }
    /* 提交已完成，取消失效；该进度只用于让宿主看到最终统计。 */
    (void)compact_report(cb, user, &stats, VTY_ROTATE_STAGE_COMMITTED);
    return VTY_OK;
}

int vty_vault_compact(VtyVault *old, VtyVault **out_new)
{
    return vty_vault_compact_ex(old, out_new, NULL, NULL);
}
