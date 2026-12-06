/*
 * test_pepper_lifecycle.c — 进程级胡椒生命周期（静态 EXE 关闭路径）
 *
 * 覆盖：
 *   - Verthys_Deinit 不清理进程级胡椒（与 DLL 生命周期语义一致）；
 *   - verthys_process_shutdown 显式清零胡椒并复位来源状态；
 *   - 清理后可重新注入，进程不残留不可用状态。
 *
 * 全局状态纪律：用例结束后恢复进入前的胡椒状态（已有值则重新注入，
 * 原本未初始化则保持未初始化），避免影响后续用例。
 */
#include "verthys_test.h"
#include "verthys.h"
#include "verthys_pepper.h"
#include "process_shutdown.h"

#include <string.h>

/* 易失清零：避免优化器把恢复失败留下的明文副本消除。 */
static void wipe_bytes(uint8_t *data, size_t len)
{
    volatile uint8_t *p = data;
    while (len-- > 0) {
        *p++ = 0;
    }
}

TEST(pepper_process_shutdown_clears_material)
{
    uint8_t saved[VERTHYS_KEY_BYTES];
    int had_pepper = 0;

    const uint8_t *current = verthys_pepper_get();
    if (current != NULL) {
        memcpy(saved, current, sizeof(saved));
        had_pepper = 1;
    } else {
        for (size_t i = 0; i < sizeof(saved); ++i) {
            saved[i] = (uint8_t)(0x40u + (i & 0x3Fu));
        }
        CHECK_EQ(verthys_pepper_inject(saved), 0);
        CHECK(verthys_pepper_get() != NULL);
    }

    VerthysHandle handle = NULL;
    CHECK_EQ(Verthys_Init(&handle), VERTHYS_OK);
    const uint8_t *live = verthys_pepper_get();
    CHECK(live != NULL);

    CHECK_EQ(Verthys_Deinit(handle), VERTHYS_OK);
    /* 进程级材料不跟随句柄生命周期：Deinit 后仍然可用。 */
    CHECK(verthys_pepper_get() != NULL);

    verthys_process_shutdown();
    CHECK(verthys_pepper_get() == NULL);
    CHECK_EQ(verthys_pepper_get_source(), VERTHYS_PEPPER_SOURCE_NONE);
    /* 静态缓冲地址不变：直接验证清零字节，防止“只改状态标志”的实现
     * 让清理测试恒真。 */
    if (live != NULL) {
        for (size_t i = 0; i < VERTHYS_KEY_BYTES; ++i) {
            CHECK_EQ(live[i], 0);
        }
    }

    /* 恢复进入前状态，保证用例之间无隐式依赖。 */
    if (had_pepper) {
        CHECK_EQ(verthys_pepper_inject(saved), 0);
        CHECK(verthys_pepper_get() != NULL);
    }
    wipe_bytes(saved, sizeof(saved));
    return 0;
}
