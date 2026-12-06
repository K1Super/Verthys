/*
 * process_shutdown.c — 进程级安全材料清理
 *
 * 统一 DLL 卸载路径与静态链接 EXE 的显式关闭路径：两者执行完全相同的
 * 清理序列，避免静态 worker 因不经过 DllMain 而把胡椒常驻到进程终止。
 *
 * 约束：调用链只包含内存清零、VirtualUnlock 与状态标志赋值，
 * 无锁获取、无堆分配、无 CRT 依赖，可在 DllMain(DETACH) 内同步执行。
 */
#include "process_shutdown.h"
#include "tls_loader.h"
#include "verthys_pepper.h"

void verthys_process_shutdown(void)
{
    tls_loader_shutdown();
    verthys_pepper_deinit();
}
