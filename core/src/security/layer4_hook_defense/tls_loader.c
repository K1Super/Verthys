/*
 * tls_loader.c — TLS 加载标志验证实现
 *
 * 本文件仅一项职责：验证 TLS 回调（tls_callbacks.c，.CRT$XLB 注册）
 * 确实在 DLL_PROCESS_ATTACH 阶段执行并置位 g_tls_init_marker。
 * 校验失败不得"自愈置位"——那等于替攻击者补票——必须上报 KILL 级
 * 完整性信号（TLS 目录被剥除/加载路径被劫持属于高置信度篡改）。
 */
#include "tls_loader.h"
#include "emergency.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

/* TLS 初始化标志（TLS 回调在 DLL_PROCESS_ATTACH 时原子置 1） */
volatile LONG g_tls_init_marker = 0;

typedef VOID (WINAPI *PIMAGE_TLS_CALLBACK)(
    PVOID DllHandle, DWORD Reason, PVOID Reserved);

/*
 * 定义于 tls_callbacks.c。显式引用有两个目的：
 *   1. 静态链接时强制链接器保留 .CRT$XLB 注册对象（该对象无代码引用，
 *      仅靠节注册，静态库按需链接不会主动拉取）；
 *   2. 运行期校验注册项未被剥离（空指针 = 回调不会执行）。
 */
extern volatile PIMAGE_TLS_CALLBACK p_tls_callback;

int tls_loader_init(void)
{
    /*
     * 注册项非空校验先于标记校验：注册项被剥离时，即使标记被其他路径
     * 置位也不能视为加载路径正常。
     */
    if (p_tls_callback == 0) {
        emergency_report(EMERG_LEVEL_KILL, EMERG_SIG_HOOK_DETECTED);
        return -1;
    }
    /*
     * 原子读取标志。注意：不进行任何"补写"——
     * 该标志唯一合法写入者是 PE 加载器调用的 TLS 回调。
     * Verthys_Init 在 LoaderLock 释放后执行，此时回调必然已完成；
     * 未置位 = 本模块未经过正常 TLS 加载路径（重打包/剥除/劫持）。
     */
    if (InterlockedCompareExchange(&g_tls_init_marker, 0, 0) != 1) {
        emergency_report(EMERG_LEVEL_KILL, EMERG_SIG_HOOK_DETECTED);
        return -1;
    }
    return 0;
}

void tls_loader_shutdown(void)
{
    /* 空实现：保留 DllMain detach 调用路径兼容，无操作 */
}
