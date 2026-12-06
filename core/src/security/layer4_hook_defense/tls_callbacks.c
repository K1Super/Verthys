/*
 * tls_callbacks.c — TLS 回调注册（仅写入 TLS_INIT_MARKER）
 *
 *   TLS 加载标志由 tls_loader_init()（Verthys_Init 中、LoaderLock 释放后）校验。
 *
 * 注册方式：
 *   通过 .CRT$XLB 节注册回调，PE 加载器在进程/线程附加时调用。
 *
 * 边界（静态链接）：
 *   本文件不定义 _tls_index / _tls_used。TLS 目录由宿主可执行文件的 CRT
 *   提供（其中包含宿主自己的 TLS 模板与回调数组）；静态核心若手工定义
 *   TLS 目录，会覆盖宿主目录并把 TLS 模板大小置 0，导致宿主侧
 *   __declspec(thread) 访问越界。DLL 形态的 TLS 目录见 tls_directory.c。
 */
#include "tls_loader.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

/* TLS 回调函数原型 */
typedef VOID (WINAPI *PIMAGE_TLS_CALLBACK)(
    PVOID DllHandle, DWORD Reason, PVOID Reserved);

/* ---------- TLS 回调实现 ---------- */

static VOID WINAPI tls_callback(PVOID DllHandle, DWORD Reason, PVOID Reserved)
{
    (void)DllHandle;
    (void)Reserved;

    /* 仅处理 DLL_PROCESS_ATTACH 和 DLL_THREAD_ATTACH */
    if (Reason == DLL_PROCESS_ATTACH || Reason == DLL_THREAD_ATTACH) {
        /* 仅写入 TLS_INIT_MARKER，不做任何其他操作 */
        InterlockedExchange(&g_tls_init_marker, 1);
    }
    /* DLL_PROCESS_DETACH / DLL_THREAD_DETACH 不处理 */
}

/* ---------- 将回调注册到 .CRT$XLB 节 ---------- */

/*
 * p_tls_callback —— TLS 回调函数指针（位于 .CRT$XLB 节）
 *
 * .CRT$XLB 是 MSVC 约定的 TLS 回调注册节。链接器将 .CRT$XLA
 * (NULL 起始)、.CRT$XLB (用户回调)、.CRT$XLZ (NULL 终止) 合并
 * 为一个 NULL 终止的回调数组。
 *
 * 不能加 static：虽然内部链接不影响地址取值，但部分链接器优化
 * 配置下 static 变量可能被合并/丢弃，导致 .CRT$XLB 节为空。
 * volatile：阻止 LTCG 把 tls_loader_init 的注册项非空校验折叠为常量。
 */
#pragma section(".CRT$XLB", long, read)
__declspec(allocate(".CRT$XLB"))
volatile PIMAGE_TLS_CALLBACK p_tls_callback = tls_callback;

/*
 * p_tls_callback_end —— 回调数组终止符（.CRT$XLZ）
 *
 * 加载器从 AddressOfCallBacks 起顺序读取函数指针，直到遇到 NULL。
 * 静态链接进 Rust 可执行文件时，若宿主 CRT 只提供 TLS 目录而不提供
 * 终止符，回调数组后紧邻 .CRT$XPA 等数据，加载器会把非回调指针当作
 * 回调调用（启动期 ACCESS_VIOLATION）。显式提供终止符，保证数组边界
 * 不依赖宿主 CRT 的具体版本。
 */
#pragma section(".CRT$XLZ", long, read)
__declspec(allocate(".CRT$XLZ"))
PIMAGE_TLS_CALLBACK p_tls_callback_end = 0;
/* 终止符无代码引用，/OPT:REF 会连同所在节丢弃；显式保留以维持数组边界。
 * x86 C 符号带前导下划线，/INCLUDE 必须使用装饰名。 */
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:p_tls_callback_end")
#else
#pragma comment(linker, "/INCLUDE:_p_tls_callback_end")
#endif
