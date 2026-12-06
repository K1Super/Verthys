/*
 * tls_directory.c — DLL 专用 TLS 目录（静态核心禁止链接本文件）
 *
 * 背景：verthys.dll 需要在不依赖宿主 CRT 的情况下拥有确定的 TLS 目录，
 * 使 .CRT$XLB 中的回调在 DLL_PROCESS_ATTACH 阶段稳定执行（TLS 加载
 * 路径校验依赖该事实）。
 *
 * 静态链接边界：该手工目录会把 TLS 模板大小固定为 0。若链接进 Rust
 * 可执行文件，会覆盖宿主 CRT 的 TLS 目录，使宿主 __declspec(thread)
 * 变量访问越界（启动期 ACCESS_VIOLATION）。因此 verthys_core_static
 * 只包含 tls_callbacks.c，不包含本文件；静态核心复用宿主 CRT 的目录。
 */
#include "tls_loader.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

typedef VOID (WINAPI *PIMAGE_TLS_CALLBACK)(
    PVOID DllHandle, DWORD Reason, PVOID Reserved);

/* 定义于 tls_callbacks.c（.CRT$XLB 注册项） */
extern volatile PIMAGE_TLS_CALLBACK p_tls_callback;

/*
 * _tls_index —— TLS 槽索引变量
 *
 * PE 加载器在处理 TLS 目录时，会为本模块分配一个 TLS 槽索引，
 * 并将该索引写入 *_tls_used.AddressOfIndex 指向的变量。
 *
 * 即使本 DLL 不使用 __declspec(thread)，也必须提供一个有效的
 * AddressOfIndex 指针。若 AddressOfIndex 为 NULL(0)，部分
 * Windows 加载器实现仍会尝试解引用写入，导致 ACCESS_VIOLATION
 * (错误 998 ERROR_NOACCESS)，DLL 加载失败。
 *
 * 标准实践：声明 ULONG _tls_index = 0; 并在 _tls_used 中指向它。
 */
ULONG _tls_index = 0;

/* MSVC 链接器识别的特殊符号 _tls_used（x64）/ __tls_used（x86）：
 *   - x64：C 符号无前导下划线，变量名 _tls_used 直接对应符号 _tls_used
 *   - x86：C 符号自动加一个前导下划线，变量名 _tls_used 对应符号 __tls_used
 * 链接器识别到此符号后，将 IMAGE_TLS_DIRECTORY 写入 PE 头的 TLS 目录。
 *
 * /INCLUDE 强制链接器保留此符号（否则 /OPT:REF 会丢弃），变量必须具有
 * 外部链接（不能是 static），否则 /INCLUDE 无法找到该符号。 */
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#endif

/*
 * _tls_used —— IMAGE_TLS_DIRECTORY（PE 头 TLS 目录入口）
 *
 * 必须放在可写节（.data$T）—— 加载器需要应用基址重定位到
 * AddressOfIndex 和 AddressOfCallBacks 字段（都是 VA 指针）。
 *
 * 字段说明（IMAGE_TLS_DIRECTORY64）：
 *   StartAddressOfRawData / EndAddressOfRawData = 0：本 DLL 不使用
 *     __declspec(thread)，无 TLS 原始数据需要复制到新线程的 TLS 槽
 *   AddressOfIndex = &_tls_index：加载器将分配的 TLS 槽索引写入此变量
 *   AddressOfCallBacks = &p_tls_callback：回调数组起始地址；
 *     终止符位于 tls_callbacks.c 的 .CRT$XLZ 节
 *   SizeOfZeroFill = 0：无零填充
 *   Characteristics = 0：无特殊属性
 */
#pragma section(".data$T", long, read, write)
__declspec(allocate(".data$T"))
IMAGE_TLS_DIRECTORY _tls_used = {
    0,                                    /* StartAddressOfRawData */
    0,                                    /* EndAddressOfRawData */
    (ULONG_PTR)&_tls_index,               /* AddressOfIndex */
    (ULONG_PTR)&p_tls_callback,           /* AddressOfCallBacks */
    0,                                    /* SizeOfZeroFill */
    0,                                    /* Characteristics */
};
