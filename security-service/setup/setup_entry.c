/*
 * setup_entry.c — VerthysSetup.exe 入口
 *
 * 只固定 DLL 搜索路径与错误模式，再转发到安装/卸载子命令入口；
 * 具体命令逻辑不在此处。
 */

#include "setup_entry.h"

#include <windows.h>

int wmain(int argc, wchar_t **argv)
{
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    (void)SetDllDirectoryW(L"");
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX |
                 SEM_NOOPENFILEERRORBOX);
    return vty_service_setup_main(argc, argv);
}
