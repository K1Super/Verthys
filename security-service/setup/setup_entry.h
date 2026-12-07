#ifndef VTY_SETUP_ENTRY_H
#define VTY_SETUP_ENTRY_H

#include <stddef.h>

/*
 * 安装/卸载/修复子命令入口；由 VerthysSetup.exe 与兼容安装路径调用。
 * 支持参数：/install /uninstall /repair
 * /reset-state /repair-keys /status /quiet /keep-state。
 */
int vty_service_setup_main(int argc, wchar_t **argv);

#endif
