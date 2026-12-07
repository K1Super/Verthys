/*
 * util_privilege.c — 特权启用
 *
 * 运行时不需要本源；安装器的 ACL 修复路径在恢复所有权时使用。
 */

#include "service_util.h"

#include <string.h>

int vty_enable_privilege(const wchar_t *name)
{
    HANDLE token = NULL;
    TOKEN_PRIVILEGES tp;
    LUID luid;
    DWORD err;

    if (name == NULL) return -1;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return -1;
    }
    if (!LookupPrivilegeValueW(NULL, name, &luid)) {
        CloseHandle(token);
        return -1;
    }
    memset(&tp, 0, sizeof(tp));
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), NULL, NULL)) {
        CloseHandle(token);
        return -1;
    }
    err = GetLastError();
    CloseHandle(token);
    return err == ERROR_SUCCESS ? 0 : -1;
}
