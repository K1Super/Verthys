/*
 * setup_acl_force.c — 安装器专用所有权与 ACL 修复
 *
 * 恢复所有权需要启用 SeTakeOwnership/SeRestore；常驻服务不应链接本源，
 * 以免把特权调整能力带入运行时。
 */

#include "service_util.h"

#include <aclapi.h>
#include <sddl.h>

int vty_enable_acl_privileges(void)
{
    int restore = vty_enable_privilege(SE_RESTORE_NAME);
    int take_ownership = vty_enable_privilege(SE_TAKE_OWNERSHIP_NAME);

    return (restore == 0 && take_ownership == 0) ? 0 : -1;
}

int vty_acl_force_admin_full(const wchar_t *path)
{
    const wchar_t *sddl = L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID owner = NULL;
    ACL *dacl = NULL;
    BOOL owner_defaulted = FALSE;
    BOOL present = FALSE;
    BOOL dacl_defaulted = FALSE;
    BYTE admin_buf[VTY_SID_BUF_BYTES];
    DWORD admin_len = VTY_SID_BUF_BYTES;
    PSID admins = (PSID)admin_buf;
    DWORD rc;

    if (path == NULL || !vty_path_exists(path)) return -1;
    (void)vty_enable_privilege(SE_TAKE_OWNERSHIP_NAME);
    (void)vty_enable_privilege(SE_RESTORE_NAME);
    if (vty_get_well_known_sid(WinBuiltinAdministratorsSid, admins,
                               &admin_len) != 0) {
        return -1;
    }
    (void)SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
                                OWNER_SECURITY_INFORMATION, admins, NULL, NULL,
                                NULL);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &sd, NULL)) {
        return -1;
    }
    (void)GetSecurityDescriptorOwner(sd, &owner, &owner_defaulted);
    if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &dacl_defaulted) ||
        !present || dacl == NULL) {
        LocalFree(sd);
        return -1;
    }
    rc = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
                               OWNER_SECURITY_INFORMATION |
                                   DACL_SECURITY_INFORMATION |
                                   PROTECTED_DACL_SECURITY_INFORMATION,
                               owner, NULL, dacl, NULL);
    LocalFree(sd);
    return rc == ERROR_SUCCESS ? 0 : -1;
}
