/*
 * runtime/worker/core_api.rs — 静态链接核心的编译期符号表
 *
 * P1-5 后 worker 不再加载 verthys.dll；所有 C 核心入口由静态库在链接期
 * 解析。本文件是唯一符号映射点：
 *   - 字段名 = C 导出名，字段类型 = ffi_types 中的 ABI 别名；
 *   - 链接器只看到 extern 符号；任何缺失在链接期失败，不会退化到运行时
 *     GetProcAddress；
 *   - 可选 API 在静态链接中同样存在，旧 DLL 的“符号缺失回退”不再适用。
 */

use crate::runtime::ffi_types::*;

macro_rules! define_core_api {
    ($( $symbol:ident : $ty:ty ),* $(,)?) => {
        #[allow(non_snake_case)]
        pub(crate) struct CoreApi {
            $( pub(crate) $symbol: $ty, )*
        }

        impl CoreApi {
            pub(crate) fn new() -> Self {
                Self {
                    $( $symbol: unsafe {
                        std::mem::transmute::<*const (), $ty>($symbol as *const ())
                    }, )*
                }
            }
        }

        #[allow(non_snake_case)]
        extern "C" {
            $( fn $symbol(); )*
        }
    };
}

define_core_api! {
    Verthys_Init: VerthysInitFn,
    Verthys_NotifySandboxAttrs: VerthysNotifySandboxAttrsFn,
    Verthys_GetContainerInfo: VerthysGetContainerInfoFn,

    Verthys_AddRecord: VerthysAddRecordFn,
    Verthys_AddRecords: VerthysAddRecordsFn,
    Verthys_BulkImportBegin: VerthysBulkImportFn,
    Verthys_BulkImportCommit: VerthysBulkImportFn,
    Verthys_ChangePassword: VerthysChangePasswordFn,
    Verthys_ClearRecordCache: VerthysClearRecordCacheFn,
    Verthys_CompactEx: VerthysCompactExFn,
    Verthys_Deinit: VerthysDeinitFn,
    Verthys_DeleteRecord: VerthysDeleteRecordFn,
    Verthys_DeleteRecords: VerthysDeleteRecordsFn,
    Verthys_Export: VerthysExportFn,
    Verthys_FindFirstLidByType: VerthysFindFirstLidByTypeFn,
    Verthys_FindLidByName: VerthysFindLidByNameFn,
    Verthys_Flush: VerthysFlushFn,
    Verthys_GetKernelStatus: VerthysGetKernelStatusFn,
    Verthys_GetLibLockoutRemaining: VerthysGetLibLockoutRemainingFn,
    Verthys_GetPresetFeatureBits: VerthysGetPresetFeatureBitsFn,
    Verthys_GetRecord: VerthysGetRecordFn,
    Verthys_GetSecurityPreset: VerthysGetSecurityPresetFn,
    Verthys_GetSecurityStatus: VerthysGetSecurityStatusFn,
    Verthys_GetStorageStats: VerthysGetStorageStatsFn,
    Verthys_GetSummaryCount: VerthysGetSummaryCountFn,
    Verthys_HasRecordByType: VerthysHasRecordByTypeFn,
    Verthys_Import: VerthysImportFn,
    Verthys_ListAllLids: VerthysListAllLidsFn,
    Verthys_ListIdsByType: VerthysListIdsByTypeFn,
    Verthys_Lock: VerthysLockFn,
    Verthys_NotifyRuntimeGuards: VerthysNotifyRuntimeGuardsFn,
    Verthys_ReplaceRecord: VerthysReplaceRecordFn,
    Verthys_RollbackAnchorList: VerthysRollbackAnchorListFn,
    Verthys_RollbackAnchorReleaseBatch: VerthysRollbackAnchorReleaseBatchFn,
    Verthys_ScanClose: VerthysScanCloseFn,
    Verthys_ScanFetch: VerthysScanFetchFn,
    Verthys_ScanOpenEx: VerthysScanOpenExFn,
    Verthys_ScanRecordFree: VerthysScanRecordFreeFn,
    Verthys_ScanSummaryFetch: VerthysScanSummaryFetchFn,
    Verthys_ScanSummaryOpen: VerthysScanSummaryOpenFn,
    Verthys_ScanSummaryRecordFree: VerthysScanSummaryRecordFreeFn,
    Verthys_SwitchSecurityPreset: VerthysSwitchSecurityPresetFn,
    Verthys_V4ChunkOpen: VerthysV4ChunkOpenFn,
    Verthys_V4ChunkSeal: VerthysV4ChunkSealFn,
    Verthys_V4Create: VerthysV4CreateFn,
    Verthys_V4CreateKeyfile: VerthysV4CreateKeyfileFn,
    Verthys_V4KeyfileDisable: VerthysV4KeyfileDisableFn,
    Verthys_V4KeyfileEnable: VerthysV4KeyfileEnableFn,
    Verthys_V4KeyfileStatus: VerthysV4KeyfileStatusFn,
    Verthys_V4ModuleBindRecovery: VerthysV4ModuleBindRecoveryFn,
    Verthys_V4ModuleDelete: VerthysV4ModuleDeleteFn,
    Verthys_V4ModuleDisable: VerthysV4ModuleDisableFn,
    Verthys_V4ModuleEnable: VerthysV4ModuleEnableFn,
    Verthys_V4ModuleLock: VerthysV4ModuleLockFn,
    Verthys_V4ModuleLockoutRemaining: VerthysV4ModuleLockoutRemainingFn,
    Verthys_V4ModuleResealDevice: VerthysV4ModuleResealDeviceFn,
    Verthys_V4ModuleRotatePassword: VerthysV4ModuleRotatePasswordFn,
    Verthys_V4ModuleStatus: VerthysV4ModuleStatusFn,
    Verthys_V4ModuleUnlock: VerthysV4ModuleUnlockFn,
    Verthys_V4PcrDisable: VerthysV4PcrDisableFn,
    Verthys_V4PcrEnable: VerthysV4PcrEnableFn,
    Verthys_V4PcrReseal: VerthysV4PcrResealFn,
    Verthys_V4PcrStatus: VerthysV4PcrStatusFn,
    Verthys_V4RecoveryRotate: VerthysV4RecoveryRotateFn,
    Verthys_V4ResealDevice: VerthysV4ResealDeviceFn,
    Verthys_V4RotateAbort: VerthysV4RotateAbortFn,
    Verthys_V4RotateAttachKeyfile: VerthysV4RotateAttachKeyfileFn,
    Verthys_V4RotateBegin: VerthysV4RotateBeginFn,
    Verthys_V4RotateCommit: VerthysV4RotateCommitFn,
    Verthys_V4RotateRun: VerthysV4RotateRunFn,
    Verthys_V4RotateUnlockModule: VerthysV4RotateUnlockModuleFn,
    Verthys_V4Unlock: VerthysV4UnlockFn,
    Verthys_V4UnlockKeyfile: VerthysV4UnlockKeyfileFn,
    Verthys_V4UnlockRecovery: VerthysV4UnlockRecoveryFn,
    Verthys_VerifyPersist: VerthysVerifyPersistFn,

    /* 静态 EXE 生命周期：进程级材料清理（内部符号，非 DLL 导出） */
    verthys_process_shutdown: VerthysProcessShutdownFn,
}
