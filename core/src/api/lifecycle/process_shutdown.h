/*
 * process_shutdown.h — 进程级安全材料清理（内部接口，不进入 .def 导出面）
 *
 * 调用边界：
 *   - DLL 形态：DllMain(DLL_PROCESS_DETACH, lpvReserved == NULL) 主动卸载时调用；
 *   - 静态链接形态：worker 在 Verthys_Deinit 之后、进程退出之前显式调用。
 *
 * 语义：释放不跟随句柄生命周期的进程级材料（TLS 加载标记、胡椒内存）。
 * 可重复调用；未初始化时为空操作。
 *
 * 前置条件：所有上下文已 Deinit（C 周期线程已停止）。调用后进程内所有
 * 依赖胡椒的派生操作不可用；调用方应随即退出进程（或重新执行初始化）。
 */
#ifndef VERTHYS_PROCESS_SHUTDOWN_H
#define VERTHYS_PROCESS_SHUTDOWN_H

#ifdef __cplusplus
extern "C" {
#endif

void verthys_process_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif /* VERTHYS_PROCESS_SHUTDOWN_H */
