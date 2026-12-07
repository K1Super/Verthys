/*
 * main.rs — verthys-worker 入口文件
 *
 * 架构定位：入口层（entry）
 *   - 仅负责：panic hook 安装、控制器派发
 *   - 业务逻辑（核心初始化、IPC 主循环）下沉至 runtime.rs
 *   - 日志基础设施（diag!/init_diag!）下沉至 log.rs
 *
 */

mod log;
mod runtime;
mod defense;

fn main() {
    /* S0 最前置：父进程身份校验必须先于任何 bootstrap 读取，避免攻击者
     * 通过行为差异推断校验结果。失败只写 stderr 原因码，不含路径明文。 */
    if let Err(error) = runtime::parent_check::verify_parent() {
        eprintln!("[worker] parent-check failed: {}", error.code());
        std::process::exit(0xE02);
    }

    /* S0：release 构建校验自身 Authenticode 签名与编译期发布者 pin。
     * debug 构建跳过，开发运行时允许未签名 worker。 */
    if let Err(error) = runtime::authenticode::verify_self_signature() {
        eprintln!("[worker] self-signature failed: {}", error.code());
        std::process::exit(0xE07);
    }

    /* 会话材料（主密钥、会话标识、挑战值）经 stdin 首行交付：缺失或非法
     * 即失败关闭，禁止 worker 以无认证 IPC 形态运行。 */
    if let Err(e) = runtime::ipc_auth::init_from_stdin() {
        eprintln!("[worker] IPC 认证初始化失败: {}", e);
        std::process::exit(0xE04);
    }

    /* 启动链：先固定 System32-only DLL 搜索并预加载不依赖 Win32k 的导入，
     * 再应用进程级 mitigation。两步失败都必须失败关闭，否则后续所有
     * 加固会建立在不可信基线上。 */
    if defense::apply_early_dll_policy().is_err() {
        std::process::exit(0xE03);
    }
    let sandbox_attrs = match defense::apply_process_sandbox() {
        Ok(attrs) => attrs,
        Err(error) => {
            /* Tier-1 失败必须失败关闭：输出策略名与错误码后退出 0xE05，
             * 不进入核心初始化，也不存在受限模式降级。 */
            eprintln!("[worker] tier-1 mitigation failed: {}", error);
            std::process::exit(0xE05);
        }
    };
    defense::hide_current_thread_from_debugger();

    // Step 1: 环境初始化 — 安装崩溃诊断（panic hook + Windows 异常过滤）
    // 实现由 log.rs（日志基础设施层）提供，入口仅调用安装函数
    log::install_panic_hook();
    log::install_exception_filter();
    // panic 清零器注册：hook 触发时对当前线程 GMK 驻留执行前置清零
    // （内容层分片密钥只存在于 C 层句柄，worker 侧无驻留密钥需要清零）
    log::register_panic_wiper(runtime::wipe_thread_gmk);

    // Step 2: 控制器派发 — 业务逻辑由 runtime::run 承载
    // 核心为静态链接，启动不再依赖宿主传入模块路径；入口仅传递已应用的沙盒属性
    let exit_code = runtime::run(sandbox_attrs);
    std::process::exit(exit_code);
}
