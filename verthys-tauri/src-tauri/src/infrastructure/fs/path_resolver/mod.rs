/*
 * @file infrastructure/path_resolver.rs
 * @brief worker 路径解析与二进制预检
 *
 * 静态链接后发布包不再交付 verthys.dll；本模块只解析 verthys-worker.exe
 * 的运行路径，并提供 worker 架构与导入依赖预检。
 *
 * 安全约束：
 *   - 路径解析结果需经 sanitize_path 脱敏后记录日志，避免泄露本地文件结构
 *
 * 子模块：
 *   - pe：PE 架构与导入表解析
 *   - deps：加载器搜索路径与 worker 导入依赖预检
 *   - resolve：worker 运行时路径解析
 */

mod deps;
mod pe;
mod resolve;

#[cfg(test)]
mod tests;

pub use deps::check_binary_dependencies;
pub use pe::{detect_pe_architecture, parse_pe_imports, verify_binary_architecture, PeArch};
pub use resolve::resolve_worker_path;
