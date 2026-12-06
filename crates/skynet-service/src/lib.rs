//! Skynet 的用户态服务。
//!
//! - [`core`]：状态机——把驱动事件变成连接记录、规则判定、询问和推送；
//! - [`rules`]：规则引擎；[`names`]：DNS 和 SNI 的域名关联；[`tls`]：根证书和解密代理的管理；
//! - [`driver`] / [`iphlp`]：事件来源（内核驱动，或者没有驱动时的系统连接表）；
//! - [`process`]：进程路径、签名、父进程链、服务名；
//! - [`pipe`] / [`api`]：给界面用的命名管道接口；
//! - [`app`] / [`winsvc`]：组装、作为 Windows 服务运行、安装卸载。
//!
//! 核心只通过几个 trait 接触系统（驱动、进程信息、证书存储），所以它的逻辑可以在
//! 不加载驱动、不改动系统的情况下测试。

pub mod core;
pub mod names;
pub mod rules;
pub mod settings;
pub mod tls;
pub mod util;

#[cfg(windows)]
pub mod api;
#[cfg(windows)]
pub mod app;
#[cfg(windows)]
pub mod dnscache;
#[cfg(windows)]
pub mod driver;
#[cfg(windows)]
pub mod iphlp;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod process;
#[cfg(windows)]
pub mod winsvc;
