//! Skynet 的 TLS 解密代理。
//!
//! - [`ca`]：本机根证书的生成、保存和叶子证书签发
//! - [`dpapi`]、[`trust`]（仅 Windows）：私钥保护、系统信任库的安装与卸载
//! - [`origdst`]：查出被驱动重定向的连接原本要去哪里
//! - [`proxy`]：透明代理本体
//! - [`sni`]、[`http1`]、[`h2`]、[`inspect`]、[`capture`]：协议的被动解析

pub mod ca;
pub mod capture;
pub mod h2;
pub mod http1;
pub mod inspect;
pub mod origdst;
pub mod proxy;
pub mod sni;

#[cfg(windows)]
pub mod dpapi;
#[cfg(windows)]
pub mod trust;

/// 其他 crate 构造 TLS 配置时用同一个版本的 rustls。
pub use rustls;

pub use ca::{CaStore, CertAuthority, KeyProtector};
pub use capture::{Body, Exchange};
pub use origdst::{OriginalDestination, Redirect};
pub use proxy::{
    platform_upstream_config, BypassReason, CaptureSink, ConnInfo, ConnMode, HostSet, Proxy,
    ProxyConfig,
};
pub use sni::{parse_client_hello, ClientHello, HelloParse};

/// 两段 TLS 共用的密码学实现。
///
/// 用 aws-lc-rs 而不是 ring：它支持后量子混合密钥交换（X25519MLKEM768）。
/// 这样被解密的连接和服务器之间的密钥交换强度不会因为经过代理而降级。
pub fn tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}