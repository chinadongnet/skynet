//! 解密功能的生命周期：根证书的生成、安装与卸载，以及进程内的解密代理。
//!
//! 所有会改动系统的操作（写系统信任库、保护私钥、查询重定向信息）都通过可替换的接口，
//! 测试里用替身，**测试不会碰系统证书库**。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use parking_lot::Mutex;
use skynet_ipc::{TlsSettings, TlsStatus};
use skynet_proxy::rustls::ClientConfig;
use skynet_proxy::{
    CaStore, CaptureSink, CertAuthority, KeyProtector, OriginalDestination, Proxy, ProxyConfig,
};
use tokio::task::JoinHandle;

/// 根证书的名字，会显示在系统的证书管理器里。
pub const CA_COMMON_NAME: &str = "Skynet Local Root CA";

/// 系统的受信任根证书存储。
pub trait TrustStore: Send + Sync + 'static {
    fn is_installed(&self, der: &[u8]) -> Result<bool>;
    fn install(&self, der: &[u8]) -> Result<()>;
    /// 返回 false 表示本来就不在里面。
    fn uninstall(&self, der: &[u8]) -> Result<bool>;
}

/// 本机（LocalMachine）的"受信任的根证书颁发机构"。
#[cfg(windows)]
pub struct SystemTrust;

#[cfg(windows)]
impl TrustStore for SystemTrust {
    fn is_installed(&self, der: &[u8]) -> Result<bool> {
        skynet_proxy::trust::is_installed(der)
    }
    fn install(&self, der: &[u8]) -> Result<()> {
        skynet_proxy::trust::install(der)
    }
    fn uninstall(&self, der: &[u8]) -> Result<bool> {
        skynet_proxy::trust::uninstall(der)
    }
}

pub struct TlsDeps {
    pub trust: Arc<dyn TrustStore>,
    pub protector: Arc<dyn KeyProtector>,
    pub origdst: Arc<dyn OriginalDestination>,
    /// 构造"怎样校验真正的服务器"的配置。
    pub upstream: Arc<dyn Fn() -> Result<Arc<ClientConfig>> + Send + Sync>,
    pub runtime: tokio::runtime::Handle,
}

/// 代理正在监听的端口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyPorts {
    pub v4: u16,
    /// 0 表示没有在 IPv6 回环上监听。
    pub v6: u16,
}

struct Running {
    proxy: Proxy,
    ports: ProxyPorts,
    tasks: Vec<JoinHandle<()>>,
}

#[derive(Default)]
struct Inner {
    ca: Option<Arc<CertAuthority>>,
    /// 磁盘上有根证书但用不了的原因。
    ca_error: Option<String>,
    running: Option<Running>,
    proxy_error: Option<String>,
    /// 代理没在运行时，自动免解密名单存在这里。
    auto_bypass: BTreeSet<String>,
}

pub struct TlsManager {
    deps: TlsDeps,
    ca_store: CaStore,
    bypass_path: PathBuf,
    sink: Arc<dyn CaptureSink>,
    inner: Mutex<Inner>,
}

impl TlsManager {
    /// `dir` 是存放根证书和免解密名单的目录。
    pub fn new(dir: &Path, deps: TlsDeps, sink: Arc<dyn CaptureSink>) -> TlsManager {
        let bypass_path = dir.join("auto-bypass.json");
        let auto_bypass = std::fs::read(&bypass_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<BTreeSet<String>>(&bytes).ok())
            .unwrap_or_default();
        let manager = TlsManager {
            deps,
            ca_store: CaStore::new(dir),
            bypass_path,
            sink,
            inner: Mutex::new(Inner {
                auto_bypass,
                ..Inner::default()
            }),
        };
        manager.load_ca(&mut manager.inner.lock());
        manager
    }

    fn load_ca(&self, inner: &mut Inner) {
        match self.ca_store.load(self.deps.protector.as_ref()) {
            Ok(Some(ca)) => {
                inner.ca = Some(Arc::new(ca));
                inner.ca_error = None;
            }
            Ok(None) => {
                inner.ca = None;
                inner.ca_error = None;
            }
            Err(error) => {
                inner.ca = None;
                inner.ca_error = Some(format!("{error:#}"));
            }
        }
    }

    fn stop_locked(&self, inner: &mut Inner) {
        if let Some(running) = inner.running.take() {
            inner.auto_bypass = running.proxy.auto_bypassed().into_iter().collect();
            for task in running.tasks {
                task.abort();
            }
            tracing::info!("解密代理已停止");
        }
    }

    fn start(&self, ca: Arc<CertAuthority>, settings: &TlsSettings, inner: &Inner) -> Result<Running> {
        let upstream = (self.deps.upstream)().context("初始化服务器证书校验失败")?;
        let proxy = Proxy::new(
            ca,
            upstream,
            self.deps.origdst.clone(),
            self.sink.clone(),
            ProxyConfig {
                body_limit: settings.body_limit_bytes as usize,
                ..ProxyConfig::default()
            },
        );
        proxy.restore_auto_bypass(&inner.auto_bypass);

        let runtime = &self.deps.runtime;
        let (v4, task_v4) = runtime
            .block_on(proxy.listen("127.0.0.1:0".parse().expect("合法地址")))
            .context("在 127.0.0.1 上监听失败")?;
        let mut tasks = vec![task_v4];
        // 机器上禁用了 IPv6 时这一步会失败，只重定向 IPv4 即可。
        let v6 = match runtime.block_on(proxy.listen("[::1]:0".parse().expect("合法地址"))) {
            Ok((address, task)) => {
                tasks.push(task);
                address.port()
            }
            Err(error) => {
                tracing::warn!(%error, "无法在 ::1 上监听，IPv6 连接不会被解密");
                0
            }
        };
        let ports = ProxyPorts { v4: v4.port(), v6 };
        tracing::info!(?ports, "解密代理已启动");
        Ok(Running { proxy, ports, tasks })
    }

    /// 让代理的运行状态和期望一致，返回它监听的端口；不该运行或起不来时返回 `None`。
    ///
    /// 会阻塞等待异步运行时，**不要在异步任务里直接调用**。
    pub fn ensure(&self, enabled: bool, driver_ready: bool, settings: &TlsSettings) -> Option<ProxyPorts> {
        let mut inner = self.inner.lock();
        if !enabled || !driver_ready {
            self.stop_locked(&mut inner);
            return None;
        }
        if inner.ca.is_none() {
            self.load_ca(&mut inner);
        }
        let Some(ca) = inner.ca.clone() else {
            self.stop_locked(&mut inner);
            return None;
        };
        // 根证书不被系统信任时不解密：那样只会让所有程序都报证书错误。
        if !self.deps.trust.is_installed(ca.certificate_der()).unwrap_or(false) {
            self.stop_locked(&mut inner);
            return None;
        }
        if inner.running.is_none() {
            match self.start(ca, settings, &inner) {
                Ok(running) => {
                    inner.running = Some(running);
                    inner.proxy_error = None;
                }
                Err(error) => {
                    tracing::error!(error = format!("{error:#}"), "解密代理启动失败");
                    inner.proxy_error = Some(format!("{error:#}"));
                    return None;
                }
            }
        }
        let running = inner.running.as_ref().expect("刚刚确认过");
        running.proxy.set_user_bypass(&settings.bypass_hosts);
        running.proxy.set_body_limit(settings.body_limit_bytes as usize);
        Some(running.ports)
    }

    pub fn stop(&self) {
        let mut inner = self.inner.lock();
        self.stop_locked(&mut inner);
        self.save_bypass(&inner.auto_bypass);
    }

    pub fn status(&self, enabled: bool, driver_ready: bool) -> TlsStatus {
        let inner = self.inner.lock();
        let generated = self.ca_store.exists();
        let der = match &inner.ca {
            Some(ca) => Some(ca.certificate_der().to_vec()),
            None => self.ca_store.certificate_der().ok().flatten(),
        };
        let installed = der
            .as_deref()
            .is_some_and(|der| self.deps.trust.is_installed(der).unwrap_or(false));
        let active = inner.running.is_some();

        let inactive_reason = if active {
            None
        } else if !enabled {
            Some("解密没有开启".to_owned())
        } else if !generated {
            Some("还没有生成根证书".to_owned())
        } else if let Some(error) = &inner.ca_error {
            Some(format!("根证书无法使用：{error}"))
        } else if !installed {
            Some("根证书不在系统的受信任根证书存储里".to_owned())
        } else if !driver_ready {
            Some("驱动没有连接，无法把连接转给解密代理".to_owned())
        } else if let Some(error) = &inner.proxy_error {
            Some(format!("解密代理启动失败：{error}"))
        } else {
            Some("正在启动".to_owned())
        };

        TlsStatus {
            active,
            redirect_uncertain: false,
            ca_generated: generated,
            ca_installed: installed,
            ca_fingerprint: inner.ca.as_ref().map(|ca| ca.fingerprint()),
            ca_not_after: inner.ca.as_ref().map(|ca| ca.not_after_ms()),
            proxy_port: inner.running.as_ref().map(|running| running.ports.v4),
            auto_bypassed: match &inner.running {
                Some(running) => running.proxy.auto_bypassed(),
                None => inner.auto_bypass.iter().cloned().collect(),
            },
            inactive_reason,
        }
    }

    /// 生成根证书（如果还没有）并装进系统信任库。
    pub fn install_ca(&self) -> Result<()> {
        let mut inner = self.inner.lock();
        if inner.ca.is_none() {
            if self.ca_store.exists() {
                self.load_ca(&mut inner);
                if let Some(error) = &inner.ca_error {
                    return Err(anyhow!(
                        "已有的根证书无法使用（{error}）。请先卸载根证书，再重新安装以生成一张新的"
                    ));
                }
            } else {
                let ca = self
                    .ca_store
                    .create(self.deps.protector.as_ref(), CA_COMMON_NAME)
                    .context("生成根证书失败")?;
                tracing::info!(fingerprint = ca.fingerprint(), "生成了新的根证书");
                inner.ca = Some(Arc::new(ca));
            }
        }
        let ca = inner.ca.clone().ok_or_else(|| anyhow!("根证书不可用"))?;
        self.deps
            .trust
            .install(ca.certificate_der())
            .context("把根证书装入系统信任库失败")?;
        tracing::info!(fingerprint = ca.fingerprint(), "根证书已装入系统信任库");
        Ok(())
    }

    /// 停止代理，把根证书从系统信任库移除，并删除磁盘上的证书和私钥。
    ///
    /// 从信任库移除失败时什么都不删，这样可以重试——否则证书留在信任库里、
    /// 我们却丢了能定位它的那份文件。
    pub fn uninstall_ca(&self) -> Result<()> {
        let mut inner = self.inner.lock();
        self.stop_locked(&mut inner);
        let der = match &inner.ca {
            Some(ca) => Some(ca.certificate_der().to_vec()),
            None => self.ca_store.certificate_der()?,
        };
        if let Some(der) = der {
            let removed = self
                .deps
                .trust
                .uninstall(&der)
                .context("从系统信任库移除根证书失败")?;
            tracing::info!(removed, "根证书已从系统信任库移除");
        }
        self.ca_store.delete()?;
        inner.ca = None;
        inner.ca_error = None;
        Ok(())
    }

    /// 根证书的 PEM 文本。
    pub fn export_ca(&self) -> Result<String> {
        self.inner
            .lock()
            .ca
            .as_ref()
            .map(|ca| ca.certificate_pem().to_owned())
            .ok_or_else(|| anyhow!("还没有生成根证书"))
    }

    pub fn clear_auto_bypass(&self, host: Option<&str>) {
        let mut inner = self.inner.lock();
        match host {
            Some(host) => {
                inner.auto_bypass.remove(&host.to_ascii_lowercase());
            }
            None => inner.auto_bypass.clear(),
        }
        if let Some(running) = &inner.running {
            running.proxy.clear_auto_bypass(host);
        }
        let list = match &inner.running {
            Some(running) => running.proxy.auto_bypassed().into_iter().collect(),
            None => inner.auto_bypass.clone(),
        };
        self.save_bypass(&list);
    }

    /// 代理往自动免解密名单里加了东西：存盘。
    pub fn persist_auto_bypass(&self) {
        let inner = self.inner.lock();
        if let Some(running) = &inner.running {
            self.save_bypass(&running.proxy.auto_bypassed().into_iter().collect());
        }
    }

    fn save_bypass(&self, list: &BTreeSet<String>) {
        if let Err(error) = crate::util::write_json_atomic(&self.bypass_path, list) {
            tracing::warn!(error = format!("{error:#}"), "保存自动免解密名单失败");
        }
    }
}

impl Drop for TlsManager {
    fn drop(&mut self) {
        let mut inner = self.inner.lock();
        self.stop_locked(&mut inner);
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! 测试替身。

    use super::*;
    use skynet_proxy::Redirect;
    use std::collections::HashSet;

    /// 假的系统信任库：只是内存里的一个集合。
    #[derive(Default)]
    pub struct FakeTrust {
        pub installed: Mutex<HashSet<Vec<u8>>>,
        pub fail_uninstall: Mutex<bool>,
    }

    impl TrustStore for FakeTrust {
        fn is_installed(&self, der: &[u8]) -> Result<bool> {
            Ok(self.installed.lock().contains(der))
        }
        fn install(&self, der: &[u8]) -> Result<()> {
            self.installed.lock().insert(der.to_vec());
            Ok(())
        }
        fn uninstall(&self, der: &[u8]) -> Result<bool> {
            if *self.fail_uninstall.lock() {
                return Err(anyhow!("拒绝访问"));
            }
            Ok(self.installed.lock().remove(der))
        }
    }

    /// 假的私钥保护：异或。`broken` 为真时解不开（模拟换了账户）。
    #[derive(Default)]
    pub struct FakeProtector {
        pub broken: Mutex<bool>,
    }

    impl KeyProtector for FakeProtector {
        fn protect(&self, plain: &[u8]) -> Result<Vec<u8>> {
            Ok(plain.iter().map(|byte| byte ^ 0x5a).collect())
        }
        fn unprotect(&self, protected: &[u8]) -> Result<Vec<u8>> {
            if *self.broken.lock() {
                return Err(anyhow!("密钥属于另一个账户"));
            }
            Ok(protected.iter().map(|byte| byte ^ 0x5a).collect())
        }
    }

    /// 所有连接都说成"不是重定向来的"。
    pub struct NoRedirect;

    impl OriginalDestination for NoRedirect {
        fn resolve(&self, _client: &tokio::net::TcpStream) -> std::io::Result<Option<Redirect>> {
            Ok(None)
        }
        fn prepare_upstream(&self, _upstream: &tokio::net::TcpSocket, _redirect: &Redirect) -> std::io::Result<()> {
            Ok(())
        }
    }

    pub struct NullSink;

    impl CaptureSink for NullSink {
        fn connection(&self, _conn: &skynet_proxy::ConnInfo, _mode: skynet_proxy::ConnMode) {}
        fn exchange(&self, _conn: &skynet_proxy::ConnInfo, _exchange: skynet_proxy::Exchange) {}
        fn bypassed(&self, _conn: &skynet_proxy::ConnInfo, _host: &str, _reason: skynet_proxy::BypassReason, _detail: &str) {}
    }

    pub struct Fakes {
        pub trust: Arc<FakeTrust>,
        pub protector: Arc<FakeProtector>,
    }

    /// 用替身拼出一套依赖。上游校验配置是一个空的信任库（测试里不会真的连出去）。
    pub fn deps(runtime: tokio::runtime::Handle) -> (TlsDeps, Fakes) {
        let trust = Arc::new(FakeTrust::default());
        let protector = Arc::new(FakeProtector::default());
        let deps = TlsDeps {
            trust: trust.clone(),
            protector: protector.clone(),
            origdst: Arc::new(NoRedirect),
            upstream: Arc::new(|| {
                let config = ClientConfig::builder_with_provider(skynet_proxy::tls_provider())
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(skynet_proxy::rustls::RootCertStore::empty())
                    .with_no_client_auth();
                Ok(Arc::new(config))
            }),
            runtime,
        };
        (deps, Fakes { trust, protector })
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
    }

    fn enabled() -> TlsSettings {
        TlsSettings {
            enabled: true,
            ..TlsSettings::default()
        }
    }

    #[test]
    fn full_lifecycle() {
        let runtime = runtime();
        let dir = tempfile::tempdir().unwrap();
        let (deps, fakes) = deps(runtime.handle().clone());
        let manager = TlsManager::new(dir.path(), deps, Arc::new(NullSink));

        // 一开始什么都没有。
        let status = manager.status(true, true);
        assert!(!status.active && !status.ca_generated && !status.ca_installed);
        assert_eq!(status.inactive_reason.as_deref(), Some("还没有生成根证书"));
        assert_eq!(manager.ensure(true, true, &enabled()), None);
        assert!(manager.export_ca().is_err());

        // 安装：生成并装入信任库。
        manager.install_ca().unwrap();
        let status = manager.status(false, true);
        assert!(status.ca_generated && status.ca_installed && !status.active);
        assert_eq!(status.inactive_reason.as_deref(), Some("解密没有开启"));
        let fingerprint = status.ca_fingerprint.clone().unwrap();
        assert_eq!(fakes.trust.installed.lock().len(), 1);
        assert!(manager.export_ca().unwrap().starts_with("-----BEGIN CERTIFICATE-----"));

        // 再装一次不会换证书。
        manager.install_ca().unwrap();
        assert_eq!(manager.status(false, true).ca_fingerprint.unwrap(), fingerprint);
        assert_eq!(fakes.trust.installed.lock().len(), 1);

        // 驱动没连上时不启动。
        assert_eq!(manager.ensure(true, false, &enabled()), None);
        assert_eq!(
            manager.status(true, false).inactive_reason.as_deref(),
            Some("驱动没有连接，无法把连接转给解密代理")
        );

        // 条件齐了：代理启动。
        let ports = manager.ensure(true, true, &enabled()).expect("应当启动");
        assert_ne!(ports.v4, 0);
        let status = manager.status(true, true);
        assert!(status.active);
        assert_eq!(status.proxy_port, Some(ports.v4));
        assert_eq!(status.inactive_reason, None);
        assert_eq!(manager.ensure(true, true, &enabled()), Some(ports), "重复调用不会重启代理");
        assert!(std::net::TcpStream::connect(("127.0.0.1", ports.v4)).is_ok());

        // 关掉设置：代理停止，端口不再接受连接。
        assert_eq!(manager.ensure(false, true, &TlsSettings::default()), None);
        assert!(!manager.status(false, true).active);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(std::net::TcpStream::connect(("127.0.0.1", ports.v4)).is_err());

        // 卸载：信任库清空，磁盘上的证书和私钥都删掉。
        manager.ensure(true, true, &enabled()).unwrap();
        manager.uninstall_ca().unwrap();
        let status = manager.status(true, true);
        assert!(!status.active && !status.ca_generated && !status.ca_installed);
        assert!(fakes.trust.installed.lock().is_empty());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "不应留下任何文件");

        // 卸载后重新安装得到的是一张新证书。
        manager.install_ca().unwrap();
        assert_ne!(manager.status(false, true).ca_fingerprint.unwrap(), fingerprint);
    }

    #[test]
    fn an_untrusted_ca_is_never_used() {
        let runtime = runtime();
        let dir = tempfile::tempdir().unwrap();
        let (deps, fakes) = deps(runtime.handle().clone());
        let manager = TlsManager::new(dir.path(), deps, Arc::new(NullSink));
        manager.install_ca().unwrap();
        manager.ensure(true, true, &enabled()).unwrap();

        // 有人在证书管理器里手动删掉了根证书。
        fakes.trust.installed.lock().clear();
        assert_eq!(manager.ensure(true, true, &enabled()), None, "不被信任时必须停止解密");
        let status = manager.status(true, true);
        assert!(!status.active && status.ca_generated && !status.ca_installed);
        assert_eq!(
            status.inactive_reason.as_deref(),
            Some("根证书不在系统的受信任根证书存储里")
        );
    }

    #[test]
    fn a_key_from_another_account_is_reported_and_can_be_cleaned_up() {
        let runtime = runtime();
        let dir = tempfile::tempdir().unwrap();
        let fingerprint;
        {
            let (deps, _fakes) = deps(runtime.handle().clone());
            let manager = TlsManager::new(dir.path(), deps, Arc::new(NullSink));
            manager.install_ca().unwrap();
            fingerprint = manager.status(false, true).ca_fingerprint.unwrap();
        }

        // 换一个"账户"重新打开：私钥解不开。
        let (deps, fakes) = deps(runtime.handle().clone());
        *fakes.protector.broken.lock() = true;
        let der = CaStore::new(dir.path()).certificate_der().unwrap().unwrap();
        fakes.trust.installed.lock().insert(der);
        let manager = TlsManager::new(dir.path(), deps, Arc::new(NullSink));

        let status = manager.status(true, true);
        assert!(status.ca_generated && status.ca_installed && !status.active);
        assert!(status.inactive_reason.unwrap().starts_with("根证书无法使用"));
        assert_eq!(manager.ensure(true, true, &enabled()), None);
        assert!(manager.install_ca().is_err(), "不能悄悄覆盖一张还在信任库里的证书");

        // 移除失败时什么都不删，可以重试。
        *fakes.trust.fail_uninstall.lock() = true;
        assert!(manager.uninstall_ca().is_err());
        assert!(manager.status(true, true).ca_generated);
        assert_eq!(fakes.trust.installed.lock().len(), 1);

        // 即使私钥解不开，也能把证书从信任库里清掉。
        *fakes.trust.fail_uninstall.lock() = false;
        manager.uninstall_ca().unwrap();
        assert!(fakes.trust.installed.lock().is_empty());
        *fakes.protector.broken.lock() = false;
        manager.install_ca().unwrap();
        assert_ne!(manager.status(false, true).ca_fingerprint.unwrap(), fingerprint);
    }

    #[test]
    fn auto_bypass_list_survives_restarts() {
        let runtime = runtime();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("auto-bypass.json"), br#"["pinned.example","other.example"]"#).unwrap();

        let (deps, _fakes) = deps(runtime.handle().clone());
        let manager = TlsManager::new(dir.path(), deps, Arc::new(NullSink));
        assert_eq!(manager.status(true, true).auto_bypassed, ["other.example", "pinned.example"]);

        // 代理启动后名单被带进去，停止后仍然保留。
        manager.install_ca().unwrap();
        manager.ensure(true, true, &enabled()).unwrap();
        assert_eq!(manager.status(true, true).auto_bypassed.len(), 2);
        manager.clear_auto_bypass(Some("Pinned.Example"));
        assert_eq!(manager.status(true, true).auto_bypassed, ["other.example"]);
        manager.stop();
        assert_eq!(manager.status(true, true).auto_bypassed, ["other.example"]);

        let saved: Vec<String> =
            serde_json::from_slice(&std::fs::read(dir.path().join("auto-bypass.json")).unwrap()).unwrap();
        assert_eq!(saved, ["other.example"]);

        manager.clear_auto_bypass(None);
        assert!(manager.status(true, true).auto_bypassed.is_empty());
    }
}
