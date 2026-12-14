//! 透明代理本体。
//!
//! 驱动把选中的出站 TCP 连接改道到这里。对每条连接：
//!
//! 1. 查出它原本要去哪里（[`OriginalDestination`]）；查不到说明不是驱动送来的，直接关掉
//! 2. 读客户端的第一段数据，看是不是 TLS ClientHello
//! 3. 不是 TLS → 原样转发，旁路解析明文
//! 4. 是 TLS 但在免解密名单里 → 原样转发密文，不解密也不记录
//! 5. 是 TLS 且要解密 → 先和真正的服务器握手并**完整校验它的证书**；通过之后才用本机
//!    根证书签一张同名的证书和客户端握手，然后在两段 TLS 之间逐字节转发明文，旁路解析
//!
//! 两个安全上的约束：
//! - 上游证书校验不过时，代理绝不替它"担保"：这条连接退回原样转发，让客户端自己面对
//!   真实的证书、自己决定信不信
//! - 两段 TLS 协商同一个 ALPN，转发的是原始字节，代理不改写任何应用层内容

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use parking_lot::{Mutex, RwLock};
use rustls::client::ResolvesClientCert;
use rustls::pki_types::ServerName;
use rustls::server::{ClientHello as RustlsClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::ca::CertAuthority;
use crate::capture::Exchange;
use crate::inspect::Inspector;
use crate::origdst::{OriginalDestination, Redirect};
use crate::sni::{parse_client_hello, ClientHello, HelloParse};

/// 同时处理的连接数上限。
const MAX_CONNECTIONS: usize = 8192;
/// ClientHello 的缓存上限。
const MAX_HELLO_BYTES: usize = 64 * 1024;
const RELAY_BUFFER: usize = 16 * 1024;
/// 客户端没给出明确理由就断开时，多长时间内再来一次才算"它不接受我们的证书"。
const REJECT_WINDOW: Duration = Duration::from_secs(300);
/// 这么短的时间内的多次断开只算一次：程序同时开着的几条连接在它退出（或第一次失败）时
/// 会一起断开，那不是"重试之后又失败"。
const REJECT_MIN_GAP: Duration = Duration::from_secs(1);
/// 握手完成后这么短的时间内一个字节没发就断开，才当作"校验完证书之后反悔了"。
/// 浏览器预先建好又没用上的连接要闲置很久才关，不在此列。
const QUICK_HANGUP: Duration = Duration::from_secs(5);
/// 一个进程用我们的证书和某个主机正常通信过之后，多长时间内它的断开都不算拒绝证书。
const ACCEPT_MEMORY: Duration = Duration::from_secs(600);
/// 上面两张表各自的条数上限。
const REJECT_TRACK_LIMIT: usize = 4096;

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// 每个正文最多保存的字节数。
    pub body_limit: usize,
    /// 连接真正的服务器的超时。
    pub connect_timeout: Duration,
    /// 每一段 TLS 握手的超时。
    pub handshake_timeout: Duration,
    /// 等客户端发第一段数据的时间。超过就认为是"服务器先开口"的协议，按明文转发。
    pub hello_timeout: Duration,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        ProxyConfig {
            body_limit: 1024 * 1024,
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(15),
            hello_timeout: Duration::from_secs(3),
        }
    }
}

/// 一条经过代理的连接。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnInfo {
    /// 客户端一侧的地址。端口就是发起连接的程序所用的本地端口，服务靠它把记录对应到流。
    pub client: SocketAddr,
    /// 原始目的地址。
    pub remote: SocketAddr,
    /// 发起连接的进程。
    pub pid: u32,
    /// TLS ClientHello 里的服务器名。
    pub server_name: Option<String>,
}

/// 代理是怎么处理一条连接的。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnMode {
    /// TLS 已解密，明文被记录。
    Decrypted,
    /// TLS 原样转发，没有解密。
    Tunneled,
    /// 本来就不是 TLS，明文被记录。
    Plain,
}

/// 一个主机被自动加入免解密名单的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassReason {
    /// 客户端不接受代理签发的证书（多半是证书固定）。
    ClientRejected,
    /// 和真正的服务器握手失败，或它的证书没有通过校验。
    UpstreamFailed,
    /// 服务器要求客户端证书（双向 TLS），代理手里没有。
    ClientCertRequested,
}

/// 代理的输出。实现必须很快返回（例如只是把东西放进队列），它在转发路径上被调用。
pub trait CaptureSink: Send + Sync + 'static {
    /// 一条连接的处理方式确定了。
    fn connection(&self, conn: &ConnInfo, mode: ConnMode);
    /// 捕获到一条记录。
    fn exchange(&self, conn: &ConnInfo, exchange: Exchange);
    /// `host` 被自动加入了免解密名单。
    fn bypassed(&self, conn: &ConnInfo, host: &str, reason: BypassReason, detail: &str);
}

/// 一组主机名模式：精确名字，或 `*.example.com` 这样的后缀通配。
#[derive(Debug, Default, Clone)]
pub struct HostSet {
    exact: BTreeSet<String>,
    /// 形如 `.example.com`。
    suffixes: Vec<String>,
}

impl HostSet {
    pub fn from_patterns<I, S>(patterns: I) -> HostSet
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = HostSet::default();
        for pattern in patterns {
            let pattern = pattern.as_ref().trim().trim_end_matches('.').to_ascii_lowercase();
            if pattern.is_empty() {
                continue;
            }
            match pattern.strip_prefix("*.") {
                Some(suffix) if !suffix.is_empty() => set.suffixes.push(format!(".{suffix}")),
                Some(_) => {}
                None => {
                    set.exact.insert(pattern);
                }
            }
        }
        set
    }

    /// `*.example.com` 匹配 `a.example.com` 和 `a.b.example.com`，不匹配 `example.com` 本身。
    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.exact.contains(&host)
            || self
                .suffixes
                .iter()
                .any(|suffix| host.len() > suffix.len() && host.ends_with(suffix.as_str()))
    }
}

struct Inner {
    ca: Arc<CertAuthority>,
    upstream_tls: Arc<ClientConfig>,
    origdst: Arc<dyn OriginalDestination>,
    sink: Arc<dyn CaptureSink>,
    config: ProxyConfig,
    body_limit: AtomicUsize,
    user_bypass: RwLock<HostSet>,
    auto_bypass: RwLock<BTreeSet<String>>,
    /// 客户端不明不白地断开过一次的主机，以及发生的时间。
    client_aborts: Mutex<HashMap<String, tokio::time::Instant>>,
    /// 用我们签的证书正常通信过的（进程，主机），以及最近一次的时间。
    client_accepts: Mutex<HashMap<(u32, String), tokio::time::Instant>>,
    /// 代理自己监听的地址，用来识别"连回自己"的环路。
    listening: Mutex<Vec<SocketAddr>>,
    permits: Arc<Semaphore>,
}

#[derive(Clone)]
pub struct Proxy {
    inner: Arc<Inner>,
}

/// 用操作系统的证书校验（Windows 上是 CryptoAPI：系统信任库、吊销检查、企业策略）
/// 来校验上游服务器。
pub fn platform_upstream_config() -> Result<Arc<ClientConfig>> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = crate::tls_provider();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("TLS 协议版本配置失败")?
        .with_platform_verifier()
        .context("初始化系统证书校验失败")?
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

impl Proxy {
    /// `upstream_tls` 决定怎样校验真正的服务器，正式使用时传 [`platform_upstream_config`] 的结果。
    pub fn new(
        ca: Arc<CertAuthority>,
        upstream_tls: Arc<ClientConfig>,
        origdst: Arc<dyn OriginalDestination>,
        sink: Arc<dyn CaptureSink>,
        config: ProxyConfig,
    ) -> Proxy {
        Proxy {
            inner: Arc::new(Inner {
                ca,
                upstream_tls,
                origdst,
                sink,
                body_limit: AtomicUsize::new(config.body_limit),
                config,
                user_bypass: RwLock::new(HostSet::default()),
                auto_bypass: RwLock::new(BTreeSet::new()),
                client_aborts: Mutex::new(HashMap::new()),
                client_accepts: Mutex::new(HashMap::new()),
                listening: Mutex::new(Vec::new()),
                permits: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            }),
        }
    }

    /// 在 `address` 上监听。返回实际监听的地址和接受连接的任务；中止这个任务就停止监听
    /// （已经建立的连接会继续转发到自然结束）。
    pub async fn listen(&self, address: SocketAddr) -> io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind(address).await?;
        let local = listener.local_addr()?;
        self.inner.listening.lock().push(local);
        // 吊销列表就从代理自己的端口上取（见 `serve_local_request`）。只用 IPv4 回环地址：
        // 它在任何机器上都通，而叶子证书里只需要一个地址。
        if local.is_ipv4() && local.ip().is_loopback() {
            self.inner
                .ca
                .set_crl_url(Some(format!("http://{local}{}", crate::ca::CRL_PATH)));
        }

        let inner = self.inner.clone();
        let task = tokio::spawn(async move {
            loop {
                let permit = match inner.permits.clone().acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => return,
                };
                match listener.accept().await {
                    Ok((stream, peer)) => {
                        let inner = inner.clone();
                        tokio::spawn(async move {
                            if let Err(error) = handle(inner, stream, peer).await {
                                tracing::debug!(%peer, error = format!("{error:#}"), "代理连接结束");
                            }
                            drop(permit);
                        });
                    }
                    Err(error) => {
                        tracing::warn!(%error, "接受连接失败");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        Ok((local, task))
    }

    /// 用户指定的免解密名单。
    pub fn set_user_bypass<I, S>(&self, patterns: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        *self.inner.user_bypass.write() = HostSet::from_patterns(patterns);
    }

    pub fn set_body_limit(&self, limit: usize) {
        self.inner.body_limit.store(limit, Ordering::Relaxed);
    }

    /// 自动免解密名单的当前内容。
    pub fn auto_bypassed(&self) -> Vec<String> {
        self.inner.auto_bypass.read().iter().cloned().collect()
    }

    /// 恢复之前保存的自动免解密名单。
    pub fn restore_auto_bypass<I, S>(&self, hosts: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = self.inner.auto_bypass.write();
        for host in hosts {
            set.insert(host.as_ref().to_ascii_lowercase());
        }
    }

    /// 从自动免解密名单里移除一个主机；`None` 表示清空。
    pub fn clear_auto_bypass(&self, host: Option<&str>) {
        let mut set = self.inner.auto_bypass.write();
        match host {
            Some(host) => {
                set.remove(&host.to_ascii_lowercase());
            }
            None => set.clear(),
        }
    }
}

impl Inner {
    fn is_bypassed(&self, host: &str) -> bool {
        self.auto_bypass.read().contains(host) || self.user_bypass.read().matches(host)
    }

    /// 客户端在和代理握手时失败了。返回 true 表示应当认定"这个程序不接受我们的证书"。
    ///
    /// 客户端明说了是证书的问题（发了证书类的告警）就立刻认定；只是断开连接的，
    /// 按 [`Inner::client_hung_up`] 的规则处理。
    fn client_handshake_failed(&self, pid: u32, host: &str, error: &io::Error) -> bool {
        use rustls::AlertDescription as Alert;
        let explicit = matches!(
            error.get_ref().and_then(|source| source.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::AlertReceived(
                Alert::BadCertificate
                    | Alert::UnsupportedCertificate
                    | Alert::CertificateRevoked
                    | Alert::CertificateExpired
                    | Alert::CertificateUnknown
                    | Alert::UnknownCA
                    | Alert::AccessDenied
            ))
        );
        if explicit {
            self.client_aborts.lock().remove(host);
            return true;
        }
        self.client_hung_up(pid, host)
    }

    /// 客户端没说理由就断开了：握手到一半，或者握手刚完成、一个字节都没发。
    /// 返回 true 表示应当认定"这个程序不接受我们的证书"。
    ///
    /// 做了证书固定的程序有两种表现：发证书类的告警，或者干脆断开（Schannel 上自己校验
    /// 证书的程序是握手完成之后才断开的）。但断开不一定是因为证书：浏览器会丢弃预先建立的
    /// 连接，程序也可能恰好在这时退出。所以：
    /// - 这个进程刚用我们的证书和这个主机正常通信过，它的断开就不算数
    /// - 否则要对同一个主机先后发生两次（间隔一秒以上、五分钟以内）才认定——
    ///   做了证书固定的程序都会重试，等得起
    fn client_hung_up(&self, pid: u32, host: &str) -> bool {
        let now = tokio::time::Instant::now();
        {
            let mut accepts = self.client_accepts.lock();
            let key = (pid, host.to_owned());
            match accepts.get(&key) {
                Some(&at) if now.duration_since(at) <= ACCEPT_MEMORY => return false,
                Some(_) => {
                    accepts.remove(&key);
                }
                None => {}
            }
        }
        let mut aborts = self.client_aborts.lock();
        match aborts.remove(host) {
            Some(previous) if now.duration_since(previous) < REJECT_MIN_GAP => {
                aborts.insert(host.to_owned(), previous);
                false
            }
            Some(previous) if now.duration_since(previous) <= REJECT_WINDOW => true,
            _ => {
                if aborts.len() >= REJECT_TRACK_LIMIT {
                    aborts.clear();
                }
                aborts.insert(host.to_owned(), now);
                false
            }
        }
    }

    /// 客户端在解密的连接上发来了数据：它接受我们的证书。
    fn client_accepted(&self, pid: u32, host: &str) {
        self.client_aborts.lock().remove(host);
        let mut accepts = self.client_accepts.lock();
        if accepts.len() >= REJECT_TRACK_LIMIT {
            let now = tokio::time::Instant::now();
            accepts.retain(|_, at| now.duration_since(*at) <= ACCEPT_MEMORY);
            if accepts.len() >= REJECT_TRACK_LIMIT {
                accepts.clear();
            }
        }
        accepts.insert((pid, host.to_owned()), tokio::time::Instant::now());
    }

    fn add_auto_bypass(&self, conn: &ConnInfo, host: &str, reason: BypassReason, detail: &str) {
        let added = self.auto_bypass.write().insert(host.to_owned());
        if added {
            tracing::info!(host, ?reason, detail, "加入自动免解密名单");
            self.sink.bypassed(conn, host, reason, detail);
        }
    }

    async fn connect_upstream(&self, redirect: &Redirect) -> Result<TcpStream> {
        let socket = if redirect.remote.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .context("创建出站套接字失败")?;
        if let Err(error) = self.origdst.prepare_upstream(&socket, redirect) {
            // 少了这层关联，代理进程的出站连接仍然会被驱动按进程号放过，所以只记一笔。
            tracing::debug!(%error, "设置重定向记录失败");
        }
        let stream = tokio::time::timeout(self.config.connect_timeout, socket.connect(redirect.remote))
            .await
            .map_err(|_| anyhow::anyhow!("连接 {} 超时", redirect.remote))?
            .with_context(|| format!("连接 {} 失败", redirect.remote))?;
        let _ = stream.set_nodelay(true);
        enable_keepalive(&stream);
        Ok(stream)
    }
}

/// 客户端开头那段数据是什么。
enum Opening {
    Tls(ClientHello),
    /// 不是 TLS：客户端发的不是 ClientHello、服务器先开了口、或者客户端迟迟不发。
    NotTls,
}

/// 读客户端开头的数据，直到能判断它是不是 TLS ClientHello。读到的字节都留在 `head` 里。
///
/// 同时盯着服务器那边：TLS 里服务器绝不会在收到 ClientHello 之前发数据，所以只要服务器
/// 先开口（SMTP、FTP、SSH 这类协议的欢迎语），就立刻按"不是 TLS"处理，不用等到超时。
async fn read_opening(
    client: &mut TcpStream,
    upstream: &TcpStream,
    head: &mut Vec<u8>,
    wait: Duration,
) -> io::Result<Opening> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut buffer = [0u8; 4096];
    let mut probe = [0u8; 1];
    loop {
        match parse_client_hello(head) {
            HelloParse::Hello(hello) => return Ok(Opening::Tls(hello)),
            HelloParse::NotTls => return Ok(Opening::NotTls),
            HelloParse::Incomplete if head.len() > MAX_HELLO_BYTES => return Ok(Opening::NotTls),
            HelloParse::Incomplete => {}
        }
        tokio::select! {
            biased;
            read = client.read(&mut buffer) => match read? {
                // 客户端只关了发送方向：照常转发，让服务器看到同样的事情。
                0 => return Ok(Opening::NotTls),
                count => head.extend_from_slice(&buffer[..count]),
            },
            // 有数据、对端关闭、出错，都交给后面的转发去处理。
            _ = upstream.peek(&mut probe) => return Ok(Opening::NotTls),
            // 等不到完整的 ClientHello：原样转发已经收到的部分。
            _ = tokio::time::sleep_until(deadline) => return Ok(Opening::NotTls),
        }
    }
}

/// 记下服务器有没有向我们要客户端证书。代理手里没有程序的客户端证书，这种连接解密不了。
#[derive(Debug, Default)]
struct ClientCertProbe {
    requested: AtomicBool,
}

impl ResolvesClientCert for ClientCertProbe {
    fn resolve(&self, _issuers: &[&[u8]], _schemes: &[rustls::SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.requested.store(true, Ordering::Relaxed);
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// 打开 TCP keepalive，这样对端悄悄消失的连接最终会被系统发现并关闭，不会永远占着名额。
fn enable_keepalive(stream: &TcpStream) {
    let _ = socket2::SockRef::from(stream).set_keepalive(true);
}

async fn handle(inner: Arc<Inner>, mut client: TcpStream, peer: SocketAddr) -> Result<()> {
    let Some(redirect) = inner.origdst.resolve(&client).context("查询原始目的地址失败")? else {
        // 不是驱动重定向来的连接。代理不是开放代理，不替任何人转发；
        // 唯一提供的东西是吊销列表。
        return serve_local_request(&inner, client, peer).await;
    };
    if inner.listening.lock().contains(&redirect.remote) {
        tracing::warn!(%peer, "原始目的地址是代理自己，丢弃以免形成环路");
        return Ok(());
    }
    let _ = client.set_nodelay(true);
    enable_keepalive(&client);

    let mut conn = ConnInfo {
        client: peer,
        remote: redirect.remote,
        pid: redirect.pid,
        server_name: None,
    };

    // 先连上真正的服务器。连不上就关掉客户端这边，程序看到的是连接被断开。
    let upstream_tcp = inner.connect_upstream(&redirect).await?;

    let mut head = Vec::with_capacity(2048);
    let hello = match read_opening(&mut client, &upstream_tcp, &mut head, inner.config.hello_timeout).await? {
        Opening::NotTls => {
            inner.sink.connection(&conn, ConnMode::Plain);
            let inspector = Inspector::new(None, inner.body_limit.load(Ordering::Relaxed));
            return relay(&inner, &conn, client, upstream_tcp, head, Some(inspector)).await;
        }
        Opening::Tls(hello) => hello,
    };
    conn.server_name = hello.server_name.clone();

    // 免解密名单按主机名匹配；没有 SNI 的连接用 IP 当名字。
    let host = CertAuthority::leaf_name(hello.server_name.as_deref(), redirect.remote.ip());
    if inner.is_bypassed(&host) {
        return tunnel(&inner, &conn, client, Some(upstream_tcp), &redirect, head).await;
    }
    let server_name = match &hello.server_name {
        Some(name) => ServerName::try_from(name.clone()).ok(),
        None => Some(ServerName::IpAddress(redirect.remote.ip().into())),
    };
    let Some(server_name) = server_name else {
        return tunnel(&inner, &conn, client, Some(upstream_tcp), &redirect, head).await;
    };

    // 先和真正的服务器握手，证书按正常规则完整校验。
    let cert_probe = Arc::new(ClientCertProbe::default());
    let mut upstream_config = (*inner.upstream_tls).clone();
    upstream_config.alpn_protocols = hello.alpn.clone();
    upstream_config.client_auth_cert_resolver = cert_probe.clone();
    let connector = TlsConnector::from(Arc::new(upstream_config));
    let handshake = tokio::time::timeout(
        inner.config.handshake_timeout,
        connector.connect(server_name, upstream_tcp),
    )
    .await
    .map_err(|_| anyhow::anyhow!("和 {host} 的 TLS 握手超时"))?;

    let wants_client_cert = cert_probe.requested.load(Ordering::Relaxed);
    let upstream = match handshake {
        Ok(stream) if !wants_client_cert => stream,
        Ok(_) => {
            // 握手虽然成了，但服务器要的客户端证书只有程序自己有。让它直接和服务器谈。
            inner.add_auto_bypass(&conn, &host, BypassReason::ClientCertRequested, "服务器要求客户端证书");
            return tunnel(&inner, &conn, client, None, &redirect, head).await;
        }
        Err(error) => {
            // 这一条连接无论如何都退回原样转发：代理不替一张没通过校验的证书担保，
            // 由程序自己面对真实的服务器。
            // 只有 TLS 层面的失败（证书无效、协议谈不拢）才记进名单；单纯的网络错误多半是
            // 暂时的，下次还可以再试。
            let tls_level = error
                .get_ref()
                .is_some_and(|source| source.downcast_ref::<rustls::Error>().is_some());
            if wants_client_cert {
                inner.add_auto_bypass(&conn, &host, BypassReason::ClientCertRequested, &error.to_string());
            } else if tls_level {
                inner.add_auto_bypass(&conn, &host, BypassReason::UpstreamFailed, &error.to_string());
            }
            return tunnel(&inner, &conn, client, None, &redirect, head).await;
        }
    };
    let alpn = upstream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);

    // 再用本机根证书签的同名证书和客户端握手，ALPN 跟上游保持一致。
    let leaf = inner.ca.leaf_for(&host)?;
    let mut server_config = ServerConfig::builder_with_provider(crate::tls_provider())
        .with_safe_default_protocol_versions()
        .context("TLS 协议版本配置失败")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCert(leaf)));
    server_config.alpn_protocols = alpn.iter().cloned().collect();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let handshake = tokio::time::timeout(
        inner.config.handshake_timeout,
        acceptor.accept(Prefixed::new(head, client)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("客户端和代理的 TLS 握手超时（{host}）"))?;
    let client = match handshake {
        Ok(stream) => stream,
        Err(error) => {
            // 客户端不接受我们的证书（发了告警，或者干脆断开——做了证书固定的程序两种都有）。
            // 这条连接已经救不回来；认定之后，程序重试时这个主机就不再解密。
            // 这是个推断，所以名单可以在界面上清除。
            if inner.client_handshake_failed(conn.pid, &host, &error) {
                inner.add_auto_bypass(&conn, &host, BypassReason::ClientRejected, &error.to_string());
            } else {
                tracing::debug!(host, %error, "客户端中断了握手，再发生一次就不再解密这个主机");
            }
            return Ok(());
        }
    };
    let established = tokio::time::Instant::now();

    inner.sink.connection(&conn, ConnMode::Decrypted);
    let inspector = Inspector::new(alpn.as_deref(), inner.body_limit.load(Ordering::Relaxed));
    let activity = Activity::default();
    let on_client_data = || inner.client_accepted(conn.pid, &host);
    let result = relay_watched(
        &inner,
        &conn,
        client,
        upstream,
        Vec::new(),
        Some(inspector),
        Some((&activity, &on_client_data)),
    )
    .await;

    // 握手完成后立刻断开、双方一个字节都没发：多半是程序自己校验证书之后反悔了。
    if !activity.client.load(Ordering::Relaxed)
        && !activity.server.load(Ordering::Relaxed)
        && established.elapsed() <= QUICK_HANGUP
        && inner.client_hung_up(conn.pid, &host)
    {
        inner.add_auto_bypass(
            &conn,
            &host,
            BypassReason::ClientRejected,
            "握手完成后立刻断开，没有发送任何数据",
        );
    }
    result
}

/// 一条解密的连接上，两边各自有没有发过应用数据。
#[derive(Default)]
struct Activity {
    client: AtomicBool,
    server: AtomicBool,
}

/// 处理一条不是重定向来的连接：本机程序来取吊销列表就给它，其余一概关掉。
///
/// 叶子证书的"CRL 分发点"指向 `http://127.0.0.1:<代理端口>/skynet-root.crl`，
/// Windows 的证书校验（CryptoAPI）会在发起连接的那个程序里用 HTTP 来取。
async fn serve_local_request(inner: &Arc<Inner>, mut client: TcpStream, peer: SocketAddr) -> Result<()> {
    if !peer.ip().is_loopback() {
        tracing::debug!(%peer, "拒绝了一条不是重定向来的连接");
        return Ok(());
    }

    // 只认一种请求，读够请求行就行。
    let mut request = Vec::with_capacity(512);
    let mut buffer = [0u8; 512];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !request.contains(&b'\n') && request.len() < 2048 {
        match tokio::time::timeout_at(deadline, client.read(&mut buffer)).await {
            Ok(Ok(count)) if count > 0 => request.extend_from_slice(&buffer[..count]),
            _ => break,
        }
    }
    let line = request.split(|&byte| byte == b'\r' || byte == b'\n').next().unwrap_or(&[]);
    let mut parts = line.split(|&byte| byte == b' ');
    let method = parts.next().unwrap_or(&[]);
    let path = parts.next().unwrap_or(&[]);
    let head_only = method == b"HEAD";
    if !(method == b"GET" || head_only) || path != crate::ca::CRL_PATH.as_bytes() {
        // 什么都不回：不给扫描本机端口的程序任何可以识别的特征。
        tracing::debug!(%peer, "拒绝了一条不是重定向来的连接");
        return Ok(());
    }

    let crl = inner.ca.crl_der()?;
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\n\
         Cache-Control: max-age=3600\r\nConnection: close\r\n\r\n",
        crl.len()
    )
    .into_bytes();
    if !head_only {
        response.extend_from_slice(&crl);
    }
    client.write_all(&response).await.context("发送吊销列表失败")?;
    let _ = client.shutdown().await;
    Ok(())
}

/// 不解密：把已经读到的 ClientHello 补发给服务器，之后原样转发密文。
///
/// `upstream` 是一条还没用过的到服务器的连接；没有（之前那条已经用来握手了）就新开一条。
async fn tunnel(
    inner: &Arc<Inner>,
    conn: &ConnInfo,
    client: TcpStream,
    upstream: Option<TcpStream>,
    redirect: &Redirect,
    head: Vec<u8>,
) -> Result<()> {
    let upstream = match upstream {
        Some(upstream) => upstream,
        None => inner.connect_upstream(redirect).await?,
    };
    inner.sink.connection(conn, ConnMode::Tunneled);
    relay(inner, conn, client, upstream, head, None).await
}

// TLS 写入可以只进入缓冲区。继续等下一次读取前，必须把本批交给传输层。
async fn relay_write<W: AsyncWrite + Unpin>(out: &mut W, data: &[u8]) -> std::io::Result<()> {
    out.write_all(data).await?;
    out.flush().await
}

/// 在客户端和服务器之间双向转发，直到两边都结束。
///
/// `head` 是已经从客户端读出来、还没转发的数据。有 `inspector` 时，转发的同时把数据抄给它。
async fn relay<C, U>(
    inner: &Arc<Inner>,
    conn: &ConnInfo,
    client: C,
    upstream: U,
    head: Vec<u8>,
    inspector: Option<Inspector>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    relay_watched(inner, conn, client, upstream, head, inspector, None).await
}

/// [`relay`]，外加记下两边有没有发过数据；客户端第一次发数据时调用一次回调。
async fn relay_watched<C, U>(
    inner: &Arc<Inner>,
    conn: &ConnInfo,
    client: C,
    upstream: U,
    head: Vec<u8>,
    inspector: Option<Inspector>,
    watch: Option<(&Activity, &(dyn Fn() + Sync))>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let inspector = Mutex::new(inspector);

    let observe = |from_client: bool, data: &[u8]| {
        if let Some((activity, on_client_data)) = watch {
            if from_client {
                if !activity.client.swap(true, Ordering::Relaxed) {
                    on_client_data();
                }
            } else {
                activity.server.store(true, Ordering::Relaxed);
            }
        }
        let mut guard = inspector.lock();
        let Some(inspector) = guard.as_mut() else {
            return;
        };
        let now = now_ms();
        if from_client {
            inspector.client_data(data, now);
        } else {
            inspector.server_data(data, now);
        }
        for exchange in inspector.take() {
            inner.sink.exchange(conn, exchange);
        }
    };

    let to_upstream = async {
        if !head.is_empty() {
            observe(true, &head);
            relay_write(&mut upstream_write, &head).await?;
        }
        let mut buffer = vec![0u8; RELAY_BUFFER];
        loop {
            let count = client_read.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            observe(true, &buffer[..count]);
            relay_write(&mut upstream_write, &buffer[..count]).await?;
        }
        // 客户端不再发送：把"发送结束"传给服务器，另一个方向继续。
        upstream_write.shutdown().await
    };

    let to_client = async {
        let mut buffer = vec![0u8; RELAY_BUFFER];
        loop {
            let count = upstream_read.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            observe(false, &buffer[..count]);
            relay_write(&mut client_write, &buffer[..count]).await?;
        }
        client_write.shutdown().await
    };

    // 任何一个方向出错（连接被重置、对端没发 close_notify 就断开）就整体结束。
    let result = tokio::try_join!(to_upstream, to_client);

    if let Some(inspector) = inspector.into_inner() {
        for exchange in inspector.finish(now_ms()) {
            inner.sink.exchange(conn, exchange);
        }
    }
    result.map(|_| ()).context("转发中断")
}

/// 握手时固定返回一张证书。
#[derive(Debug)]
struct FixedCert(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCert {
    fn resolve(&self, _hello: RustlsClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// 一个流，读的时候先吐出预先读到的数据。
struct Prefixed<S> {
    prefix: Vec<u8>,
    position: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Prefixed<S> {
        Prefixed {
            prefix,
            position: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.position < this.prefix.len() {
            let take = (this.prefix.len() - this.position).min(buf.remaining());
            buf.put_slice(&this.prefix[this.position..this.position + take]);
            this.position += take;
            if this.position == this.prefix.len() {
                this.prefix = Vec::new();
                this.position = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn relay_flushes_the_tail_without_waiting_for_eof() {
        let mut out = tokio::io::BufWriter::new(Vec::<u8>::new());
        relay_write(&mut out, &[1; 205]).await.unwrap();
        assert_eq!(out.get_ref().len(), 205);
    }

    #[test]
    fn host_patterns() {
        let set = HostSet::from_patterns(["Example.com", "*.internal.corp", " *.Bank.example. ", "", "*."]);
        assert!(set.matches("example.com"));
        assert!(set.matches("EXAMPLE.COM."));
        assert!(!set.matches("www.example.com"), "精确名字不匹配子域名");
        assert!(set.matches("a.internal.corp"));
        assert!(set.matches("a.b.internal.corp"));
        assert!(!set.matches("internal.corp"), "通配不匹配域名本身");
        assert!(!set.matches("evilinternal.corp"), "必须以点分隔");
        assert!(set.matches("login.bank.example"));
        assert!(!set.matches("other.org"));
        assert!(!HostSet::default().matches("anything"));
    }
}
