//! 代理的端到端测试：真实的 TCP 和 TLS，全部在回环地址上。
//!
//! "真正的服务器"的证书由测试里临时生成的 CA 签发，代理被配置成只信任它；
//! 原始目的地址由测试替身给出。**这些测试不碰系统证书库。**

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use skynet_proxy::{
    BypassReason, CaptureSink, CertAuthority, ConnInfo, ConnMode, Exchange, OriginalDestination, Proxy,
    ProxyConfig, Redirect,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HOST: &str = "upstream.test";
const PID: u32 = 4242;
const RECORDS: &[u8] = &[1, 2, 3];

// ---------------------------------------------------------------- 测试替身

/// 原始目的地址的替身：所有连接都说成是去 `target` 的。
#[derive(Default)]
struct FixedTarget {
    target: Mutex<Option<SocketAddr>>,
    prepared: AtomicUsize,
}

impl OriginalDestination for FixedTarget {
    fn resolve(&self, _client: &TcpStream) -> io::Result<Option<Redirect>> {
        Ok(self.target.lock().map(|remote| Redirect {
            remote,
            pid: PID,
            records: RECORDS.to_vec(),
        }))
    }

    fn prepare_upstream(&self, _upstream: &TcpSocket, redirect: &Redirect) -> io::Result<()> {
        assert_eq!(redirect.records, RECORDS, "重定向记录应当原样传给出站套接字");
        self.prepared.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[derive(Debug, Clone)]
enum Event {
    Connection(ConnMode),
    Exchange(ConnInfo, Exchange),
    Bypassed(String, BypassReason),
}

#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<Event>>,
}

impl CaptureSink for Recorder {
    fn connection(&self, _conn: &ConnInfo, mode: ConnMode) {
        self.events.lock().push(Event::Connection(mode));
    }
    fn exchange(&self, conn: &ConnInfo, exchange: Exchange) {
        self.events.lock().push(Event::Exchange(conn.clone(), exchange));
    }
    fn bypassed(&self, _conn: &ConnInfo, host: &str, reason: BypassReason, _detail: &str) {
        self.events.lock().push(Event::Bypassed(host.to_owned(), reason));
    }
}

impl Recorder {
    async fn wait<T>(&self, what: &str, pick: impl Fn(&[Event]) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(found) = pick(&self.events.lock()) {
                return found;
            }
            assert!(
                Instant::now() < deadline,
                "等待超时：{what}；已有事件 {:#?}",
                self.events.lock()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn wait_exchange(&self) -> (ConnInfo, Exchange) {
        self.wait("捕获到一条记录", |events| {
            events.iter().find_map(|event| match event {
                Event::Exchange(conn, exchange) => Some((conn.clone(), exchange.clone())),
                _ => None,
            })
        })
        .await
    }

    async fn wait_bypass(&self) -> (String, BypassReason) {
        self.wait("主机被加入免解密名单", |events| {
            events.iter().find_map(|event| match event {
                Event::Bypassed(host, reason) => Some((host.clone(), *reason)),
                _ => None,
            })
        })
        .await
    }

    fn modes(&self) -> Vec<ConnMode> {
        self.events
            .lock()
            .iter()
            .filter_map(|event| match event {
                Event::Connection(mode) => Some(*mode),
                _ => None,
            })
            .collect()
    }

    fn exchanges(&self) -> usize {
        self.events
            .lock()
            .iter()
            .filter(|event| matches!(event, Event::Exchange(..)))
            .count()
    }

    fn is_empty(&self) -> bool {
        self.events.lock().is_empty()
    }
}

// ---------------------------------------------------------------- TLS 配置

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn roots_of(authority: &CertAuthority) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(authority.certificate_der().to_vec()))
        .unwrap();
    Arc::new(roots)
}

/// 只信任 `authority` 的客户端配置。
fn client_config(authority: &CertAuthority, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(skynet_proxy::tls_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots_of(authority))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

/// 证书由 `authority` 签发的服务器配置。
fn server_config(authority: &CertAuthority, alpn: &[&[u8]], request_client_cert: bool) -> Arc<ServerConfig> {
    let builder = ServerConfig::builder_with_provider(skynet_proxy::tls_provider())
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = if request_client_cert {
        let verifier =
            WebPkiClientVerifier::builder_with_provider(roots_of(authority), skynet_proxy::tls_provider())
                .allow_unauthenticated()
                .build()
                .unwrap();
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder.with_cert_resolver(Arc::new(Fixed(authority.leaf_for(HOST).unwrap())));
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

// ---------------------------------------------------------------- "真正的服务器"

#[derive(Clone)]
enum Behavior {
    /// 一个最小的 HTTP/1.1 服务器。
    Http,
    /// 收满 `expect` 字节后回一段固定内容，然后等对方关闭。
    Canned { expect: usize, reply: Vec<u8> },
    /// 一连上就先发欢迎语，收到一行后道别并关闭。
    Banner,
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, behavior: Behavior) {
    match behavior {
        Behavior::Http => serve_http(stream).await,
        Behavior::Canned { expect, reply } => {
            let mut received = vec![0u8; expect];
            if stream.read_exact(&mut received).await.is_err() {
                return;
            }
            let _ = stream.write_all(&reply).await;
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
        }
        Behavior::Banner => {
            let _ = stream.write_all(b"220 ready\r\n").await;
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            while !line.ends_with(b"\r\n") {
                match stream.read(&mut byte).await {
                    Ok(1) => line.push(byte[0]),
                    _ => return,
                }
            }
            let _ = stream.write_all(b"221 bye\r\n").await;
            let _ = stream.shutdown().await;
        }
    }
}

async fn serve_http<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let mut buffer = Vec::new();
    loop {
        let head_end = loop {
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
            let mut chunk = [0u8; 2048];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            }
        };
        let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
        buffer.drain(..head_end);
        let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
        let body = format!("hello from upstream: {path}");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
        if head.to_ascii_lowercase().contains("connection: close") {
            let _ = stream.shutdown().await;
            return;
        }
    }
}

/// 启动一个服务器。`tls` 为 `None` 时是明文。
async fn upstream(tls: Option<Arc<ServerConfig>>, behavior: Behavior) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let tls = tls.clone();
            let behavior = behavior.clone();
            tokio::spawn(async move {
                match tls {
                    Some(config) => {
                        if let Ok(stream) = TlsAcceptor::from(config).accept(stream).await {
                            serve(stream, behavior).await;
                        }
                    }
                    None => serve(stream, behavior).await,
                }
            });
        }
    });
    address
}

// ---------------------------------------------------------------- 测试环境

struct Harness {
    proxy: Proxy,
    address: SocketAddr,
    /// 代理用来签发证书的根。
    mitm: Arc<CertAuthority>,
    /// 给"真正的服务器"签证书的 CA，代理只信任它。
    upstream_ca: Arc<CertAuthority>,
    target: Arc<FixedTarget>,
    recorder: Arc<Recorder>,
}

impl Harness {
    async fn start(config: ProxyConfig) -> Harness {
        let mitm = Arc::new(CertAuthority::generate("Skynet Test MITM Root").unwrap().0);
        let upstream_ca = Arc::new(CertAuthority::generate("Upstream Test CA").unwrap().0);
        let target = Arc::new(FixedTarget::default());
        let recorder = Arc::new(Recorder::default());
        let proxy = Proxy::new(
            mitm.clone(),
            client_config(&upstream_ca, &[]),
            target.clone(),
            recorder.clone(),
            config,
        );
        let (address, _task) = proxy.listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
        Harness {
            proxy,
            address,
            mitm,
            upstream_ca,
            target,
            recorder,
        }
    }

    fn redirect_to(&self, address: SocketAddr) {
        *self.target.target.lock() = Some(address);
    }
}

struct Reply {
    text: String,
    alpn: Option<Vec<u8>>,
    local: SocketAddr,
}

/// 通过代理发一个 HTTPS 请求。`trust` 是客户端唯一信任的 CA。
async fn https_get(proxy: SocketAddr, trust: &CertAuthority, alpn: &[&[u8]], path: &str) -> io::Result<Reply> {
    let tcp = TcpStream::connect(proxy).await?;
    let local = tcp.local_addr()?;
    let connector = TlsConnector::from(client_config(trust, alpn));
    let mut tls = connector
        .connect(ServerName::try_from(HOST).unwrap(), tcp)
        .await?;
    let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer secret-token\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await?;
    Ok(Reply {
        text: String::from_utf8_lossy(&response).into_owned(),
        alpn,
        local,
    })
}

async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), future)
        .await
        .expect("测试步骤超时")
}

fn body_text(body: &Option<skynet_proxy::Body>) -> String {
    String::from_utf8(body.as_ref().expect("应当有正文").data.clone()).unwrap()
}

// ---------------------------------------------------------------- 测试

#[tokio::test]
async fn https_is_decrypted_and_recorded() {
    let harness = Harness::start(ProxyConfig::default()).await;
    // 服务器只会 HTTP/1.1；客户端还愿意用 h2。
    let server = upstream(
        Some(server_config(&harness.upstream_ca, &[b"http/1.1"], false)),
        Behavior::Http,
    )
    .await;
    harness.redirect_to(server);

    // 客户端只信任代理的根证书：握手能成，说明它拿到的是代理签发的证书。
    let reply = within(https_get(harness.address, &harness.mitm, &[b"h2", b"http/1.1"], "/hello?x=1"))
        .await
        .unwrap();
    assert!(reply.text.starts_with("HTTP/1.1 200 OK\r\n"), "{}", reply.text);
    assert!(reply.text.ends_with("hello from upstream: /hello?x=1"), "{}", reply.text);
    assert_eq!(
        reply.alpn.as_deref(),
        Some(&b"http/1.1"[..]),
        "客户端一侧的 ALPN 必须和服务器实际选的一致"
    );

    let (conn, exchange) = harness.recorder.wait_exchange().await;
    assert_eq!(
        conn,
        ConnInfo {
            client: reply.local,
            remote: server,
            pid: PID,
            server_name: Some(HOST.to_owned()),
        }
    );
    assert_eq!(exchange.protocol, "http/1.1");
    assert_eq!(exchange.method, "GET");
    assert_eq!(exchange.host, HOST);
    assert_eq!(exchange.path, "/hello?x=1");
    assert_eq!(exchange.status, 200);
    assert_eq!(body_text(&exchange.response_body), "hello from upstream: /hello?x=1");
    // 代理交出的是原始内容；脱敏是存储层的事。
    assert!(exchange
        .request_headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("authorization") && value == "Bearer secret-token"));

    assert_eq!(harness.recorder.modes(), [ConnMode::Decrypted]);
    assert!(harness.target.prepared.load(Ordering::Relaxed) >= 1);
    assert!(harness.proxy.auto_bypassed().is_empty());
}

#[tokio::test]
async fn http2_is_relayed_verbatim_and_parsed() {
    use fluke_hpack::Encoder;

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        out.push(kind);
        out.push(flags);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }
    fn encode(fields: &[(&str, &str)]) -> Vec<u8> {
        Encoder::new().encode(fields.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes())))
    }
    const DATA: u8 = 0;
    const HEADERS: u8 = 1;
    const SETTINGS: u8 = 4;
    const END_STREAM: u8 = 1;
    const END_HEADERS: u8 = 4;

    let mut request = skynet_proxy::h2::PREFACE.to_vec();
    request.extend(frame(SETTINGS, 0, 0, &[]));
    request.extend(frame(
        HEADERS,
        END_STREAM | END_HEADERS,
        1,
        &encode(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", HOST),
            (":path", "/over-h2"),
        ]),
    ));
    let mut response = frame(SETTINGS, 0, 0, &[]);
    response.extend(frame(
        HEADERS,
        END_HEADERS,
        1,
        &encode(&[(":status", "200"), ("content-type", "text/plain")]),
    ));
    response.extend(frame(DATA, END_STREAM, 1, b"h2 body"));

    let harness = Harness::start(ProxyConfig::default()).await;
    let server = upstream(
        Some(server_config(&harness.upstream_ca, &[b"h2", b"http/1.1"], false)),
        Behavior::Canned {
            expect: request.len(),
            reply: response.clone(),
        },
    )
    .await;
    harness.redirect_to(server);

    let received = within(async {
        let tcp = TcpStream::connect(harness.address).await.unwrap();
        let connector = TlsConnector::from(client_config(&harness.mitm, &[b"h2", b"http/1.1"]));
        let mut tls = connector
            .connect(ServerName::try_from(HOST).unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        tls.write_all(&request).await.unwrap();
        let mut received = vec![0u8; response.len()];
        tls.read_exact(&mut received).await.unwrap();
        received
    })
    .await;
    assert_eq!(received, response, "代理不应改动任何字节");

    let (_, exchange) = harness.recorder.wait_exchange().await;
    assert_eq!(exchange.protocol, "h2");
    assert_eq!(exchange.method, "GET");
    assert_eq!(exchange.host, HOST);
    assert_eq!(exchange.path, "/over-h2");
    assert_eq!(exchange.status, 200);
    assert_eq!(body_text(&exchange.response_body), "h2 body");
}

#[tokio::test]
async fn pinned_clients_are_bypassed_after_one_failure() {
    let harness = Harness::start(ProxyConfig::default()).await;
    let server = upstream(Some(server_config(&harness.upstream_ca, &[], false)), Behavior::Http).await;
    harness.redirect_to(server);

    // 这个客户端只认服务器真正的 CA，相当于做了证书固定：代理签的证书它不接受。
    let pinned = harness.upstream_ca.clone();
    let first = within(https_get(harness.address, &pinned, &[], "/")).await;
    assert!(first.is_err(), "第一次应当因为证书不被接受而失败");

    assert_eq!(
        harness.recorder.wait_bypass().await,
        (HOST.to_owned(), BypassReason::ClientRejected)
    );
    assert_eq!(harness.proxy.auto_bypassed(), [HOST]);
    assert!(harness.recorder.modes().is_empty(), "握手没成功的连接不算已处理");

    // 重试：原样转发，客户端看到的是服务器真正的证书。
    let second = within(https_get(harness.address, &pinned, &[], "/retry")).await.unwrap();
    assert!(second.text.ends_with("hello from upstream: /retry"), "{}", second.text);
    assert_eq!(harness.recorder.modes(), [ConnMode::Tunneled]);
    assert_eq!(harness.recorder.exchanges(), 0, "没解密的连接不应有明文记录");

    // 从名单里移除之后，又会尝试解密。
    harness.proxy.clear_auto_bypass(Some(HOST));
    assert!(harness.proxy.auto_bypassed().is_empty());
    assert!(within(https_get(harness.address, &pinned, &[], "/")).await.is_err());
    // 客户端一报错就返回了，代理处理那个告警可能稍晚一点。
    within(async {
        while harness.proxy.auto_bypassed() != [HOST] {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn an_untrusted_upstream_certificate_is_never_vouched_for() {
    let harness = Harness::start(ProxyConfig::default()).await;
    // 服务器的证书来自一个代理不信任的 CA。
    let rogue = CertAuthority::generate("Rogue CA").unwrap().0;
    let server = upstream(Some(server_config(&rogue, &[], false)), Behavior::Http).await;
    harness.redirect_to(server);

    // 信任代理根证书的客户端必须失败：代理没有给这个服务器签证书，
    // 客户端看到的是那张不可信的原始证书。
    let trusting = within(https_get(harness.address, &harness.mitm, &[], "/")).await;
    assert!(trusting.is_err(), "代理不能替校验不过的服务器担保");
    assert_eq!(
        harness.recorder.wait_bypass().await,
        (HOST.to_owned(), BypassReason::UpstreamFailed)
    );

    // 明确信任那个 CA 的客户端可以照常连接——决定权在客户端自己。
    let reply = within(https_get(harness.address, &rogue, &[], "/direct")).await.unwrap();
    assert!(reply.text.ends_with("hello from upstream: /direct"), "{}", reply.text);

    assert_eq!(harness.recorder.modes(), [ConnMode::Tunneled, ConnMode::Tunneled]);
    assert_eq!(harness.recorder.exchanges(), 0);
}

#[tokio::test]
async fn servers_that_want_client_certificates_are_tunneled() {
    let harness = Harness::start(ProxyConfig::default()).await;
    let server = upstream(Some(server_config(&harness.upstream_ca, &[], true)), Behavior::Http).await;
    harness.redirect_to(server);

    // 第一条连接就应当能用：代理发现服务器要客户端证书后，当场改成原样转发。
    let reply = within(https_get(harness.address, &harness.upstream_ca, &[], "/mtls"))
        .await
        .unwrap();
    assert!(reply.text.ends_with("hello from upstream: /mtls"), "{}", reply.text);
    assert_eq!(
        harness.recorder.wait_bypass().await,
        (HOST.to_owned(), BypassReason::ClientCertRequested)
    );
    assert_eq!(harness.recorder.modes(), [ConnMode::Tunneled]);
    assert_eq!(harness.recorder.exchanges(), 0);
}

#[tokio::test]
async fn user_bypass_patterns_tunnel_without_recording() {
    let harness = Harness::start(ProxyConfig::default()).await;
    let server = upstream(Some(server_config(&harness.upstream_ca, &[], false)), Behavior::Http).await;
    harness.redirect_to(server);
    harness.proxy.set_user_bypass(["*.test"]);

    let reply = within(https_get(harness.address, &harness.upstream_ca, &[], "/private"))
        .await
        .unwrap();
    assert!(reply.text.ends_with("hello from upstream: /private"), "{}", reply.text);
    assert_eq!(harness.recorder.modes(), [ConnMode::Tunneled]);
    assert_eq!(harness.recorder.exchanges(), 0);
    assert!(harness.proxy.auto_bypassed().is_empty(), "用户名单不会进自动名单");

    // 去掉名单后恢复解密。
    harness.proxy.set_user_bypass(Vec::<String>::new());
    within(https_get(harness.address, &harness.mitm, &[], "/public"))
        .await
        .unwrap();
    assert_eq!(harness.recorder.modes(), [ConnMode::Tunneled, ConnMode::Decrypted]);
}

#[tokio::test]
async fn plain_http_is_recorded() {
    let harness = Harness::start(ProxyConfig::default()).await;
    let server = upstream(None, Behavior::Http).await;
    harness.redirect_to(server);

    let response = within(async {
        let mut client = TcpStream::connect(harness.address).await.unwrap();
        client
            .write_all(b"POST /submit HTTP/1.1\r\nHost: plain.test\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    })
    .await;
    assert!(response.ends_with("hello from upstream: /submit"), "{response}");

    let (conn, exchange) = harness.recorder.wait_exchange().await;
    assert_eq!(conn.server_name, None);
    assert_eq!(conn.remote, server);
    assert_eq!(exchange.protocol, "http/1.1");
    assert_eq!(exchange.method, "POST");
    assert_eq!(exchange.host, "plain.test");
    assert_eq!(body_text(&exchange.request_body), "hello");
    assert_eq!(exchange.status, 200);
    assert_eq!(harness.recorder.modes(), [ConnMode::Plain]);
}

#[tokio::test]
async fn server_first_protocols_do_not_wait_for_the_hello_timeout() {
    // 超时设得很长：如果代理傻等客户端开口，这个测试会超时失败。
    let harness = Harness::start(ProxyConfig {
        hello_timeout: Duration::from_secs(120),
        ..ProxyConfig::default()
    })
    .await;
    let server = upstream(None, Behavior::Banner).await;
    harness.redirect_to(server);

    let transcript = within(async {
        let mut client = TcpStream::connect(harness.address).await.unwrap();
        let mut banner = [0u8; 11];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"220 ready\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        rest
    })
    .await;
    assert_eq!(transcript, b"221 bye\r\n");

    let (_, exchange) = harness.recorder.wait_exchange().await;
    assert_eq!(exchange.protocol, "raw");
    assert_eq!(body_text(&exchange.request_body), "QUIT\r\n");
    assert_eq!(body_text(&exchange.response_body), "220 ready\r\n221 bye\r\n");
    assert_eq!(harness.recorder.modes(), [ConnMode::Plain]);
}

#[tokio::test]
async fn a_slow_tls_client_still_gets_through() {
    let harness = Harness::start(ProxyConfig {
        hello_timeout: Duration::from_millis(100),
        ..ProxyConfig::default()
    })
    .await;
    let server = upstream(Some(server_config(&harness.upstream_ca, &[], false)), Behavior::Http).await;
    harness.redirect_to(server);

    // 客户端连上之后过了超时才开始握手：代理已经改成原样转发，
    // 所以它应当直接和真正的服务器握手成功。
    let text = within(async {
        let tcp = TcpStream::connect(harness.address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let connector = TlsConnector::from(client_config(&harness.upstream_ca, &[]));
        let mut tls = connector
            .connect(ServerName::try_from(HOST).unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(b"GET /late HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    })
    .await;
    assert!(text.ends_with("hello from upstream: /late"), "{text}");
    assert!(harness.proxy.auto_bypassed().is_empty());
}

/// 连上代理、发点东西，确认代理什么都不回就把连接关了。
async fn assert_closed_without_reply(proxy: SocketAddr) {
    within(async {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let _ = client.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        let mut received = Vec::new();
        // 对端关闭时这里要么读到结尾，要么连接被重置；两种都算"关了"。
        let _ = client.read_to_end(&mut received).await;
        assert!(received.is_empty(), "代理不应回任何数据");
    })
    .await;
}

#[tokio::test]
async fn connections_that_were_not_redirected_are_refused() {
    let harness = Harness::start(ProxyConfig::default()).await;
    // 不设置目标：替身会说"这条连接不是重定向来的"。
    assert_closed_without_reply(harness.address).await;
    assert!(harness.recorder.is_empty());
    assert_eq!(harness.target.prepared.load(Ordering::Relaxed), 0, "不应发起任何出站连接");
}

#[tokio::test]
async fn a_redirect_pointing_back_at_the_proxy_is_dropped() {
    let harness = Harness::start(ProxyConfig::default()).await;
    harness.redirect_to(harness.address);
    assert_closed_without_reply(harness.address).await;
    assert!(harness.recorder.is_empty());
    assert_eq!(harness.target.prepared.load(Ordering::Relaxed), 0, "不应连回自己");
}

#[tokio::test]
async fn an_unreachable_destination_closes_the_client() {
    let harness = Harness::start(ProxyConfig {
        connect_timeout: Duration::from_secs(5),
        ..ProxyConfig::default()
    })
    .await;
    // 占一个端口再放掉，得到一个没人监听的地址。
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    harness.redirect_to(closed);
    assert_closed_without_reply(harness.address).await;
    assert!(harness.recorder.is_empty());
}

/// 发出一个真实的 ClientHello，等代理回了握手数据之后不发告警、直接断开。
/// 浏览器丢弃预连接、程序中途退出时就是这个样子。
async fn hello_then_hang_up(proxy: SocketAddr, trust: &CertAuthority) {
    let mut connection = rustls::ClientConnection::new(
        client_config(trust, &[]),
        ServerName::try_from(HOST).unwrap(),
    )
    .unwrap();
    let mut hello = Vec::new();
    connection.write_tls(&mut hello).unwrap();

    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(&hello).await.unwrap();
    let mut buffer = [0u8; 4096];
    let count = within(tcp.read(&mut buffer)).await.unwrap();
    assert!(count > 0, "代理应当回了 ServerHello");
    drop(tcp);
}

#[tokio::test]
async fn a_client_that_just_hangs_up_is_bypassed_only_the_second_time() {
    let harness = Harness::start(ProxyConfig::default()).await;
    let server = upstream(Some(server_config(&harness.upstream_ca, &[], false)), Behavior::Http).await;
    harness.redirect_to(server);

    // 同时断开的几条连接只算一次，一次不明不白的断开不足以认定是证书固定。
    hello_then_hang_up(harness.address, &harness.mitm).await;
    hello_then_hang_up(harness.address, &harness.mitm).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(harness.proxy.auto_bypassed().is_empty());

    // 过一会儿重试，又是这样：认定这个程序不接受代理的证书。
    hello_then_hang_up(harness.address, &harness.mitm).await;
    assert_eq!(
        harness.recorder.wait_bypass().await,
        (HOST.to_owned(), BypassReason::ClientRejected)
    );
    assert_eq!(harness.proxy.auto_bypassed(), [HOST]);
}

#[tokio::test]
async fn hang_ups_from_a_program_that_accepts_our_certificate_do_not_count() {
    let harness = Harness::start(ProxyConfig::default()).await;
    let server = upstream(Some(server_config(&harness.upstream_ca, &[], false)), Behavior::Http).await;
    harness.redirect_to(server);

    // 这个进程用代理签的证书正常通信过……
    let reply = within(https_get(harness.address, &harness.mitm, &[], "/ok")).await.unwrap();
    assert!(reply.text.ends_with("hello from upstream: /ok"), "{}", reply.text);

    // ……之后它丢弃多少条连接（浏览器的预连接、退出时没建完的连接）都不是因为证书。
    for _ in 0..3 {
        hello_then_hang_up(harness.address, &harness.mitm).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(harness.proxy.auto_bypassed().is_empty());
}

#[tokio::test]
async fn a_client_that_closes_right_after_the_handshake_is_treated_like_a_pinned_one() {
    let harness = Harness::start(ProxyConfig::default()).await;
    let server = upstream(Some(server_config(&harness.upstream_ca, &[], false)), Behavior::Http).await;
    harness.redirect_to(server);

    // 握手照常完成（Schannel 上的程序是在这之后才自己校验证书的），然后什么都不发就断开。
    let connect_and_drop = || async {
        let tcp = TcpStream::connect(harness.address).await.unwrap();
        let connector = TlsConnector::from(client_config(&harness.mitm, &[]));
        let tls = within(connector.connect(ServerName::try_from(HOST).unwrap(), tcp))
            .await
            .unwrap();
        drop(tls);
    };

    connect_and_drop().await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(harness.proxy.auto_bypassed().is_empty(), "一次不算");

    connect_and_drop().await;
    assert_eq!(
        harness.recorder.wait_bypass().await,
        (HOST.to_owned(), BypassReason::ClientRejected)
    );
    assert_eq!(harness.recorder.exchanges(), 0);
}
#[tokio::test]
async fn the_revocation_list_is_served_to_local_programs() {
    use x509_parser::prelude::FromDer;

    let harness = Harness::start(ProxyConfig::default()).await;
    // 不设置目标：这条连接不是重定向来的。
    let response = within(async {
        let mut client = TcpStream::connect(harness.address).await.unwrap();
        client
            .write_all(b"GET /skynet-root.crl HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        received
    })
    .await;

    let split = response.windows(4).position(|window| window == b"\r\n\r\n").expect("有响应头");
    let head = String::from_utf8_lossy(&response[..split]).to_ascii_lowercase();
    let body = &response[split + 4..];
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(head.contains("content-type: application/pkix-crl"), "{head}");
    assert!(head.contains(&format!("content-length: {}", body.len())), "{head}");

    let (_, crl) = x509_parser::revocation_list::CertificateRevocationList::from_der(body).unwrap();
    assert_eq!(crl.iter_revoked_certificates().count(), 0);
    let (_, root) = x509_parser::parse_x509_certificate(harness.mitm.certificate_der()).unwrap();
    assert_eq!(crl.issuer(), root.subject());

    // 叶子证书里写的就是这个地址。
    let leaf = harness.mitm.leaf_for(HOST).unwrap();
    let url = format!("http://{}/skynet-root.crl", harness.address);
    assert!(
        leaf.cert[0].windows(url.len()).any(|window| window == url.as_bytes()),
        "叶子证书的 CRL 分发点应当是 {url}"
    );

    // 别的路径照旧什么都不回。
    assert_closed_without_reply(harness.address).await;
    assert!(harness.recorder.is_empty());
}