//! 服务的核心：把驱动事件变成流、询问和记录。
//!
//! [`Core`] 的方法全部是同步的，由驱动事件线程、定时线程和接口的阻塞线程调用。
//! 其中一些会阻塞等待异步运行时（启动/停止代理），**不要在异步任务里直接调用**。
//!
//! 和外界的接触面都是接口（[`Backend`]、[`AppResolver`]、[`crate::tls::TrustStore`]），
//! 所以这里的逻辑可以在没有驱动的机器上完整测试。

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use parking_lot::{Mutex, RwLock};
use skynet_ipc::{
    AppInfo, Direction, DriverStats, FlowAction, FlowInfo, FlowState, FlowUpdate, Mode, OfflinePolicy,
    ProcessRef, PromptAnswer, PromptInfo, PromptOutcome, PromptResolved, Protocol, Push, RememberDuration,
    RememberScope, Rule, RuleAction, Settings, SignatureState, Status, StoreStatus, TlsScope, TlsStatus,
};
use skynet_proto as proto;
use skynet_proto::{ConnectEvent, DataEvent, Event, EventFlowStats, FlowEvent};
use skynet_proxy::{BypassReason, ConnInfo, ConnMode, Exchange};
use skynet_store::{BodyCapture, HttpRecord, Store};
use tokio::sync::broadcast;

use crate::names::{host_from_stream_head, parse_dns_datagram, HeadHost, NameCache};
use crate::rules::{Decision, Facts, RuleEngine, RuleError, Verdict};
use crate::tls::TlsManager;
use crate::util::{file_name, now_ms};

/// 驱动按地址缓存一个决定的时间。规则有变化时会主动清空缓存，这个时间只是兜底
/// （比如程序文件被替换）。
const VERDICT_CACHE_MS: u32 = 60_000;
/// 授权事件等待对应的流建立事件的最长时间。
const MEMO_TTL_MS: i64 = 120_000;
/// 每隔几秒把新的明文记录提交进全文索引。提交之前检索不到它们，所以不能隔太久；
/// 每次提交会多出一个索引段，所以也不逐条提交。
const INDEX_COMMIT_TICKS: u64 = 3;
/// 同一个程序到同一个目的地的重复拦截，在这段时间内只记一条。
const BLOCKED_DEDUP_MS: i64 = 5_000;
/// 每条 TCP 流最多缓存多少首部字节用来找主机名。
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// 驱动上报活动流计数的间隔。
const STATS_INTERVAL_MS: u32 = 2_000;
/// 驱动每条 TCP 流上报的首部字节数。
const STREAM_HEAD_BYTES: u32 = 4_096;

// ---------------------------------------------------------------------------
// 对外的接口
// ---------------------------------------------------------------------------

/// 数据来源和执行点：内核驱动，或者没有驱动时的替代品。
pub trait Backend: Send + Sync + 'static {
    /// `driver` 或 `iphlp`。
    fn kind(&self) -> &'static str;
    fn connected(&self) -> bool;
    fn driver_version(&self) -> Option<u32>;
    fn stats(&self) -> Option<proto::Stats>;
    fn set_verdict(&self, verdict: proto::Verdict) -> Result<()>;
    fn flush_cache(&self) -> Result<()>;
    fn set_config(&self, config: proto::Config) -> Result<()>;
    fn set_redirect(&self, config: proto::RedirectConfig, app_hashes: &[u64]) -> Result<()>;
    /// 代理接到一条连接后问：它是不是被重定向来的，原本要去哪里。
    /// `family` 是代理接到连接的地址族，`local_port` 是连接在客户端一侧的端口。
    fn query_redirect(&self, _family: u8, _local_port: u16) -> Option<proto::RedirectContext> {
        None
    }
}

/// 还没有连接任何后端时的占位。
pub struct NoBackend;

impl Backend for NoBackend {
    fn kind(&self) -> &'static str {
        "driver"
    }
    fn connected(&self) -> bool {
        false
    }
    fn driver_version(&self) -> Option<u32> {
        None
    }
    fn stats(&self) -> Option<proto::Stats> {
        None
    }
    fn set_verdict(&self, _verdict: proto::Verdict) -> Result<()> {
        anyhow::bail!("驱动未连接")
    }
    fn flush_cache(&self) -> Result<()> {
        Ok(())
    }
    fn set_config(&self, _config: proto::Config) -> Result<()> {
        Ok(())
    }
    fn set_redirect(&self, _config: proto::RedirectConfig, _app_hashes: &[u64]) -> Result<()> {
        Ok(())
    }
}

/// 查程序和进程的信息。
pub trait AppResolver: Send + Sync + 'static {
    /// `nt_path` 是驱动给的 NT 设备路径，可能为空（这时只能靠进程号）。
    /// `need_hash` 为真时必须算出文件哈希再返回（有规则用到了它）。
    fn app(&self, pid: u32, nt_path: &str, need_hash: bool) -> AppInfo;
    /// 父进程链，从直接父进程开始。
    fn parents(&self, pid: u32) -> Vec<ProcessRef>;
    /// 重新下发解密范围时重查卷，避免沿用已经卸载或换盘的映射。
    fn refresh_volumes(&self) {}
    /// 一个程序路径在驱动那边的哈希。
    fn app_hash(&self, dos_path: &str) -> Option<u64>;
}

/// 解密代理送来的东西。
#[derive(Debug, Clone)]
pub enum ProxyEvent {
    Exchange(ConnInfo, Box<Exchange>),
    Bypassed {
        host: String,
        reason: BypassReason,
        detail: String,
    },
}

/// 接口调用失败。`code` 是 [`skynet_ipc::IpcError::code`] 的取值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn bad_request(message: impl Into<String>) -> ApiError {
        ApiError {
            code: "bad_request",
            message: message.into(),
        }
    }
    pub fn not_found(message: impl Into<String>) -> ApiError {
        ApiError {
            code: "not_found",
            message: message.into(),
        }
    }
    pub fn unavailable(message: impl Into<String>) -> ApiError {
        ApiError {
            code: "unavailable",
            message: message.into(),
        }
    }
    pub fn internal(error: anyhow::Error) -> ApiError {
        ApiError {
            code: "internal",
            message: format!("{error:#}"),
        }
    }
}

impl From<RuleError> for ApiError {
    fn from(error: RuleError) -> ApiError {
        match error {
            RuleError::NotFound => ApiError::not_found(error.to_string()),
            other => ApiError::bad_request(other.to_string()),
        }
    }
}

/// 数据目录里各样东西的位置。
#[derive(Debug, Clone)]
pub struct Paths {
    pub dir: PathBuf,
    pub settings: PathBuf,
    pub rules: PathBuf,
    pub store: PathBuf,
    pub ca: PathBuf,
    pub logs: PathBuf,
}

impl Paths {
    pub fn new(dir: &Path) -> Paths {
        Paths {
            dir: dir.to_owned(),
            settings: dir.join("settings.json"),
            rules: dir.join("rules.json"),
            store: dir.join("store"),
            ca: dir.join("ca"),
            logs: dir.join("logs"),
        }
    }
}

// ---------------------------------------------------------------------------
// 内部状态
// ---------------------------------------------------------------------------

/// 线路上看到的一条连接（对被重定向的连接，远端是代理而不是原始目的地）。
/// 授权事件和随后的流建立事件靠它对上。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConnKey {
    protocol: u8,
    local: SocketAddr,
    remote: SocketAddr,
}

impl ConnKey {
    fn of(endpoints: &proto::Endpoints) -> ConnKey {
        ConnKey {
            protocol: endpoints.protocol,
            local: endpoints.local(),
            remote: endpoints.remote(),
        }
    }
}

/// 授权阶段得到、留给流建立事件用的信息。
#[derive(Debug, Clone)]
struct Memo {
    at: i64,
    action: FlowAction,
    rule_id: Option<u64>,
    /// 真正的远端（重定向之前的目的地）。
    remote: SocketAddr,
    host: Option<String>,
}

struct ActiveFlow {
    last_seen: i64,
    info: FlowInfo,
    /// 出站方向开头的字节，用来找 SNI / Host。
    head: Vec<u8>,
    head_done: bool,
    /// 被重定向到解密代理的 TCP 流，记下（是否 IPv4，本地端口）以便和代理的记录对上。
    /// 必须带地址族：IPv4 与 IPv6 可能共用同一个端口号。
    redirected_key: Option<(bool, u16)>,
}

/// 驱动缓存里的一个决定是哪条规则做的。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CacheKey {
    app_hash: u64,
    direction: u8,
    protocol: u8,
    remote: SocketAddr,
}

/// 合并询问用：同一个程序到同一个目的地只问一次。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PromptKey {
    app: String,
    direction: Direction,
    protocol_number: u8,
    target: String,
    port: u16,
}

/// 挂在同一个询问上的一条连接：各自保留进程、本端和远端，免得同域名多 IP / 多进程时记错。
struct PromptRequest {
    request_id: u64,
    snapshot: PromptInfo,
    pid: u32,
    key: ConnKey,
    remote: SocketAddr,
    host: Option<String>,
}

struct Prompt {
    info: PromptInfo,
    key: PromptKey,
    submitting: bool,
    previous_answer: Option<bool>,
    mixed: bool,
    /// 挂在这个询问上的所有连接。
    requests: Vec<PromptRequest>,
}

impl Prompt {
    fn remember_result(&mut self, allowed: bool) {
        self.mixed |= self.previous_answer.is_some_and(|old| old != allowed);
        self.previous_answer = Some(allowed);
    }

    fn rebuild(&mut self) {
        let revision = self.info.revision + 1;
        let waiting = self.info.awaiting_driver;
        let first = &self.requests[0];
        self.info = first.snapshot.clone();
        self.info.revision = revision;
        self.info.awaiting_driver = waiting;
        self.info.request_count = self.requests.len() as u32;
        self.info.members = self.requests.iter().take(16).map(|r| skynet_ipc::PromptMember {
            pid: r.pid,
            local_port: r.key.local.port(),
            remote_ip: r.remote.ip().to_string(),
        }).collect();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BlockedKey {
    app: String,
    direction: Direction,
    protocol_number: u8,
    remote: SocketAddr,
}

struct State {
    settings: Settings,
    rules: RuleEngine,
    names: NameCache,
    /// 以驱动的流编号为键。
    flows: HashMap<u64, ActiveFlow>,
    /// 被重定向的流：（是否 IPv4，本地端口）→ 驱动的流编号。
    redirected: HashMap<(bool, u16), u64>,
    // HTTP 写库可能晚于进程退出。只短暂保留已关闭的重定向流，不保存正文。
    closed_redirects: HashMap<(bool, u16), FlowInfo>,
    memos: HashMap<ConnKey, Memo>,
    prompts: BTreeMap<u64, Prompt>,
    request_to_prompt: HashMap<u64, u64>,
    recent_requests: HashMap<u64, i64>,
    next_prompt_id: u64,
    cached_rules: HashMap<CacheKey, u64>,
    recent_blocked: HashMap<BlockedKey, i64>,
    /// 已经结束、等待写入存储的流。
    closed: Vec<FlowInfo>,
    ticks: u64,
    cache_pending: bool,
    rules_revision: u64,
    flushed_revision: Option<u64>,
    redirect_receipt: Option<skynet_ipc::RedirectReceipt>,
    applied_mode: Option<Mode>,
    apply_error: Option<String>,
    retry_config: bool,
    tls_error: Option<String>,
    redirect_uncertain: bool,
}

struct ProxyMode {
    conn: ConnInfo,
    mode: ConnMode,
    at: Instant,
}

impl ProxyMode {
    fn matches(flow: &FlowInfo, conn: &ConnInfo) -> bool {
        flow.pid == conn.pid
            && flow.remote_port == conn.remote.port()
            && flow.remote_ip.parse::<IpAddr>() == Ok(conn.remote.ip())
    }
}

pub struct Core {
    paths: Paths,
    store: Arc<Store>,
    apps: Arc<dyn AppResolver>,
    tls: TlsManager,
    backend: RwLock<Arc<dyn Backend>>,
    // 固定事件来源，切换时等待旧会话完成派发，再统一清理旧映射。
    epoch: RwLock<u64>,
    verdict_lock: Mutex<()>,
    hub: broadcast::Sender<Arc<Push>>,
    state: Mutex<State>,
    // 转发路径只短暂锁定这个有界表，不等待核心锁或 HTTP 写库。
    proxy_modes: Mutex<HashMap<(bool, u16), ProxyMode>>,
    /// 有规则用到了文件哈希。
    needs_hash: AtomicBool,
    started: Instant,
    store_status: Mutex<Option<(Instant, StoreStatus)>>,
    /// 改设置、装卸证书这类操作一次只做一个。
    admin_lock: Mutex<()>,
    // 先取写入锁，再短暂取 state。文件落盘期间允许连接判定和命中计数继续。
    rule_writer: Mutex<()>,
    flow_retries: Mutex<FlowRetries>,
}

/// 保持原批次边界，不把重试与新数据合并。队列满或超过重试次数时显式报告丢失。
#[derive(Default)]
struct FlowRetries {
    batches: std::collections::VecDeque<(Vec<FlowInfo>, usize)>,
}

impl FlowRetries {
    fn write(&mut self, new: Vec<FlowInfo>, mut save: impl FnMut(&[FlowInfo], bool) -> Result<()>) -> u64 {
        const MAX_ROWS: usize = 8192;
        const MAX_RETRIES: usize = 3;
        let mut lost = 0;
        let mut queued = 0;
        let mut work = std::mem::take(&mut self.batches);
        if !new.is_empty() {
            work.push_back((new, 0));
        }
        for (batch, retries) in work {
            if let Err(error) = save(&batch, retries != 0) {
                let count = batch.len();
                tracing::error!(%error, count, retries, "保存连接批次失败");
                if retries < MAX_RETRIES && count + queued <= MAX_ROWS {
                    queued += count;
                    self.batches.push_back((batch, retries + 1));
                } else {
                    lost += count as u64;
                }
            }
        }
        lost
    }
}

fn timestamp_ms(filetime: u64) -> i64 {
    if filetime == 0 {
        now_ms()
    } else {
        proto::filetime_to_unix_micros(filetime) / 1000
    }
}

fn direction_of(endpoints: &proto::Endpoints) -> Direction {
    if endpoints.direction == proto::DIR_IN {
        Direction::Inbound
    } else {
        Direction::Outbound
    }
}

fn facts_of<'a>(
    app: &'a AppInfo,
    direction: Direction,
    protocol: Protocol,
    remote: SocketAddr,
    host: Option<&'a str>,
) -> Facts<'a> {
    Facts {
        app_path: &app.path,
        publisher: match app.signature {
            SignatureState::Valid => app.publisher.as_deref(),
            _ => None,
        },
        sha256: app.sha256.as_deref(),
        direction,
        protocol,
        remote_ip: remote.ip(),
        remote_port: remote.port(),
        remote_host: host,
    }
}

#[allow(clippy::too_many_arguments)]
fn new_flow(
    id: u64,
    started_at: i64,
    pid: u32,
    app: AppInfo,
    endpoints: &proto::Endpoints,
    remote: SocketAddr,
    host: Option<String>,
    action: FlowAction,
    rule_id: Option<u64>,
) -> FlowInfo {
    FlowInfo {
        id,
        started_at,
        ended_at: None,
        pid,
        app,
        direction: direction_of(endpoints),
        protocol: Protocol::from_number(endpoints.protocol),
        protocol_number: endpoints.protocol,
        local_ip: endpoints.local().ip().to_string(),
        local_port: endpoints.local_port,
        remote_ip: remote.ip().to_string(),
        remote_port: remote.port(),
        remote_host: host,
        bytes_out: 0,
        bytes_in: 0,
        packets_out: 0,
        packets_in: 0,
        state: FlowState::Active,
        action,
        rule_id,
        decrypted: false,
    }
}

fn update_of(info: &FlowInfo) -> FlowUpdate {
    FlowUpdate {
        id: info.id,
        bytes_out: info.bytes_out,
        bytes_in: info.bytes_in,
        packets_out: info.packets_out,
        packets_in: info.packets_in,
        remote_host: info.remote_host.clone(),
        action: info.action,
        decrypted: info.decrypted,
    }
}

/// 设置对应的驱动配置。
pub fn driver_config(settings: &Settings, block_quic: bool) -> proto::Config {
    let mut flags = proto::CFG_CAPTURE_DNS;
    if settings.report_loopback {
        flags |= proto::CFG_REPORT_LOOPBACK;
    }
    if block_quic {
        flags |= proto::CFG_BLOCK_QUIC;
    }
    proto::Config {
        size: size_of::<proto::Config>() as u32,
        mode: match settings.mode {
            Mode::Monitor => proto::MODE_MONITOR,
            Mode::Block => proto::MODE_BLOCK,
        },
        pend_timeout_ms: settings.pend_timeout_secs * 1000,
        offline_policy: match settings.offline_policy {
            OfflinePolicy::Allow => proto::OFFLINE_ALLOW,
            OfflinePolicy::Deny => proto::OFFLINE_DENY,
        },
        flags,
        stream_head_bytes: STREAM_HEAD_BYTES,
        stats_interval_ms: STATS_INTERVAL_MS,
        reserved: 0,
    }
}

impl Core {
    pub fn new(
        paths: Paths,
        store: Arc<Store>,
        apps: Arc<dyn AppResolver>,
        tls: TlsManager,
        settings: Settings,
        rules: RuleEngine,
    ) -> Arc<Core> {
        let (hub, _) = broadcast::channel(8192);
        let needs_hash = AtomicBool::new(rules.needs_sha256());
        Arc::new(Core {
            paths,
            store,
            apps,
            tls,
            backend: RwLock::new(Arc::new(NoBackend)),
            epoch: RwLock::new(0),
            verdict_lock: Mutex::new(()),
            hub,
            proxy_modes: Mutex::new(HashMap::new()),
            state: Mutex::new(State {
                settings,
                rules,
                names: NameCache::default(),
                flows: HashMap::new(),
                redirected: HashMap::new(),
                closed_redirects: HashMap::new(),
                memos: HashMap::new(),
                prompts: BTreeMap::new(),
                request_to_prompt: HashMap::new(),
                recent_requests: HashMap::new(),
                next_prompt_id: 1,
                cached_rules: HashMap::new(),
                recent_blocked: HashMap::new(),
                closed: Vec::new(),
                ticks: 0,
                cache_pending: false,
                rules_revision: 0,
                flushed_revision: None,
                redirect_receipt: None,
                applied_mode: None,
                apply_error: None,
                retry_config: false,
                tls_error: None,
                redirect_uncertain: false,
            }),
            needs_hash,
            started: Instant::now(),
            store_status: Mutex::new(None),
            admin_lock: Mutex::new(()),
            rule_writer: Mutex::new(()),
            flow_retries: Mutex::default(),
        })
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Push>> {
        self.hub.subscribe()
    }

    fn push(&self, push: Push) {
        // 没有订阅者时发送会失败，这不是错误。
        let _ = self.hub.send(Arc::new(push));
    }

    /// 明文捕获队列满了丢弃的事件：界面按"事件丢失"提示数据可能不完整。
    pub fn note_capture_drops(&self, count: u64) {
        if count > 0 {
            self.push(Push::EventsLost { count });
        }
    }

    fn backend(&self) -> Arc<dyn Backend> {
        self.backend.read().clone()
    }

    fn driver_ready(backend: &dyn Backend) -> bool {
        backend.kind() == "driver" && backend.connected()
    }

    // -----------------------------------------------------------------------
    // 后端与配置
    // -----------------------------------------------------------------------

    /// 换一个后端（启动时，或驱动连上之后）。
    pub fn set_backend(&self, backend: Arc<dyn Backend>) -> u64 {
        let _admin = self.admin_lock.lock();
        let mut epoch = self.epoch.write();
        *epoch += 1;
        {
            let mut state = self.state.lock();
            // 首次接入前只有启动时导入的系统 DNS 缓存，没有前一会话要清理。
            if *epoch > 1 {
                self.end_tracking(&mut state);
            }
            *self.backend.write() = backend;
        }
        self.refresh_backend();
        *epoch
    }

    pub(crate) fn handle_backend_event(&self, epoch: u64, event: Event) {
        let current = self.epoch.read();
        if *current == epoch {
            self.handle_event(event);
        }
    }

    fn interrupt_flows(&self, state: &mut State) {
        state.memos.clear();
        state.redirected.clear();
        state.closed_redirects.clear();
        self.proxy_modes.lock().clear();
        state.recent_blocked.clear();
        state.cached_rules.clear();
        for (_, mut flow) in state.flows.drain() {
            flow.info.state = FlowState::Interrupted;
            flow.info.ended_at = Some(flow.last_seen);
            self.push(Push::FlowClosed(flow.info.clone()));
            state.closed.push(flow.info);
        }
    }

    fn end_tracking(&self, state: &mut State) {
        self.interrupt_flows(state);
        state.names = NameCache::default();
        state.request_to_prompt.clear();
        state.recent_requests.clear();
        for (prompt_id, _) in std::mem::take(&mut state.prompts) {
            self.push(Push::PromptResolved(PromptResolved {
                prompt_id,
                allowed: false,
                reason: PromptOutcome::Unknown,
            }));
        }
    }

    /// 补上一批"地址 → 域名"的对应关系（来自系统的 DNS 缓存）。已经认识的地址不动。
    /// 返回新补上的地址数。
    pub fn seed_names(&self, answers: &[crate::names::DnsAnswer]) -> usize {
        let mut state = self.state.lock();
        answers.iter().map(|answer| state.names.record_missing(answer)).sum()
    }

    /// 见 [`Backend::query_redirect`]。
    pub fn query_redirect(&self, family: u8, local_port: u16) -> Option<proto::RedirectContext> {
        self.backend().query_redirect(family, local_port)
    }

    /// 后端的连接状态变了：重新下发全部配置。
    pub fn backend_changed(&self) {
        let _admin = self.admin_lock.lock();
        let _epoch = self.epoch.write();
        if !self.backend().connected() {
            self.end_tracking(&mut self.state.lock());
        }
        self.refresh_backend();
    }

    fn refresh_backend(&self) {
        {
            let mut state = self.state.lock();
            state.applied_mode = None;
            state.flushed_revision = None;
            state.redirect_receipt = None;
        }
        self.apply_all();
        self.push_status();
    }

    fn scope_hashes(&self, settings: &Settings) -> Result<Vec<u64>> {
        crate::settings::validate_scope(settings)?;
        if !settings.tls.apps.is_empty() {
            self.apps.refresh_volumes();
        }
        let mut hashes = Vec::new();
        let mut missing = Vec::new();
        for path in &settings.tls.apps {
            let valid = crate::rules::reliable_identity(path) && !path.starts_with('\\');
            match valid.then(|| self.apps.app_hash(path)).flatten() {
                Some(hash) => hashes.push(hash),
                None => missing.push(path.as_str()),
            }
        }
        anyhow::ensure!(
            missing.is_empty(),
            "无法确认解密范围，检查路径或卷：{}",
            missing.join("、")
        );
        Ok(hashes)
    }

    /// 在 admin_lock 下应用整份设置。排除项无法解析时不下发部分列表。
    fn apply_all(&self) {
        let backend = self.backend();
        let settings = self.state.lock().settings.clone();
        let ready = Self::driver_ready(backend.as_ref());
        let mut error = None;
        let mut redirected = false;
        if settings.tls.enabled && ready {
            match self.scope_hashes(&settings) {
                Err(e) => error = Some(e.to_string()),
                Ok(hashes) => {
                    if let Some(ports) = self.tls.ensure(true, true, &settings.tls) {
                        let mut config = proto::RedirectConfig {
                            enabled: 1,
                            proxy_pid: std::process::id(),
                            proxy_port_v4: ports.v4,
                            proxy_port_v6: ports.v6,
                            scope: match settings.tls.scope {
                                TlsScope::AllExcept => proto::REDIRECT_ALL_EXCEPT,
                                TlsScope::Only => proto::REDIRECT_ONLY,
                            },
                            port_count: settings.tls.ports.len() as u16,
                            ..proto::RedirectConfig::default()
                        };
                        config.ports[..settings.tls.ports.len()].copy_from_slice(&settings.tls.ports);
                        match backend.set_redirect(config, &hashes) {
                            Ok(()) => redirected = true,
                            Err(e) => error = Some(format!("下发解密范围失败：{e:#}")),
                        }
                    }
                }
            }
        }
        let mut stop_proxy = false;
        if !redirected {
            match backend.set_redirect(proto::RedirectConfig::default(), &[]) {
                Ok(()) => stop_proxy = true,
                Err(e) => {
                    // 仍可能有连接被转过来，不能先关监听端口。
                    error = Some(format!(
                        "{}关闭重定向失败，原范围可能仍在生效：{e:#}",
                        error.map(|s| format!("{s}。")).unwrap_or_default()
                    ));
                }
            }
        }
        let applied = backend.set_config(driver_config(&settings, redirected && settings.tls.block_quic));
        if stop_proxy {
            self.tls.ensure(false, ready, &settings.tls);
        }
        let mut state = self.state.lock();
        if ready && (redirected || stop_proxy) {
            state.redirect_receipt = Some(skynet_ipc::RedirectReceipt {
                confirmed_at: now_ms(),
                scope: redirected.then_some(settings.tls.scope),
                app_count: if redirected { settings.tls.apps.len() as u32 } else { 0 },
                port_count: if redirected { settings.tls.ports.len() as u16 } else { 0 },
            });
        }
        state.redirect_uncertain = !redirected && !stop_proxy;
        state.tls_error = error.clone();
        if let Err(e) = applied {
            error = Some(format!(
                "{}驱动配置未确认：{e:#}",
                error.map(|s| format!("{s}。")).unwrap_or_default()
            ));
        } else {
            state.applied_mode = ready.then_some(settings.mode);
        }
        if error != state.apply_error {
            if let Some(problem) = &error {
                tracing::warn!(%problem, "配置未完全应用");
            }
        }
        state.retry_config = ready && error.is_some();
        state.apply_error = error;
        self.refresh_cache(&mut state);
    }

    fn refresh_cache(&self, state: &mut State) {
        let backend = self.backend();
        let ready = Self::driver_ready(backend.as_ref());
        state.cache_pending = ready && backend.flush_cache().is_err();
        if ready && !state.cache_pending {
            state.flushed_revision = Some(state.rules_revision);
        }
        if state.cache_pending {
            tracing::warn!("驱动缓存刷新失败，将自动重试");
        }
        state.cached_rules.clear();
    }

    // -----------------------------------------------------------------------
    // 驱动事件
    // -----------------------------------------------------------------------

    pub fn handle_event(&self, event: Event) {
        match event {
            Event::Connect(event) => self.on_connect(event),
            Event::FlowEstablished(event) => self.on_flow_established(event),
            Event::FlowStats(stats) => self.on_flow_stats(stats, false),
            Event::FlowClosed(stats) => self.on_flow_stats(stats, true),
            Event::Data(event) => self.on_data(event),
            Event::PendResolved {
                request_id,
                verdict,
                reason,
                ..
            } => self.on_pend_resolved(request_id, verdict, reason),
            Event::Lost { count, .. } => {
                tracing::warn!(count, "驱动事件丢失，活动流跟踪已中断");
                self.push(Push::EventsLost { count });
                // 丢失的关闭事件无法重放，旧关联不可再用。仍待裁决的请求由驱动决定。
                let mut state = self.state.lock();
                self.interrupt_flows(&mut state);
            }
            Event::Unknown { event_type } => tracing::debug!(event_type, "忽略未知类型的事件"),
        }
    }

    fn on_connect(&self, event: ConnectEvent) {
        let now = now_ms();
        let pid = event.process_id as u32;
        let pending = event.action == proto::ACTION_PENDING;
        let need_hash = pending && self.needs_hash.load(Ordering::Relaxed);
        // PID 可能已复用，不能用另一个进程的路径、签名或哈希判定这次请求。
        let app = if complete_path(&event.app_path, event.app_hash) {
            self.apps.app(pid, &event.app_path, need_hash)
        } else {
            unknown_app(pid)
        };
        let backend = self.backend();

        let remote = event.effective_remote();
        let key = ConnKey::of(&event.endpoints);
        let direction = direction_of(&event.endpoints);
        let protocol = Protocol::from_number(event.endpoints.protocol);
        let cache_key = CacheKey {
            app_hash: event.app_hash,
            direction: event.endpoints.direction,
            protocol: event.endpoints.protocol,
            remote,
        };

        let mut state = self.state.lock();
        if pending {
            if state.request_to_prompt.contains_key(&event.request_id) || state.recent_requests.contains_key(&event.request_id) {
                return;
            }
            // 会话内驱动单调分配请求号。只保留最近一段时间，避免流量峰值撑大集合。
            if state.recent_requests.len() >= 65_536 {
                state.recent_requests.clear();
            }
            state.recent_requests.insert(event.request_id, now);
        }
        let host = state.names.lookup(remote.ip()).map(str::to_owned);
        let memo = |action, rule_id| Memo {
            at: now,
            action,
            rule_id,
            remote,
            host: host.clone(),
        };

        match event.action {
            proto::ACTION_OBSERVED => {
                state.memos.insert(key, memo(FlowAction::Observed, None));
            }
            proto::ACTION_ALLOWED_CACHE => {
                let rule_id = state.cached_rules.get(&cache_key).copied();
                if let Some(rule_id) = rule_id {
                    state.rules.record_hit(rule_id, now);
                }
                state.memos.insert(key, memo(FlowAction::Allowed, rule_id));
            }
            proto::ACTION_ALLOWED_FALLBACK => {
                state.memos.insert(key, memo(FlowAction::Allowed, None));
            }
            proto::ACTION_BLOCKED_CACHE => {
                let rule_id = state.cached_rules.get(&cache_key).copied();
                if let Some(rule_id) = rule_id {
                    state.rules.record_hit(rule_id, now);
                }
                self.record_blocked(&mut state, now, pid, app, &event.endpoints, remote, host, rule_id);
            }
            proto::ACTION_BLOCKED_FALLBACK | proto::ACTION_BLOCKED_QUIC => {
                self.record_blocked(&mut state, now, pid, app, &event.endpoints, remote, host, None);
            }
            proto::ACTION_PENDING => {
                let decision = state
                    .rules
                    .decide(&facts_of(&app, direction, protocol, remote, host.as_deref()), now);
                match decision.verdict {
                    Verdict::Allow | Verdict::Block => {
                        let allow = decision.verdict == Verdict::Allow;
                        if let Err(error) =
                            self.send_rule_verdict(&mut state, backend.as_ref(), event.request_id, cache_key, decision)
                        {
                            tracing::debug!(%error, "规则决定未送达");
                            return;
                        }
                        if allow {
                            state.memos.insert(key, memo(FlowAction::Allowed, decision.rule_id));
                        } else {
                            self.record_blocked(
                                &mut state,
                                now,
                                pid,
                                app,
                                &event.endpoints,
                                remote,
                                host,
                                decision.rule_id,
                            );
                        }
                    }
                    // 本机回环连接只听规则的，没有规则就放行，不询问：很多程序在内部用回环
                    // 套接字给自己传消息（curl、Python、Electron……），为它们弹询问只会让人
                    // 无所适从，而放行它们不会让任何数据离开这台机器。
                    // 不让驱动缓存，所以之后加的规则立刻生效。
                    Verdict::Ask if event.flags & proto::EVF_LOOPBACK != 0 && decision.rule_id.is_none() => {
                        if let Err(error) = backend.set_verdict(proto::Verdict {
                            request_id: event.request_id,
                            verdict: proto::VERDICT_ALLOW,
                            cache_scope: proto::CACHE_NONE,
                            reserved: 0,
                            cache_ttl_ms: 0,
                        }) {
                            tracing::debug!(%error, "回环决定未送达");
                            return;
                        }
                        state.memos.insert(key, memo(FlowAction::Allowed, None));
                    }
                    Verdict::Ask => {
                        let prompt_key = PromptKey {
                            app: app.path.to_lowercase(),
                            direction,
                            protocol_number: event.endpoints.protocol,
                            target: host.clone().unwrap_or_else(|| remote.ip().to_string()),
                            port: remote.port(),
                        };
                        let timeout_ms = state.settings.pend_timeout_secs as i64 * 1000;
                        let created_at = timestamp_ms(event.timestamp).min(now);
                        drop(state);
                        let parents = self.apps.parents(pid);
                        let mut state = self.state.lock();
                        if state.request_to_prompt.contains_key(&event.request_id) {
                            return;
                        }
                        let existing = if crate::rules::reliable_identity(&app.path) {
                            state.prompts.iter().find(|(_, p)| {
                                !p.submitting && !p.info.awaiting_driver && p.key == prompt_key
                            }).map(|(id, _)| *id)
                        } else {
                            None
                        };
                        let prompt_id = existing.unwrap_or_else(|| {
                            let id = state.next_prompt_id;
                            state.next_prompt_id += 1;
                            id
                        });
                        let info = PromptInfo {
                            prompt_id,
                            revision: 0,
                            request_count: 1,
                            members: Vec::new(),
                            awaiting_driver: false,
                            created_at,
                            expires_at: created_at + timeout_ms,
                            pid,
                            app,
                            parents,
                            direction,
                            protocol,
                            protocol_number: event.endpoints.protocol,
                            local_ip: event.endpoints.local().ip().to_string(),
                            local_port: event.endpoints.local_port,
                            remote_ip: remote.ip().to_string(),
                            remote_port: remote.port(),
                            remote_host: host.clone(),
                        };
                        state.request_to_prompt.insert(event.request_id, prompt_id);
                        let request = PromptRequest {
                            request_id: event.request_id,
                            snapshot: info.clone(),
                            pid,
                            key,
                            remote,
                            host,
                        };
                        if let Some(prompt) = state.prompts.get_mut(&prompt_id) {
                            prompt.requests.push(request);
                            prompt.rebuild();
                            self.push(Push::Prompt(prompt.info.clone()));
                            return;
                        }
                        state.prompts.insert(prompt_id, Prompt {
                            info: info.clone(),
                            key: prompt_key,
                            submitting: false,
                            previous_answer: None,
                            mixed: false,
                            requests: vec![request],
                        });
                        self.push(Push::Prompt(info));
                    }
                }
            }
            other => tracing::debug!(action = other, "忽略未知动作的连接事件"),
        }
    }

    /// 把规则做出的决定告诉驱动，并在安全的时候让驱动缓存它。
    fn send_rule_verdict(
        &self,
        state: &mut State,
        backend: &dyn Backend,
        request_id: u64,
        cache_key: CacheKey,
        decision: Decision,
    ) -> Result<()> {
        let cache_scope = if decision.host_sensitive || decision.identity_sensitive {
            proto::CACHE_NONE
        } else {
            proto::CACHE_EXACT
        };
        backend.set_verdict(proto::Verdict {
            request_id,
            verdict: if decision.verdict == Verdict::Allow {
                proto::VERDICT_ALLOW
            } else {
                proto::VERDICT_BLOCK
            },
            cache_scope,
            reserved: 0,
            cache_ttl_ms: VERDICT_CACHE_MS,
        })?;
        if cache_scope == proto::CACHE_EXACT {
            if let Some(rule_id) = decision.rule_id {
                if state.cached_rules.len() > 50_000 {
                    state.cached_rules.clear();
                }
                state.cached_rules.insert(cache_key, rule_id);
            }
        }
        Ok(())
    }

    /// 记一条"被拒绝的连接"。短时间内重复的只记一次。
    #[allow(clippy::too_many_arguments)]
    fn record_blocked(
        &self,
        state: &mut State,
        now: i64,
        pid: u32,
        app: AppInfo,
        endpoints: &proto::Endpoints,
        remote: SocketAddr,
        host: Option<String>,
        rule_id: Option<u64>,
    ) {
        let key = BlockedKey {
            app: app.path.to_lowercase(),
            direction: direction_of(endpoints),
            protocol_number: endpoints.protocol,
            remote,
        };
        if state
            .recent_blocked
            .get(&key)
            .is_some_and(|&last| now - last < BLOCKED_DEDUP_MS)
        {
            return;
        }
        state.recent_blocked.insert(key, now);

        let mut info = new_flow(
            self.store.next_flow_id(),
            now,
            pid,
            app,
            endpoints,
            remote,
            host,
            FlowAction::Blocked,
            rule_id,
        );
        info.ended_at = Some(now);
        info.state = FlowState::Closed;
        self.push(Push::FlowOpened(info.clone()));
        state.closed.push(info);
    }

    fn on_flow_established(&self, event: FlowEvent) {
        let pid = event.process_id as u32;
        let backend = self.backend();
        let app = if backend.kind() == "driver" && !complete_path(&event.app_path, event.app_hash) {
            unknown_app(pid)
        } else {
            self.apps.app(pid, &event.app_path, false)
        };
        let key = ConnKey::of(&event.endpoints);
        let started_at = timestamp_ms(event.timestamp);

        let mut state = self.state.lock();
        // 驱动的流编号被复用，而上一条流的结束事件丢了：先把旧的收尾。
        if let Some(stale) = state.flows.remove(&event.flow_id) {
            self.finish_flow(&mut state, event.flow_id, stale, started_at);
        }

        let memo = state.memos.remove(&key);
        let (remote, action, rule_id, host) = match memo {
            Some(memo) => (memo.remote, memo.action, memo.rule_id, memo.host),
            None => {
                let action = match state.applied_mode.unwrap_or(Mode::Monitor) {
                    Mode::Monitor => FlowAction::Observed,
                    Mode::Block => FlowAction::Allowed,
                };
                (event.endpoints.remote(), action, None, None)
            }
        };
        let host = host.or_else(|| state.names.lookup(remote.ip()).map(str::to_owned));
        let mut info = new_flow(
            self.store.next_flow_id(),
            started_at,
            pid,
            app,
            &event.endpoints,
            remote,
            host,
            action,
            rule_id,
        );

        let redirected_key = (event.flags & proto::EVF_REDIRECTED != 0
            && event.endpoints.protocol == proto::IPPROTO_TCP)
            .then_some((
                event.endpoints.local().is_ipv4(),
                event.endpoints.local_port,
            ));
        if let Some(key) = redirected_key {
            self.apply_proxy_mode(key, &mut info);
            state.redirected.insert(key, event.flow_id);
        }
        self.push(Push::FlowOpened(info.clone()));
        state.flows.insert(
            event.flow_id,
            ActiveFlow {
                last_seen: started_at,
                info,
                head: Vec::new(),
                // 只有出站 TCP 流才会有首部数据。
                head_done: event.endpoints.protocol != proto::IPPROTO_TCP
                    || event.endpoints.direction != proto::DIR_OUT,
                redirected_key,
            },
        );
    }

    fn finish_flow(&self, state: &mut State, id: u64, mut flow: ActiveFlow, ended_at: i64) {
        if let Some(key) = flow.redirected_key {
            // 旧流迟到的关闭不能移除同一端口上新流的映射。
            if state.redirected.get(&key) == Some(&id) {
                state.redirected.remove(&key);
                self.apply_proxy_mode(key, &mut flow.info);
            }
        }
        flow.info.state = FlowState::Closed;
        flow.info.ended_at = Some(ended_at.max(flow.info.started_at));
        if let Some(key) = flow.redirected_key {
            if state.closed_redirects.len() < 4096 || state.closed_redirects.contains_key(&key) {
                state.closed_redirects.insert(key, flow.info.clone());
            }
        }
        self.push(Push::FlowClosed(flow.info.clone()));
        state.closed.push(flow.info);
    }

    fn on_flow_stats(&self, stats: EventFlowStats, closed: bool) {
        let mut state = self.state.lock();
        if closed {
            let Some(mut flow) = state.flows.remove(&stats.flow_id) else {
                return;
            };
            flow.info.bytes_out = stats.bytes_out;
            flow.info.bytes_in = stats.bytes_in;
            flow.info.packets_out = stats.packets_out;
            flow.info.packets_in = stats.packets_in;
            self.finish_flow(&mut state, stats.flow_id, flow, timestamp_ms(stats.header.timestamp));
        } else if let Some(flow) = state.flows.get_mut(&stats.flow_id) {
            flow.last_seen = flow.last_seen.max(timestamp_ms(stats.header.timestamp));
            flow.info.bytes_out = stats.bytes_out;
            flow.info.bytes_in = stats.bytes_in;
            flow.info.packets_out = stats.packets_out;
            flow.info.packets_in = stats.packets_in;
            self.push(Push::FlowUpdated(update_of(&flow.info)));
        }
    }

    fn on_data(&self, event: DataEvent) {
        match event.kind {
            proto::DATA_DNS_RESPONSE => {
                if let Some(answer) = parse_dns_datagram(&event.data) {
                    self.state.lock().names.record(&answer);
                }
            }
            proto::DATA_STREAM_HEAD => {
                let mut state = self.state.lock();
                let Some(flow) = state.flows.get_mut(&event.flow_id) else {
                    return;
                };
                flow.last_seen = flow.last_seen.max(timestamp_ms(event.timestamp));
                if flow.head_done || event.direction != proto::DIR_OUT {
                    return;
                }
                // 中间缺了一段就不用再看了。
                if event.offset as usize != flow.head.len() {
                    flow.head_done = true;
                    flow.head = Vec::new();
                    return;
                }
                flow.head.extend_from_slice(&event.data);
                match host_from_stream_head(&flow.head) {
                    HeadHost::Found(host) => {
                        flow.head_done = true;
                        flow.head = Vec::new();
                        // 程序自己报出的名字比按地址猜的可靠。
                        if flow.info.remote_host.as_deref() != Some(host.as_str()) {
                            flow.info.remote_host = Some(host);
                            self.push(Push::FlowUpdated(update_of(&flow.info)));
                        }
                    }
                    HeadHost::None => {
                        flow.head_done = true;
                        flow.head = Vec::new();
                    }
                    HeadHost::NeedMore => {
                        if flow.head.len() >= MAX_HEAD_BYTES {
                            flow.head_done = true;
                            flow.head = Vec::new();
                        }
                    }
                }
            }
            other => tracing::debug!(kind = other, "忽略未知类型的数据事件"),
        }
    }

    /// 驱动自己了结了一个挂起的连接（超时、服务断开过，或者切回了监控模式）。
    fn on_pend_resolved(&self, request_id: u64, verdict: u8, reason: u8) {
        let _serial = self.verdict_lock.lock();
        let now = now_ms();
        let mut state = self.state.lock();
        let Some(prompt_id) = state.request_to_prompt.remove(&request_id) else {
            return;
        };
        let Some(mut prompt) = state.prompts.remove(&prompt_id) else {
            return;
        };
        let allowed = verdict == proto::VERDICT_ALLOW;
        let outcome = match reason {
            proto::RESOLVE_DISCONNECT => PromptOutcome::Disconnected,
            proto::RESOLVE_MODE => PromptOutcome::ModeChanged,
            _ => PromptOutcome::Timeout,
        };
        let Some(index) = prompt.requests.iter().position(|r| r.request_id == request_id) else {
            return;
        };
        let resolved = prompt.requests.remove(index);
        self.settle_request(&mut state, resolved, allowed, None, now);
        prompt.remember_result(allowed);
        // 维持整组超时策略。已经提交过的成员不重发，等待各自的权威结果。
        if !prompt.info.awaiting_driver {
            let mut pending = Vec::new();
            for request in std::mem::take(&mut prompt.requests) {
                if self.send_once(request.request_id, allowed).is_ok() {
                    self.settle_request(&mut state, request, allowed, None, now);
                } else {
                    pending.push(request);
                }
            }
            prompt.requests = pending;
        }
        if prompt.requests.is_empty() {
            self.push(Push::PromptResolved(PromptResolved {
                prompt_id,
                allowed,
                reason: if prompt.mixed { PromptOutcome::Mixed } else { outcome },
            }));
        } else {
            prompt.info.awaiting_driver = true;
            prompt.rebuild();
            self.push(Push::Prompt(prompt.info.clone()));
            state.prompts.insert(prompt_id, prompt);
        }
    }

    /// 仅在未提交时尝试一次兜底拒绝。无回执时不虚构网络结果或拒绝记录。
    fn expire_prompt(&self, state: &mut State, prompt: Prompt, now: i64) {
        let mut unknown = false;
        for request in prompt.requests {
            if !prompt.info.awaiting_driver && self.send_once(request.request_id, false).is_ok() {
                self.settle_request(state, request, false, None, now);
            } else {
                state.request_to_prompt.remove(&request.request_id);
                unknown = true;
            }
        }
        self.push(Push::PromptResolved(PromptResolved {
            prompt_id: prompt.info.prompt_id,
            allowed: false,
            reason: if unknown { PromptOutcome::Unknown } else { PromptOutcome::Timeout },
        }));
    }

    /// 规则变了：看看还在等的询问里有没有现在能直接决定的。
    /// 同一个询问上挂着多条连接时，按各自的远端分别判定；仍需询问的留下。
    fn reevaluate_prompts(&self, state: &mut State, now: i64) {
        let ids: Vec<u64> = state.prompts.keys().copied().collect();
        for id in ids {
            let Some(mut prompt) = state.prompts.remove(&id) else {
                continue;
            };
            if prompt.submitting || prompt.info.awaiting_driver {
                state.prompts.insert(id, prompt);
                continue;
            }
            let mut remaining = Vec::new();
            let mut settled_allow = 0u32;
            let mut settled_block = 0u32;
            for request in prompt.requests.drain(..) {
                let host = request
                    .host
                    .as_deref()
                    .or(prompt.info.remote_host.as_deref());
                let decision = state.rules.peek(
                    &facts_of(
                        &request.snapshot.app,
                        prompt.info.direction,
                        prompt.info.protocol,
                        request.remote,
                        host,
                    ),
                    now,
                );
                match decision.verdict {
                    Verdict::Ask => remaining.push(request),
                    Verdict::Allow | Verdict::Block => {
                        let allow = decision.verdict == Verdict::Allow;
                        if self.send_once(request.request_id, allow).is_err() {
                            remaining.push(request);
                            continue;
                        }
                        if let Some(rule_id) = decision.rule_id {
                            state.rules.record_hit(rule_id, now);
                        }
                        if allow {
                            settled_allow += 1;
                        } else {
                            settled_block += 1;
                        }
                        self.settle_request(state, request, allow, decision.rule_id, now);
                    }
                }
            }
            if remaining.is_empty() {
                if settled_allow + settled_block > 0 {
                    self.push(Push::PromptResolved(PromptResolved {
                        prompt_id: prompt.info.prompt_id,
                        allowed: settled_block == 0,
                        reason: if settled_allow > 0 && settled_block > 0 {
                            PromptOutcome::Mixed
                        } else {
                            PromptOutcome::Rule
                        },
                    }));
                }
            } else {
                prompt.requests = remaining;
                if settled_allow + settled_block != 0 {
                    prompt.rebuild();
                    self.push(Push::Prompt(prompt.info.clone()));
                }
                state.prompts.insert(id, prompt);
            }
        }
    }

    fn send_once(&self, request_id: u64, allow: bool) -> Result<()> {
        self.backend().set_verdict(proto::Verdict {
            request_id,
            verdict: if allow {
                proto::VERDICT_ALLOW
            } else {
                proto::VERDICT_BLOCK
            },
            cache_scope: proto::CACHE_NONE,
            ..Default::default()
        })
    }

    /// 只处理驱动已确认的请求，按成员自己的元数据记账。
    fn settle_request(
        &self,
        state: &mut State,
        request: PromptRequest,
        allow: bool,
        rule_id: Option<u64>,
        now: i64,
    ) {
        let info = &request.snapshot;
        state.request_to_prompt.remove(&request.request_id);
        if allow {
            state.memos.insert(
                request.key,
                Memo {
                    at: now,
                    action: FlowAction::Allowed,
                    rule_id,
                    remote: request.remote,
                    host: request
                        .host
                        .clone()
                        .or_else(|| info.remote_host.clone()),
                },
            );
            return;
        }
        let endpoints = endpoints(
            info.protocol_number,
            match info.direction {
                Direction::Outbound => proto::DIR_OUT,
                Direction::Inbound => proto::DIR_IN,
            },
            request.key.local,
            request.remote,
        );
        self.record_blocked(
            state,
            now,
            request.pid,
            info.app.clone(),
            &endpoints,
            request.remote,
            request
                .host
                .clone()
                .or_else(|| info.remote_host.clone()),
            rule_id,
        );
    }

    /// 规则集有变化之后的统一处理。
    fn rules_changed(&self, state: &mut State, now: i64) {
        self.needs_hash.store(state.rules.needs_sha256(), Ordering::Relaxed);
        state.rules_revision += 1;
        self.refresh_cache(state);
        self.reevaluate_prompts(state, now);
    }

    /// 串行化规则版本；只在原子替换成功后发布，期间旧版本仍处理连接。
    fn edit_rules<T>(&self, edit: impl FnOnce(&mut RuleEngine) -> Result<T, RuleError>) -> Result<T, ApiError> {
        let writer = self.rule_writer.lock();
        let previous = self.state.lock().rules.clone();
        let mut next = previous.clone();
        let result = edit(&mut next)?;
        if next.durable_changed(&previous) {
            next.persist().map_err(ApiError::internal)?;
        } else {
            next.restore_dirty(&previous);
        }
        {
            let mut state = self.state.lock();
            next.merge_hits(&state.rules);
            state.rules = next;
            self.rules_changed(&mut state, now_ms());
        }
        drop(writer);
        self.push_status();
        Ok(result)
    }

    /// 持有 rule_writer。计数落盘失败时保留 dirty，下次定时处理再试。
    fn persist_counts(&self) {
        let mut next = {
            let state = self.state.lock();
            if !state.rules.dirty() {
                return;
            }
            state.rules.clone()
        };
        if let Err(error) = next.persist() {
            tracing::error!(%error, "保存规则计数失败");
            return;
        }
        let mut state = self.state.lock();
        next.merge_hits(&state.rules);
        state.rules = next;
    }

    // -----------------------------------------------------------------------
    // 解密代理的输出
    // -----------------------------------------------------------------------

    /// 代理确定处理方式时即登记。HTTP 写库可能慢于整条短连接。
    /// 先释放小表锁再尝试核心锁，绝不在转发线程等待 state。
    pub(crate) fn note_proxy_connection(&self, conn: &ConnInfo, mode: ConnMode) {
        let key = (conn.client.is_ipv4(), conn.client.port());
        {
            let mut modes = self.proxy_modes.lock();
            if modes.len() >= 4096 && !modes.contains_key(&key) {
                drop(modes);
                self.note_capture_drops(1);
                return;
            }
            modes.insert(key, ProxyMode { conn: conn.clone(), mode, at: Instant::now() });
        }
        if let Some(mut state) = self.state.try_lock() {
            self.update_proxy_mode(&mut state, key);
        }
    }

    fn update_proxy_mode(&self, state: &mut State, key: (bool, u16)) {
        let Some(id) = state.redirected.get(&key) else { return };
        if let Some(flow) = state.flows.get_mut(id) {
            if self.apply_proxy_mode(key, &mut flow.info) {
                self.push(Push::FlowUpdated(update_of(&flow.info)));
            }
        }
    }

    fn apply_proxy_mode(&self, key: (bool, u16), info: &mut FlowInfo) -> bool {
        let mut modes = self.proxy_modes.lock();
        let Some(pending) = modes.get(&key) else { return false };
        if pending.at.elapsed().as_secs() >= 5 || !ProxyMode::matches(info, &pending.conn) {
            return false;
        }
        let pending = modes.remove(&key).unwrap();
        drop(modes);
        info.decrypted |= pending.mode == ConnMode::Decrypted;
        if let Some(name) = pending.conn.server_name {
            info.remote_host = Some(name);
        }
        true
    }

    pub fn handle_proxy_events(&self, events: Vec<ProxyEvent>) {
        let mut records = Vec::new();
        let mut bypassed = false;
        let redact = {
            let state = self.state.lock();
            for event in events {
                match event {
                    ProxyEvent::Exchange(conn, exchange) => {
                        let flow = Self::flow_of(&state, &conn, exchange.started_at_ms).cloned();
                        records.push((conn, *exchange, flow));
                    }
                    ProxyEvent::Bypassed { host, reason, detail } => {
                        tracing::info!(host, ?reason, detail, "域名被加入自动免解密名单");
                        bypassed = true;
                    }
                }
            }
            state.settings.tls.redact_headers
        };

        if !records.is_empty() {
            let records: Vec<HttpRecord> = records
                .into_iter()
                .map(|(conn, exchange, flow)| self.http_record(conn, exchange, flow))
                .collect();
            match self.store.insert_http(records, redact) {
                Ok(summaries) => {
                    for summary in summaries {
                        self.push(Push::HttpCaptured(summary));
                    }
                }
                Err(error) => tracing::error!(error = format!("{error:#}"), "保存明文记录失败"),
            }
        }
        if bypassed {
            self.tls.persist_auto_bypass();
            self.push_status();
        }
    }

    /// 只关联请求发起时仍存活且原始端点和进程都一致的流。
    fn flow_of<'a>(state: &'a State, conn: &ConnInfo, started_at: i64) -> Option<&'a FlowInfo> {
        let key = (conn.client.is_ipv4(), conn.client.port());
        let active = state.redirected.get(&key).and_then(|id| state.flows.get(id));
        active.map(|flow| &flow.info).into_iter()
            .chain(state.closed_redirects.get(&key))
            .find(|flow| {
                flow.started_at <= started_at
                    && flow.ended_at.is_none_or(|end| started_at <= end)
                    && ProxyMode::matches(flow, conn)
            })
    }

    fn http_record(&self, conn: ConnInfo, exchange: Exchange, flow: Option<FlowInfo>) -> HttpRecord {
        let (flow_id, app_path, app_name, flow_host) = match flow {
            Some(flow) => (Some(flow.id), flow.app.path, flow.app.name, flow.remote_host),
            None => {
                // 流已经结束（或者事件丢了）：退回到按进程号查。
                let app = self.apps.app(conn.pid, "", false);
                (None, app.path, app.name, None)
            }
        };
        let host = if !exchange.host.is_empty() {
            exchange.host
        } else {
            conn.server_name
                .or(flow_host)
                .unwrap_or_else(|| conn.remote.ip().to_string())
        };
        let body = |body: Option<skynet_proxy::Body>| {
            body.map(|body| BodyCapture {
                data: body.data,
                size: body.size,
                truncated: body.truncated,
            })
        };
        HttpRecord {
            ts: exchange.started_at_ms,
            flow_id,
            pid: conn.pid,
            app_path,
            app_name,
            protocol: exchange.protocol.to_owned(),
            method: exchange.method,
            host,
            path: exchange.path,
            status: exchange.status,
            request_headers: exchange.request_headers,
            response_headers: exchange.response_headers,
            request_body: body(exchange.request_body),
            response_body: body(exchange.response_body),
            request_bytes: exchange.request_bytes,
            response_bytes: exchange.response_bytes,
            duration_ms: exchange.duration_ms,
            remote_ip: conn.remote.ip().to_string(),
            remote_port: conn.remote.port(),
        }
    }

    // -----------------------------------------------------------------------
    // 定时处理与收尾
    // -----------------------------------------------------------------------

    /// 每秒调用一次。
    pub fn tick(&self, now: i64) {
        let writer = self.rule_writer.lock();
        let (closed, persist_rules, commit_index, mut notify, retry) = {
            let mut state = self.state.lock();
            state.ticks += 1;
            let pending = {
                let mut modes = self.proxy_modes.lock();
                modes.retain(|_, entry| entry.at.elapsed().as_secs() < 5);
                modes.keys().copied().collect::<Vec<_>>()
            };
            for key in pending {
                self.update_proxy_mode(&mut state, key);
            }

            let expired = state.rules.expire(now);
            if expired {
                self.rules_changed(&mut state, now);
            }
            state.closed_redirects.retain(|_, flow| {
                flow.ended_at.is_some_and(|end| now.saturating_sub(end) < 5_000)
            });
            state.memos.retain(|_, memo| now - memo.at < MEMO_TTL_MS);
            state.recent_requests.retain(|_, at| now - *at < 30_000);
            state.recent_blocked.retain(|_, last| now - *last < BLOCKED_DEDUP_MS);

            // 驱动会在超时的时候通知我们；这里是通知丢了时的兜底，所以多等几秒。
            let overdue: Vec<u64> = state
                .prompts
                .iter()
                .filter(|(_, prompt)| !prompt.submitting && now > prompt.info.expires_at + 5_000)
                .map(|(id, _)| *id)
                .collect();
            for id in overdue {
                if let Some(prompt) = state.prompts.remove(&id) {
                    self.expire_prompt(&mut state, prompt, now);
                }
            }
            (
                std::mem::take(&mut state.closed),
                expired || state.ticks % 30 == 0,
                state.ticks % INDEX_COMMIT_TICKS == 0,
                expired,
                state.ticks % 5 == 0 && (state.cache_pending || state.retry_config),
            )
        };
        if persist_rules {
            self.persist_counts();
        }
        drop(writer);
        if retry {
            let _admin = self.admin_lock.lock();
            let mut state = self.state.lock();
            if state.retry_config {
                drop(state);
                self.apply_all();
            } else if state.cache_pending {
                self.refresh_cache(&mut state);
            }
            notify = true;
        }
        if notify {
            self.push_status();
        }

        self.persist_flows(closed, false);
        if commit_index {
            // 没有新记录时这一步什么都不做。
            if let Err(error) = self.store.flush() {
                tracing::error!(error = format!("{error:#}"), "提交全文索引失败");
            }
        }
    }

    fn persist_flows(&self, closed: Vec<FlowInfo>, shutdown: bool) {
        let mut retries = self.flow_retries.lock();
        let mut lost = retries.write(closed, |batch, retry| {
            if retry { self.store.retry_flows(batch) } else { self.store.insert_flows(batch) }
        });
        if shutdown {
            lost += retries.batches.drain(..).map(|(b, _)| b.len() as u64).sum::<u64>();
        }
        if lost > 0 {
            tracing::error!(lost, "连接记录重试耗尽或超过队列上限");
            self.push(Push::EventsLost { count: lost });
        }
    }

    /// 服务退出前调用：停止解密，把还活动的流按"此刻结束"记下来，所有东西落盘。
    pub fn shutdown(&self) {
        let _admin = self.admin_lock.lock();
        let backend = self.backend();
        if let Err(error) = backend.set_redirect(proto::RedirectConfig::default(), &[]) {
            tracing::warn!(error = format!("{error:#}"), "关闭重定向失败");
        }
        self.tls.stop();

        let writer = self.rule_writer.lock();
        self.persist_counts();
        drop(writer);
        let now = now_ms();
        let closed = {
            let mut state = self.state.lock();
            for (id, flow) in std::mem::take(&mut state.flows) {
                self.finish_flow(&mut state, id, flow, now);
            }
            std::mem::take(&mut state.closed)
        };
        self.persist_flows(closed, true);
        if let Err(error) = self.store.flush() {
            tracing::error!(error = format!("{error:#}"), "提交全文索引失败");
        }
    }

    /// 按保留策略清理一次。
    pub fn run_retention(&self) -> Result<StoreStatus> {
        let retention = self.state.lock().settings.retention.clone();
        let report = self.store.run_retention(&retention, now_ms())?;
        tracing::info!(?report, "按保留策略清理完成");
        *self.store_status.lock() = None;
        self.store.status()
    }

    // -----------------------------------------------------------------------
    // 接口
    // -----------------------------------------------------------------------

    pub fn status(&self) -> Status {
        let backend = self.backend();
        let (
            active_flows,
            pending_prompts,
            mode,
            apply_error,
            cache_pending,
            rules_revision,
            flushed_revision,
            redirect_receipt,
        ) = {
            let state = self.state.lock();
            (
                state.flows.len() as u64,
                state.prompts.len() as u64,
                state.applied_mode.unwrap_or(Mode::Monitor),
                state.apply_error.clone(),
                state.cache_pending,
                state.rules_revision,
                state.flushed_revision,
                state.redirect_receipt,
            )
        };
        let store = {
            let mut cached = self.store_status.lock();
            match &*cached {
                Some((at, status)) if at.elapsed().as_secs() < 5 => status.clone(),
                _ => {
                    let status = self.store.status().unwrap_or_default();
                    *cached = Some((Instant::now(), status.clone()));
                    status
                }
            }
        };
        Status {
            service_version: env!("CARGO_PKG_VERSION").to_owned(),
            backend: backend.kind().to_owned(),
            driver_connected: Self::driver_ready(backend.as_ref()),
            driver_version: backend
                .driver_version()
                .map(|version| format!("{}.{}", version >> 16, version & 0xFFFF)),
            driver_stats: backend.stats().map(|stats| DriverStats {
                events_queued: stats.events_queued,
                events_dropped: stats.events_dropped,
                connects_seen: stats.connects_seen,
                pends_started: stats.pends_started,
                pends_timed_out: stats.pends_timed_out,
                pends_failed: stats.pends_failed,
                cache_hits: stats.cache_hits,
                flows_total: stats.flows_total,
                flows_active: stats.flows_active,
                redirects: stats.redirects,
                pending_now: stats.pending_now,
            }),
            mode: if Self::driver_ready(backend.as_ref()) {
                mode
            } else {
                Mode::Monitor
            },
            apply_error,
            cache_pending,
            rules_revision,
            flushed_revision,
            redirect_receipt,
            tls: self.tls_status(),
            active_flows,
            pending_prompts,
            uptime_secs: self.started.elapsed().as_secs(),
            store,
        }
    }

    fn push_status(&self) {
        if self.hub.receiver_count() > 0 {
            self.push(Push::StatusChanged(self.status()));
        }
    }

    pub fn settings(&self) -> Settings {
        self.state.lock().settings.clone()
    }

    pub fn set_settings(&self, settings: Settings) -> Result<Settings, ApiError> {
        let _admin = self.admin_lock.lock();
        let settings = crate::settings::normalize(settings);
        crate::settings::validate_scope(&settings).map_err(|e| ApiError::bad_request(e.to_string()))?;
        if settings.tls.enabled && settings.tls.scope == TlsScope::Only {
            self.scope_hashes(&settings)
                .map_err(|e| ApiError::bad_request(e.to_string()))?;
        }
        crate::settings::save(&self.paths.settings, &settings).map_err(ApiError::internal)?;
        self.state.lock().settings = settings.clone();
        self.apply_all();
        self.push_status();
        Ok(settings)
    }

    /// 当前活动的流，新的在前。
    pub fn active_flows(&self) -> Vec<FlowInfo> {
        let mut flows: Vec<FlowInfo> = self
            .state
            .lock()
            .flows
            .values()
            .map(|flow| flow.info.clone())
            .collect();
        flows.sort_by(|a, b| b.id.cmp(&a.id));
        flows
    }

    pub fn prompts(&self) -> Vec<PromptInfo> {
        self.state
            .lock()
            .prompts
            .values()
            .map(|prompt| prompt.info.clone())
            .collect()
    }

    pub fn resolve_prompt(&self, answer: PromptAnswer) -> Result<(), ApiError> {
        let epoch = self.epoch.read();
        let serial = self.verdict_lock.lock();
        let now = now_ms();
        let mut state = self.state.lock();
        let prompt = state.prompts.get_mut(&answer.prompt_id)
            .ok_or_else(|| ApiError::not_found("这个询问已经结束了"))?;
        if prompt.info.revision != answer.revision {
            self.push(Push::Prompt(prompt.info.clone()));
            return Err(ApiError { code: "stale_prompt", message: "连接成员已变化，请重新核对后回答".into() });
        }
        if prompt.info.awaiting_driver || prompt.submitting {
            return Err(ApiError::unavailable("正在等待驱动确认，不能重复回答"));
        }
        if now >= prompt.info.expires_at {
            return Err(ApiError::unavailable("预计截止时间已过，等待驱动的最终结果"));
        }
        prompt.submitting = true;
        let ids: Vec<_> = prompt.requests.iter().map(|r| r.request_id).collect();
        drop(state);

        // 固定会话，释放状态锁后提交。驱动已移除的请求不会被误判为成功。
        let results: Vec<_> = ids.iter().map(|&id| self.send_once(id, answer.allow)).collect();
        let mut state = self.state.lock();
        let mut prompt = state.prompts.remove(&answer.prompt_id)
            .ok_or_else(|| ApiError::not_found("询问已结束"))?;
        prompt.submitting = false;
        let mut ended = false;
        for (request, result) in std::mem::take(&mut prompt.requests).into_iter().zip(results) {
            if let Err(error) = result {
                ended |= error.downcast_ref::<std::io::Error>().and_then(|e| e.raw_os_error()) == Some(1168);
                prompt.requests.push(request);
            } else {
                prompt.remember_result(answer.allow);
                self.settle_request(&mut state, request, answer.allow, None, now);
            }
        }
        if !prompt.requests.is_empty() {
            prompt.info.awaiting_driver = true;
            prompt.rebuild();
            self.push(Push::Prompt(prompt.info.clone()));
            state.prompts.insert(answer.prompt_id, prompt);
            return Err(ApiError::unavailable(if ended {
                "请求已结束，等待驱动的最终结果，未生成规则"
            } else {
                "驱动未确认全部请求，未生成规则"
            }));
        }
        self.push(Push::PromptResolved(PromptResolved {
            prompt_id: answer.prompt_id,
            allowed: answer.allow,
            reason: PromptOutcome::Answered,
        }));
        drop(state);
        drop(serial);
        drop(epoch);

        if answer.duration != RememberDuration::Once {
            let rule = rule_from_answer(&prompt.info, &answer, now);
            self.save_rule(rule).map_err(|e| ApiError {
                code: "remember_failed",
                message: format!("驱动已接受本次决定，规则未保存：{}", e.message),
            })?;
        }
        Ok(())
    }

    pub fn rules(&self) -> Vec<Rule> {
        self.state.lock().rules.list()
    }

    pub fn save_rule(&self, rule: Rule) -> Result<Rule, ApiError> {
        self.edit_rules(|rules| rules.save_rule(rule, now_ms()))
    }

    pub fn delete_rule(&self, id: u64) -> Result<(), ApiError> {
        self.edit_rules(|rules| rules.delete(id))
    }

    pub fn tls_status(&self) -> TlsStatus {
        let backend = self.backend();
        let (enabled, problem, uncertain) = {
            let state = self.state.lock();
            (
                state.settings.tls.enabled,
                state.tls_error.clone(),
                state.redirect_uncertain,
            )
        };
        let mut status = self.tls.status(enabled, Self::driver_ready(backend.as_ref()));
        status.redirect_uncertain = uncertain;
        if problem.is_some() {
            status.active = false;
            status.inactive_reason = problem;
        }
        status
    }

    pub fn install_ca(&self) -> Result<TlsStatus, ApiError> {
        let _admin = self.admin_lock.lock();
        self.tls.install_ca().map_err(ApiError::internal)?;
        self.apply_all();
        self.push_status();
        Ok(self.tls_status())
    }

    /// 关闭解密、把根证书从系统信任库移除并删除它。
    pub fn uninstall_ca(&self) -> Result<TlsStatus, ApiError> {
        let _admin = self.admin_lock.lock();
        let mut settings = self.settings();
        settings.tls.enabled = false;
        crate::settings::save(&self.paths.settings, &settings).map_err(ApiError::internal)?;
        self.state.lock().settings = settings;
        // 先让驱动停止重定向、停掉代理，再动证书。
        self.apply_all();
        let problem = self.state.lock().tls_error.clone();
        if let Some(problem) = problem {
            self.push_status();
            return Err(ApiError::unavailable(problem));
        }
        let result = self.tls.uninstall_ca().map_err(ApiError::internal);
        self.push_status();
        result.map(|()| self.tls_status())
    }

    pub fn export_ca(&self) -> Result<String, ApiError> {
        self.tls.export_ca().map_err(|error| ApiError::not_found(format!("{error:#}")))
    }

    pub fn clear_auto_bypass(&self, host: Option<&str>) -> TlsStatus {
        self.tls.clear_auto_bypass(host);
        self.push_status();
        self.tls_status()
    }
}

fn unknown_app(pid: u32) -> AppInfo {
    AppInfo {
        name: format!("进程 {pid}"),
        ..AppInfo::default()
    }
}

fn complete_path(path: &str, hash: u64) -> bool {
    !path.is_empty()
        && !path.contains('\u{fffd}')
        && (path.len() < proto::MAX_APP_PATH_BYTES / 2
            || path.encode_utf16().count() * 2 < proto::MAX_APP_PATH_BYTES
            || hash == proto::hash_app_id(path))
}

/// 把用户对一次询问的回答变成一条规则。
fn rule_from_answer(info: &PromptInfo, answer: &PromptAnswer, now: i64) -> Rule {
    let target = info.remote_host.clone().unwrap_or_else(|| info.remote_ip.clone());
    let verb = if answer.allow { "允许" } else { "拦截" };
    let arrow = match info.direction {
        Direction::Outbound => "→",
        Direction::Inbound => "←",
    };
    let mut rule = Rule {
        enabled: true,
        action: if answer.allow {
            RuleAction::Allow
        } else {
            RuleAction::Block
        },
        app_path: Some(info.app.path.clone()),
        from_prompt: true,
        direction: Some(info.direction),
        ..Rule::default()
    };
    let with_destination = |rule: &mut Rule| match &info.remote_host {
        Some(host) => rule.remote_host = Some(host.clone()),
        None => rule.remote_ip = Some(info.remote_ip.clone()),
    };
    match answer.scope {
        RememberScope::Destination => {
            with_destination(&mut rule);
            rule.protocol = Some(info.protocol);
            rule.remote_ports = Some(info.remote_port.to_string());
            rule.name = format!("{verb} {} {arrow} {target}:{}", info.app.name, info.remote_port);
        }
        RememberScope::Host => {
            with_destination(&mut rule);
            rule.name = format!("{verb} {} {arrow} {target}", info.app.name);
        }
        RememberScope::App => {
            rule.name = format!(
                "{verb} {} 的所有{}连接",
                info.app.name,
                match info.direction {
                    Direction::Outbound => "出站",
                    Direction::Inbound => "入站",
                }
            );
        }
    }
    match answer.duration {
        RememberDuration::Once | RememberDuration::Forever => {}
        RememberDuration::Minutes15 => rule.expires_at = Some(now + 15 * 60 * 1000),
        RememberDuration::Hour1 => rule.expires_at = Some(now + 60 * 60 * 1000),
        RememberDuration::Session => rule.session_only = true,
    }
    rule
}

/// 没有更多信息时，用路径拼出一个最基本的 [`AppInfo`]。
pub fn bare_app(path: &str) -> AppInfo {
    AppInfo {
        path: path.to_owned(),
        name: file_name(path),
        ..AppInfo::default()
    }
}

/// 供测试和无驱动模式使用：把 [`IpAddr`] 和端口填进 [`proto::Endpoints`]。
pub fn endpoints(protocol: u8, direction: u8, local: SocketAddr, remote: SocketAddr) -> proto::Endpoints {
    let (family, local_addr) = proto::ip_to_bytes(local.ip());
    let (_, remote_addr) = proto::ip_to_bytes(match (local.ip(), remote.ip()) {
        // 两端地址族不一致时（不应该发生）按本地的来，至少不会读错位。
        (IpAddr::V4(_), IpAddr::V6(v6)) => v6.to_ipv4_mapped().map_or(remote.ip(), IpAddr::V4),
        _ => remote.ip(),
    });
    proto::Endpoints {
        local_addr,
        remote_addr,
        local_port: local.port(),
        remote_port: remote.port(),
        family,
        protocol,
        direction,
        reserved: 0,
    }
}

#[cfg(test)]
#[path = "core_tests.rs"]
pub(crate) mod tests;
