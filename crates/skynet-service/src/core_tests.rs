//! 核心状态机的测试。驱动、进程信息和证书存储都换成了内存里的替身，
//! 不加载驱动，不改动系统。

use std::sync::atomic::AtomicUsize;

use skynet_ipc::{FlowQuery, HttpQuery};
use tempfile::TempDir;

use super::*;
use crate::tls::testing::{deps, Fakes, NullSink};

// ---------------------------------------------------------------------------
// 替身
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Verdict,
    Config,
    Flush,
    Redirect(bool),
}

struct FakeBackend {
    failures: Mutex<std::collections::VecDeque<Operation>>,
    calls: Mutex<Vec<Operation>>,
    kind: &'static str,
    connected: AtomicBool,
    verdicts: Mutex<Vec<proto::Verdict>>,
    configs: Mutex<Vec<proto::Config>>,
    redirects: Mutex<Vec<(proto::RedirectConfig, Vec<u64>)>>,
    flushes: AtomicUsize,
}

impl FakeBackend {
    fn attempt(&self, op: Operation) -> Result<()> {
        self.calls.lock().push(op);
        let mut queue = self.failures.lock();
        if queue.front() == Some(&op) {
            queue.pop_front();
            anyhow::bail!("injected failure: {op:?}");
        }
        Ok(())
    }

    fn new(kind: &'static str) -> Arc<FakeBackend> {
        Arc::new(FakeBackend {
            failures: Mutex::default(),
            calls: Mutex::default(),
            kind,
            connected: AtomicBool::new(true),
            verdicts: Mutex::new(Vec::new()),
            configs: Mutex::new(Vec::new()),
            redirects: Mutex::new(Vec::new()),
            flushes: AtomicUsize::new(0),
        })
    }

    fn take_verdicts(&self) -> Vec<proto::Verdict> {
        std::mem::take(&mut self.verdicts.lock())
    }

    fn last_config(&self) -> proto::Config {
        *self.configs.lock().last().expect("应当下发过配置")
    }

    fn last_redirect(&self) -> (proto::RedirectConfig, Vec<u64>) {
        self.redirects.lock().last().cloned().expect("应当下发过重定向配置")
    }
}

impl Backend for FakeBackend {
    fn kind(&self) -> &'static str {
        self.kind
    }
    fn connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
    fn driver_version(&self) -> Option<u32> {
        Some(0x0001_0002)
    }
    fn stats(&self) -> Option<proto::Stats> {
        None
    }
    fn set_verdict(&self, verdict: proto::Verdict) -> Result<()> {
        self.attempt(Operation::Verdict)?;
        self.verdicts.lock().push(verdict);
        Ok(())
    }
    fn flush_cache(&self) -> Result<()> {
        self.attempt(Operation::Flush)?;
        self.flushes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn set_config(&self, config: proto::Config) -> Result<()> {
        self.attempt(Operation::Config)?;
        self.configs.lock().push(config);
        Ok(())
    }
    fn set_redirect(&self, config: proto::RedirectConfig, app_hashes: &[u64]) -> Result<()> {
        self.attempt(Operation::Redirect(config.enabled != 0))?;
        self.redirects.lock().push((config, app_hashes.to_vec()));
        Ok(())
    }
}

/// 假的进程信息：把 `\device\harddiskvolume1\...` 当成 `C:\...`。
struct FakeApps;

const VOLUME: &str = r"\device\harddiskvolume1";

impl AppResolver for FakeApps {
    fn app(&self, pid: u32, nt_path: &str, need_hash: bool) -> AppInfo {
        let path = match nt_path.strip_prefix(VOLUME) {
            Some(rest) => format!("C:{rest}"),
            None if nt_path.is_empty() => format!(r"C:\by-pid\{pid}.exe"),
            None => nt_path.to_owned(),
        };
        AppInfo {
            sha256: need_hash.then(|| "ab".repeat(32)),
            ..bare_app(&path)
        }
    }
    fn parents(&self, _pid: u32) -> Vec<ProcessRef> {
        vec![ProcessRef {
            pid: 4321,
            name: "explorer.exe".into(),
            path: Some(r"C:\Windows\explorer.exe".into()),
        }]
    }
    fn app_hash(&self, dos_path: &str) -> Option<u64> {
        let rest = dos_path.strip_prefix("C:")?;
        Some(proto::hash_app_id(&format!("{VOLUME}{rest}")))
    }
}

pub(crate) struct Harness {
    pub(crate) core: Arc<Core>,
    backend: Arc<FakeBackend>,
    pushes: broadcast::Receiver<Arc<Push>>,
    fakes: Fakes,
    dir: TempDir,
    _runtime: tokio::runtime::Runtime,
}

impl Harness {
    pub(crate) fn new(settings: Settings) -> Harness {
        Harness::with_backend(settings, "driver")
    }

    fn with_backend(settings: Settings, kind: &'static str) -> Harness {
        Self::with_seed(settings, kind, &[])
    }

    fn with_seed(settings: Settings, kind: &'static str, names: &[crate::names::DnsAnswer]) -> Harness {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        let store = Arc::new(Store::open(&paths.store).unwrap());
        let (deps, fakes) = deps(runtime.handle().clone());
        let tls = TlsManager::new(&paths.ca, deps, Arc::new(NullSink));
        let rules = RuleEngine::load(&paths.rules).unwrap();
        let core = Core::new(paths, store, Arc::new(FakeApps), tls, settings, rules);
        core.seed_names(names);
        let pushes = core.subscribe();
        let backend = FakeBackend::new(kind);
        core.set_backend(backend.clone());
        let mut harness = Harness {
            core,
            backend,
            pushes,
            fakes,
            dir,
            _runtime: runtime,
        };
        harness.drain();
        harness
    }

    /// 取走到目前为止的所有推送。
    fn drain(&mut self) -> Vec<Push> {
        let mut pushes = Vec::new();
        while let Ok(push) = self.pushes.try_recv() {
            pushes.push((*push).clone());
        }
        pushes
    }

    /// 把结束的流写进存储，然后查出全部历史记录（旧的在前）。
    fn stored_flows(&self) -> Vec<FlowInfo> {
        self.core.tick(now_ms());
        let mut rows = self.core.store().query_flows(&FlowQuery::default()).unwrap().rows;
        rows.sort_by_key(|flow| flow.id);
        rows
    }
}

fn block_mode() -> Settings {
    Settings {
        mode: Mode::Block,
        ..Settings::default()
    }
}

pub(crate) const BROWSER: &str = r"\device\harddiskvolume1\apps\browser.exe";
const BROWSER_DOS: &str = r"C:\apps\browser.exe";

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

pub(crate) fn tcp_out(local: &str, remote: &str) -> proto::Endpoints {
    endpoints(proto::IPPROTO_TCP, proto::DIR_OUT, addr(local), addr(remote))
}

fn connect(action: u8, request_id: u64, app: &str, endpoints: proto::Endpoints) -> Event {
    connect_pid(action, request_id, 100, app, endpoints)
}

fn connect_pid(
    action: u8,
    request_id: u64,
    process_id: u32,
    app: &str,
    endpoints: proto::Endpoints,
) -> Event {
    Event::Connect(ConnectEvent {
        timestamp: 0,
        flags: 0,
        request_id,
        process_id: u64::from(process_id),
        app_hash: proto::hash_app_id(app),
        endpoints,
        original_remote: None,
        action,
        app_path: app.to_owned(),
    })
}

pub(crate) fn established(flow_id: u64, app: &str, endpoints: proto::Endpoints) -> Event {
    Event::FlowEstablished(FlowEvent {
        timestamp: 0,
        flags: 0,
        flow_id,
        process_id: 100,
        app_hash: proto::hash_app_id(app),
        endpoints,
        app_path: app.to_owned(),
    })
}

fn stats(flow_id: u64, bytes_out: u64, bytes_in: u64) -> EventFlowStats {
    EventFlowStats {
        flow_id,
        bytes_out,
        bytes_in,
        packets_out: bytes_out / 100,
        packets_in: bytes_in / 100,
        ..EventFlowStats::default()
    }
}

fn allow_rule(app: &str) -> Rule {
    Rule {
        name: "测试".into(),
        enabled: true,
        action: RuleAction::Allow,
        app_path: Some(app.into()),
        ..Rule::default()
    }
}

/// 一个最小的 DNS 应答：`name` 有一条 A 记录。
fn dns_response(name: &str, address: [u8; 4]) -> Vec<u8> {
    let mut packet = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    // 应答：指向问题里名字的压缩指针，类型 A，类 IN，TTL 60，4 字节地址。
    packet.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    packet.extend_from_slice(&address);
    packet
}

fn dns_event(name: &str, address: [u8; 4]) -> Event {
    Event::Data(DataEvent {
        timestamp: 0,
        flow_id: 0,
        offset: 0,
        direction: proto::DIR_IN,
        kind: proto::DATA_DNS_RESPONSE,
        data: dns_response(name, address),
    })
}

fn prompt_of(pushes: &[Push]) -> Vec<PromptInfo> {
    pushes
        .iter()
        .filter_map(|push| match push {
            Push::Prompt(info) => Some(info.clone()),
            _ => None,
        })
        .collect()
}

fn resolved_of(pushes: &[Push]) -> Vec<PromptResolved> {
    pushes
        .iter()
        .filter_map(|push| match push {
            Push::PromptResolved(resolved) => Some(resolved.clone()),
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 监控
// ---------------------------------------------------------------------------

#[test]
fn monitor_mode_records_a_flow_from_start_to_end() {
    let mut harness = Harness::new(Settings::default());
    let endpoints = tcp_out("192.168.1.5:50000", "93.184.216.34:443");

    harness.core.handle_event(connect(proto::ACTION_OBSERVED, 0, BROWSER, endpoints));
    harness.core.handle_event(established(7, BROWSER, endpoints));

    let status = harness.core.status();
    assert_eq!(status.mode, Mode::Monitor);
    assert!(status.driver_connected);
    assert_eq!(status.driver_version.as_deref(), Some("1.2"));
    assert_eq!(status.active_flows, 1);

    let active = harness.core.active_flows();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].app.path, BROWSER_DOS);
    assert_eq!(active[0].app.name, "browser.exe");
    assert_eq!(active[0].action, FlowAction::Observed);
    assert_eq!((active[0].remote_ip.as_str(), active[0].remote_port), ("93.184.216.34", 443));
    assert_eq!(active[0].direction, Direction::Outbound);
    assert_eq!(active[0].protocol, Protocol::Tcp);

    harness.core.handle_event(Event::FlowStats(stats(7, 1000, 5000)));
    harness.core.handle_event(Event::FlowClosed(stats(7, 1200, 9000)));
    assert!(harness.core.active_flows().is_empty());

    let pushes = harness.drain();
    assert!(matches!(&pushes[0], Push::FlowOpened(flow) if flow.state == FlowState::Active));
    assert!(matches!(&pushes[1], Push::FlowUpdated(update) if update.bytes_in == 5000));
    assert!(matches!(&pushes[2], Push::FlowClosed(flow) if flow.bytes_in == 9000 && flow.state == FlowState::Closed));
    assert_eq!(pushes.len(), 3);
    assert!(harness.backend.take_verdicts().is_empty(), "监控模式不下发任何决定");

    let stored = harness.stored_flows();
    assert_eq!(stored.len(), 1);
    assert_eq!((stored[0].bytes_out, stored[0].bytes_in), (1200, 9000));
    assert_eq!(stored[0].packets_in, 90);
    assert!(stored[0].ended_at.is_some());
    assert_eq!(stored[0].app.path, BROWSER_DOS);
}

#[test]
fn without_a_driver_the_mode_is_always_monitor() {
    let harness = Harness::with_backend(block_mode(), "iphlp");
    let status = harness.core.status();
    assert_eq!(status.backend, "iphlp");
    assert!(!status.driver_connected);
    assert_eq!(status.mode, Mode::Monitor, "没有驱动就拦不住，不能显示成阻止模式");

    // 连接表给不出程序路径，只有进程号。
    harness
        .core
        .handle_event(established(1, "", tcp_out("10.0.0.2:40000", "1.1.1.1:443")));
    let flows = harness.core.active_flows();
    assert_eq!(flows[0].action, FlowAction::Observed);
    assert_eq!(flows[0].app.path, r"C:\by-pid\100.exe");
}

#[test]
fn a_reused_flow_id_closes_the_stale_flow() {
    let mut harness = Harness::new(Settings::default());
    harness
        .core
        .handle_event(established(5, BROWSER, tcp_out("10.0.0.2:40000", "1.1.1.1:443")));
    harness
        .core
        .handle_event(established(5, BROWSER, tcp_out("10.0.0.2:40001", "1.1.1.1:443")));
    assert_eq!(harness.core.active_flows().len(), 1);
    let closed = harness
        .drain()
        .iter()
        .filter(|push| matches!(push, Push::FlowClosed(_)))
        .count();
    assert_eq!(closed, 1);
    assert_eq!(harness.stored_flows().len(), 1);
}

#[test]
fn shutdown_persists_flows_that_are_still_open() {
    let harness = Harness::new(Settings::default());
    harness
        .core
        .handle_event(established(1, BROWSER, tcp_out("10.0.0.2:40000", "1.1.1.1:443")));
    harness.core.handle_event(Event::FlowStats(stats(1, 300, 400)));
    harness.core.shutdown();

    let rows = harness.core.store().query_flows(&FlowQuery::default()).unwrap().rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].bytes_in, 400);
    assert_eq!(rows[0].state, FlowState::Closed);
    // 再调一次不会重复写。
    harness.core.shutdown();
    assert_eq!(harness.core.store().query_flows(&FlowQuery::default()).unwrap().total, 1);
}

// ---------------------------------------------------------------------------
// 规则判定
// ---------------------------------------------------------------------------

#[test]
fn a_matching_rule_decides_without_asking_and_is_cached_by_the_driver() {
    let mut harness = Harness::new(block_mode());
    let rule = harness.core.save_rule(allow_rule(BROWSER_DOS)).unwrap();
    let endpoints = tcp_out("192.168.1.5:50000", "93.184.216.34:443");

    harness.core.handle_event(connect(proto::ACTION_PENDING, 11, BROWSER, endpoints));
    let verdicts = harness.backend.take_verdicts();
    assert_eq!(
        verdicts,
        vec![proto::Verdict {
            request_id: 11,
            verdict: proto::VERDICT_ALLOW,
            cache_scope: proto::CACHE_EXACT,
            reserved: 0,
            cache_ttl_ms: 60_000,
        }]
    );
    assert!(prompt_of(&harness.drain()).is_empty());

    harness.core.handle_event(established(1, BROWSER, endpoints));
    let flow = &harness.core.active_flows()[0];
    assert_eq!((flow.action, flow.rule_id), (FlowAction::Allowed, Some(rule.id)));

    // 下一条相同的连接由驱动的缓存直接放行：仍然算在这条规则头上。
    let second = tcp_out("192.168.1.5:50001", "93.184.216.34:443");
    harness
        .core
        .handle_event(connect(proto::ACTION_ALLOWED_CACHE, 0, BROWSER, second));
    harness.core.handle_event(established(2, BROWSER, second));
    let flows = harness.core.active_flows();
    assert_eq!(flows[0].rule_id, Some(rule.id));
    assert!(harness.backend.take_verdicts().is_empty());

    let rules = harness.core.rules();
    assert_eq!(rules.iter().find(|r| r.id == rule.id).unwrap().hits, 2);
}

#[test]
fn default_loopback_is_exempt_and_explicit_block_applies() {
    let mut harness = Harness::new(block_mode());
    let endpoints = tcp_out("127.0.0.1:50000", "127.0.0.1:50001");
    let loopback = |request_id: u64| {
        let Event::Connect(mut event) = connect(proto::ACTION_PENDING, request_id, BROWSER, endpoints) else {
            unreachable!()
        };
        event.flags = proto::EVF_LOOPBACK;
        Event::Connect(event)
    };

    // 没有规则：放行，不询问，也不让驱动缓存。
    harness.core.handle_event(loopback(31));
    assert_eq!(
        harness.backend.take_verdicts(),
        vec![proto::Verdict {
            request_id: 31,
            verdict: proto::VERDICT_ALLOW,
            cache_scope: proto::CACHE_NONE,
            reserved: 0,
            cache_ttl_ms: 0,
        }]
    );
    assert!(prompt_of(&harness.drain()).is_empty());
    assert!(harness.core.prompts().is_empty());

    // 有规则：照规则办。
    harness
        .core
        .save_rule(Rule {
            name: "不许连本机".into(),
            enabled: true,
            action: RuleAction::Block,
            app_path: Some(BROWSER_DOS.into()),
            remote_ip: Some("127.0.0.0/8".into()),
            ..Rule::default()
        })
        .unwrap();
    harness.core.handle_event(loopback(32));
    let verdicts = harness.backend.take_verdicts();
    assert_eq!((verdicts[0].request_id, verdicts[0].verdict), (32, proto::VERDICT_BLOCK));

    // 同一个程序连外面的地址，照常询问。
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        33,
        BROWSER,
        tcp_out("192.168.1.5:50002", "93.184.216.34:443"),
    ));
    assert!(harness.backend.take_verdicts().is_empty());
    assert_eq!(prompt_of(&harness.drain()).len(), 1);
}

#[test]
fn rule_changes_flush_the_driver_cache() {
    let harness = Harness::new(block_mode());
    let before = harness.backend.flushes.load(Ordering::SeqCst);
    let rule = harness.core.save_rule(allow_rule(BROWSER_DOS)).unwrap();
    assert_eq!(harness.backend.flushes.load(Ordering::SeqCst), before + 1);
    harness.core.delete_rule(rule.id).unwrap();
    assert_eq!(harness.backend.flushes.load(Ordering::SeqCst), before + 2);

    // 删掉之后，缓存命中不会再被算到一条已经不存在的规则头上。
    let endpoints = tcp_out("192.168.1.5:50000", "93.184.216.34:443");
    harness
        .core
        .handle_event(connect(proto::ACTION_ALLOWED_CACHE, 0, BROWSER, endpoints));
    harness.core.handle_event(established(1, BROWSER, endpoints));
    assert_eq!(harness.core.active_flows()[0].rule_id, None);

    assert_eq!(harness.core.delete_rule(rule.id).unwrap_err().code, "not_found");
    assert_eq!(harness.core.delete_rule(1).unwrap_err().code, "bad_request", "内置规则不能删");
}

#[test]
fn driver_loss_notifies_once_and_ends_tracking_without_inventing_a_close() {
    let mut h = Harness::new(Settings::default());
    let ep = tcp_out("192.0.2.11:50000", "192.0.2.10:443");
    h.core.handle_event(established(7, BROWSER, ep));
    h.drain();
    h.core.handle_event(Event::Lost { timestamp: 0, count: 84 });
    assert!(h.core.active_flows().is_empty());
    let pushes = h.drain();
    assert!(matches!(
        pushes.as_slice(),
        [Push::EventsLost { count: 84 }, Push::FlowClosed(flow)]
            if flow.state == FlowState::Interrupted
    ));
    h.core.handle_event(Event::FlowClosed(stats(7, 1, 2)));
    h.core.tick(now_ms());
    let stored = h.stored_flows();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].state, FlowState::Interrupted);
}

#[test]
fn startup_dns_seed_survives_first_attach_but_not_backend_replacement() {
    let seed = crate::names::DnsAnswer {
        name: "alpha.e.test".into(),
        addresses: vec!["192.0.2.10".parse().unwrap()],
    };
    let h = Harness::with_seed(block_mode(), "driver", &[seed]);
    h.core.save_rule(Rule {
        name: "test domain".into(),
        enabled: true,
        action: RuleAction::Block,
        remote_host: Some("alpha.e.test".into()),
        ..Rule::default()
    }).unwrap();
    let request = |id| connect(
        proto::ACTION_PENDING, id, BROWSER, tcp_out("192.0.2.11:50000", "192.0.2.10:443"),
    );
    h.core.handle_event(request(1));
    let results = h.backend.take_verdicts();
    assert_eq!(results.len(), 1, "first request must see the Windows DNS cache");
    assert_eq!(results[0].verdict, proto::VERDICT_BLOCK);

    let fresh = FakeBackend::new("driver");
    h.core.set_backend(fresh.clone());
    h.core.handle_event(request(2));
    assert!(fresh.take_verdicts().is_empty());
    assert_eq!(h.core.prompts().len(), 1, "do not carry stale mappings between backends");
}

#[test]
fn host_rules_use_dns_names_and_are_never_cached_by_address() {
    let mut harness = Harness::new(block_mode());
    let rule = harness
        .core
        .save_rule(Rule {
            name: "拦截广告".into(),
            enabled: true,
            action: RuleAction::Block,
            remote_host: Some("*.ads.example".into()),
            ..Rule::default()
        })
        .unwrap();
    harness.core.handle_event(dns_event("track.ads.example", [203, 0, 113, 9]));

    let endpoints = tcp_out("192.168.1.5:50000", "203.0.113.9:443");
    harness.core.handle_event(connect(proto::ACTION_PENDING, 21, BROWSER, endpoints));
    let verdicts = harness.backend.take_verdicts();
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0].verdict, proto::VERDICT_BLOCK);
    assert_eq!(
        verdicts[0].cache_scope,
        proto::CACHE_NONE,
        "同一个地址可能对应别的域名，按地址缓存会误伤"
    );

    // 被拒绝的连接也留一条记录；紧接着的重试不重复记。
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        22,
        BROWSER,
        tcp_out("192.168.1.5:50001", "203.0.113.9:443"),
    ));
    assert_eq!(harness.backend.take_verdicts().len(), 1, "重试照样要给驱动答复");
    let pushes = harness.drain();
    let blocked: Vec<&FlowInfo> = pushes
        .iter()
        .filter_map(|push| match push {
            Push::FlowOpened(flow) => Some(flow),
            _ => None,
        })
        .collect();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].action, FlowAction::Blocked);
    assert_eq!(blocked[0].remote_host.as_deref(), Some("track.ads.example"));
    assert_eq!(blocked[0].rule_id, Some(rule.id));
    assert_eq!(blocked[0].state, FlowState::Closed);

    let stored = harness.stored_flows();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].action, FlowAction::Blocked);

    // 同一个程序去别的地方不受影响（没有规则 → 询问）。
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        23,
        BROWSER,
        tcp_out("192.168.1.5:50002", "198.51.100.1:443"),
    ));
    assert!(harness.backend.take_verdicts().is_empty());
    assert_eq!(prompt_of(&harness.drain()).len(), 1);
}

#[test]
fn builtin_rules_let_dns_through_in_block_mode() {
    let mut harness = Harness::new(block_mode());
    let endpoints = endpoints(
        proto::IPPROTO_UDP,
        proto::DIR_OUT,
        addr("192.168.1.5:55555"),
        addr("192.168.1.1:53"),
    );
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        31,
        r"\device\harddiskvolume1\windows\system32\svchost.exe",
        endpoints,
    ));
    let verdicts = harness.backend.take_verdicts();
    assert_eq!(verdicts[0].verdict, proto::VERDICT_ALLOW);
    assert!(prompt_of(&harness.drain()).is_empty());
}

#[test]
fn hash_rules_make_the_resolver_compute_hashes() {
    let harness = Harness::new(block_mode());
    harness
        .core
        .save_rule(Rule {
            name: "按哈希放行".into(),
            enabled: true,
            action: RuleAction::Allow,
            sha256: Some("AB".repeat(32)),
            ..Rule::default()
        })
        .unwrap();
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        41,
        BROWSER,
        tcp_out("192.168.1.5:50000", "93.184.216.34:443"),
    ));
    let verdicts = harness.backend.take_verdicts();
    assert_eq!(verdicts.len(), 1, "有哈希规则时，判定前必须先拿到文件哈希");
    assert_eq!(verdicts[0].verdict, proto::VERDICT_ALLOW);
    assert_eq!(
        verdicts[0].cache_scope,
        proto::CACHE_NONE,
        "哈希相关裁决不能按路径交给驱动缓存"
    );
}

// ---------------------------------------------------------------------------
// 询问
// ---------------------------------------------------------------------------

#[test]
fn asking_the_user_and_remembering_the_answer() {
    let mut harness = Harness::new(block_mode());
    let first = tcp_out("192.168.1.5:50000", "93.184.216.34:443");
    let second = tcp_out("192.168.1.5:50001", "93.184.216.34:443");

    harness.core.handle_event(connect(proto::ACTION_PENDING, 51, BROWSER, first));
    harness.core.handle_event(connect(proto::ACTION_PENDING, 52, BROWSER, second));
    assert!(harness.backend.take_verdicts().is_empty(), "没有规则时要等用户决定");

    let prompts = prompt_of(&harness.drain());
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[0].prompt_id, prompts[1].prompt_id);
    let prompt = &prompts[1];
    assert_eq!((prompt.revision, prompt.request_count), (1, 2));
    assert_eq!(prompt.app.path, BROWSER_DOS);
    assert_eq!(prompt.parents[0].name, "explorer.exe");
    assert_eq!((prompt.remote_ip.as_str(), prompt.remote_port), ("93.184.216.34", 443));
    assert_eq!(prompt.expires_at - prompt.created_at, 30_000);
    assert_eq!(harness.core.prompts().len(), 1);
    assert_eq!(harness.core.status().pending_prompts, 1);

    harness
        .core
        .resolve_prompt(PromptAnswer {
            prompt_id: prompt.prompt_id,
            revision: prompt.revision,
            allow: true,
            duration: RememberDuration::Forever,
            scope: RememberScope::Destination,
        })
        .unwrap();

    let mut verdicts = harness.backend.take_verdicts();
    verdicts.sort_by_key(|verdict| verdict.request_id);
    assert_eq!(verdicts.len(), 2, "挂在这个询问上的两条连接都要放行");
    assert_eq!((verdicts[0].request_id, verdicts[1].request_id), (51, 52));
    assert!(verdicts.iter().all(|verdict| verdict.verdict == proto::VERDICT_ALLOW));

    let resolved = resolved_of(&harness.drain());
    assert_eq!(
        resolved,
        vec![PromptResolved {
            prompt_id: prompt.prompt_id,
            allowed: true,
            reason: PromptOutcome::Answered,
        }]
    );
    assert!(harness.core.prompts().is_empty());

    // 生成的规则：这个程序、这个地址、这个端口。
    let rules = harness.core.rules();
    let rule = rules.iter().find(|rule| !rule.builtin).expect("应当生成一条规则");
    assert_eq!(rule.action, RuleAction::Allow);
    assert_eq!(rule.app_path.as_deref(), Some(BROWSER_DOS));
    assert_eq!(rule.remote_ip.as_deref(), Some("93.184.216.34"));
    assert_eq!(rule.remote_ports.as_deref(), Some("443"));
    assert_eq!(rule.protocol, Some(Protocol::Tcp));
    assert_eq!(rule.expires_at, None);
    assert!(!rule.session_only);

    // 第一批由用户回答，不能追溯为随后才保存的规则命中。
    harness.core.handle_event(established(1, BROWSER, first));
    harness.core.handle_event(established(2, BROWSER, second));
    for flow in harness.core.active_flows() {
        assert_eq!((flow.action, flow.rule_id), (FlowAction::Allowed, None));
    }

    // 之后同样的连接不再询问。
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        53,
        BROWSER,
        tcp_out("192.168.1.5:50002", "93.184.216.34:443"),
    ));
    assert_eq!(harness.backend.take_verdicts()[0].verdict, proto::VERDICT_ALLOW);
    assert!(prompt_of(&harness.drain()).is_empty());

    harness.core.handle_event(established(
        3,
        BROWSER,
        tcp_out("192.168.1.5:50002", "93.184.216.34:443"),
    ));
    let flows = harness.core.active_flows();
    assert_eq!(
        flows.iter().find(|f| f.local_port == 50002).unwrap().rule_id,
        Some(rule.id)
    );

    // 回答一个已经结束的询问。
    let error = harness
        .core
        .resolve_prompt(PromptAnswer {
            prompt_id: prompt.prompt_id,
            revision: prompt.revision,
            allow: false,
            duration: RememberDuration::Once,
            scope: RememberScope::Destination,
        })
        .unwrap_err();
    assert_eq!(error.code, "not_found");

    // 规则写进了磁盘。
    let reloaded = RuleEngine::load(&harness.core.paths().rules).unwrap();
    assert!(reloaded.list().iter().any(|saved| saved.id == rule.id));
}

#[test]
fn grouped_prompts_keep_each_connection_remote_address() {
    let mut harness = Harness::new(block_mode());
    harness.core.handle_event(dns_event("api.example.com", [93, 184, 216, 34]));
    harness.core.handle_event(dns_event("api.example.com", [93, 184, 216, 35]));
    let first = tcp_out("192.168.1.5:50000", "93.184.216.34:443");
    let second = tcp_out("192.168.1.5:50001", "93.184.216.35:443");

    harness.core.handle_event(connect(proto::ACTION_PENDING, 54, BROWSER, first));
    harness.core.handle_event(connect(proto::ACTION_PENDING, 55, BROWSER, second));
    let prompts = prompt_of(&harness.drain());
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[0].prompt_id, prompts[1].prompt_id);

    harness
        .core
        .resolve_prompt(PromptAnswer {
            prompt_id: prompts[0].prompt_id,
            revision: prompts[1].revision,
            allow: true,
            duration: RememberDuration::Once,
            scope: RememberScope::App,
        })
        .unwrap();
    let _ = harness.drain();

    harness.core.handle_event(established(10, BROWSER, first));
    harness.core.handle_event(established(11, BROWSER, second));
    let mut flows = harness.core.active_flows();
    flows.sort_by_key(|flow| flow.remote_ip.clone());
    assert_eq!(
        flows
            .iter()
            .map(|flow| flow.remote_ip.as_str())
            .collect::<Vec<_>>(),
        ["93.184.216.34", "93.184.216.35"],
        "每条连接保留自己的远端地址"
    );
}

#[test]
fn grouped_denials_keep_each_connection_pid_and_local_endpoint() {
    let mut harness = Harness::new(block_mode());
    harness.core.handle_event(dns_event("api.example.com", [93, 184, 216, 34]));
    harness.core.handle_event(dns_event("api.example.com", [93, 184, 216, 35]));
    let first = tcp_out("192.168.1.5:50000", "93.184.216.34:443");
    let second = tcp_out("192.168.1.5:50001", "93.184.216.35:443");

    harness
        .core
        .handle_event(connect_pid(proto::ACTION_PENDING, 54, 111, BROWSER, first));
    harness
        .core
        .handle_event(connect_pid(proto::ACTION_PENDING, 55, 222, BROWSER, second));
    let prompts = prompt_of(&harness.drain());
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[0].prompt_id, prompts[1].prompt_id);

    harness
        .core
        .resolve_prompt(PromptAnswer {
            prompt_id: prompts[0].prompt_id,
            revision: prompts[1].revision,
            allow: false,
            duration: RememberDuration::Once,
            scope: RememberScope::App,
        })
        .unwrap();

    let mut blocked = harness.stored_flows();
    blocked.sort_by_key(|flow| flow.pid);
    assert_eq!(blocked.len(), 2);
    assert_eq!(
        (blocked[0].pid, blocked[0].local_port, blocked[0].remote_ip.as_str()),
        (111, 50000, "93.184.216.34")
    );
    assert_eq!(
        (blocked[1].pid, blocked[1].local_port, blocked[1].remote_ip.as_str()),
        (222, 50001, "93.184.216.35")
    );
}

#[test]
fn denying_once_blocks_without_creating_a_rule() {
    let mut harness = Harness::new(block_mode());
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        61,
        BROWSER,
        tcp_out("192.168.1.5:50000", "93.184.216.34:443"),
    ));
    let prompt = prompt_of(&harness.drain()).remove(0);
    harness
        .core
        .resolve_prompt(PromptAnswer {
            prompt_id: prompt.prompt_id,
            revision: prompt.revision,
            allow: false,
            duration: RememberDuration::Once,
            scope: RememberScope::App,
        })
        .unwrap();

    let verdicts = harness.backend.take_verdicts();
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0].verdict, proto::VERDICT_BLOCK);
    assert_eq!(verdicts[0].cache_scope, proto::CACHE_NONE, "只管这一次，不能让驱动记住");
    assert!(harness.core.rules().iter().all(|rule| rule.builtin));

    let stored = harness.stored_flows();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].action, FlowAction::Blocked);
    assert_eq!(stored[0].rule_id, None);
    assert_eq!(stored[0].local_port, 50000);

    // 下一次还会再问。
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        62,
        BROWSER,
        tcp_out("192.168.1.5:50001", "93.184.216.34:443"),
    ));
    assert_eq!(prompt_of(&harness.drain()).len(), 1);
}

#[test]
fn remembered_answers_follow_the_chosen_scope_and_duration() {
    let mut harness = Harness::new(block_mode());
    harness.core.handle_event(dns_event("api.example.com", [93, 184, 216, 34]));
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        71,
        BROWSER,
        tcp_out("192.168.1.5:50000", "93.184.216.34:443"),
    ));
    let prompt = prompt_of(&harness.drain()).remove(0);
    assert_eq!(prompt.remote_host.as_deref(), Some("api.example.com"));

    let before = now_ms();
    harness
        .core
        .resolve_prompt(PromptAnswer {
            prompt_id: prompt.prompt_id,
            revision: prompt.revision,
            allow: false,
            duration: RememberDuration::Minutes15,
            scope: RememberScope::Host,
        })
        .unwrap();
    let rules = harness.core.rules();
    let rule = rules.iter().find(|rule| !rule.builtin).unwrap();
    assert_eq!(rule.action, RuleAction::Block);
    assert_eq!(rule.remote_host.as_deref(), Some("api.example.com"), "知道域名时按域名记");
    assert_eq!(rule.remote_ip, None);
    assert_eq!(rule.remote_ports, None, "范围是整个域名，不限端口");
    let expires = rule.expires_at.unwrap();
    assert!((before + 15 * 60_000..=now_ms() + 15 * 60_000).contains(&expires));

    // 到期之后规则消失，又回到询问。
    harness.core.tick(expires + 1);
    assert!(harness.core.rules().iter().all(|rule| rule.builtin));

    // "本次运行期间"的规则不写盘。
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        72,
        BROWSER,
        tcp_out("192.168.1.5:50001", "93.184.216.34:443"),
    ));
    let prompt = prompt_of(&harness.drain()).remove(0);
    harness
        .core
        .resolve_prompt(PromptAnswer {
            prompt_id: prompt.prompt_id,
            revision: prompt.revision,
            allow: true,
            duration: RememberDuration::Session,
            scope: RememberScope::App,
        })
        .unwrap();
    let rules = harness.core.rules();
    let rule = rules.iter().find(|rule| !rule.builtin).unwrap();
    assert!(rule.session_only);
    assert_eq!((rule.remote_host.as_deref(), rule.remote_ip.as_deref()), (None, None));
    let reloaded = RuleEngine::load(&harness.core.paths().rules).unwrap();
    assert!(reloaded.list().iter().all(|rule| rule.builtin));
}

#[test]
fn a_new_rule_settles_the_prompts_it_covers() {
    let mut harness = Harness::new(block_mode());
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        81,
        BROWSER,
        tcp_out("192.168.1.5:50000", "93.184.216.34:443"),
    ));
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        82,
        r"\device\harddiskvolume1\apps\other.exe",
        tcp_out("192.168.1.5:50001", "93.184.216.34:443"),
    ));
    let prompts = prompt_of(&harness.drain());
    assert_eq!(prompts.len(), 2);

    let rule = harness
        .core
        .save_rule(Rule {
            action: RuleAction::Block,
            ..allow_rule(BROWSER_DOS)
        })
        .unwrap();
    let verdicts = harness.backend.take_verdicts();
    assert_eq!(verdicts.len(), 1);
    assert_eq!((verdicts[0].request_id, verdicts[0].verdict), (81, proto::VERDICT_BLOCK));
    let resolved = resolved_of(&harness.drain());
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].reason, PromptOutcome::Rule);
    assert!(!resolved[0].allowed);
    assert_eq!(harness.core.prompts().len(), 1, "另一个程序的询问还在");
    assert_eq!(harness.stored_flows()[0].rule_id, Some(rule.id));
}

#[test]
fn the_driver_timing_out_ends_the_prompt() {
    let mut harness = Harness::new(block_mode());
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        91,
        BROWSER,
        tcp_out("192.168.1.5:50000", "93.184.216.34:443"),
    ));
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        92,
        BROWSER,
        tcp_out("192.168.1.5:50001", "93.184.216.34:443"),
    ));
    let prompt = prompt_of(&harness.drain()).remove(0);

    harness.core.handle_event(Event::PendResolved {
        timestamp: 0,
        request_id: 91,
        verdict: proto::VERDICT_BLOCK,
        reason: proto::RESOLVE_TIMEOUT,
    });
    // 91 驱动自己处理了；同一个询问上的 92 由我们补一个决定，免得它再等。
    let verdicts = harness.backend.take_verdicts();
    assert_eq!(verdicts.len(), 1);
    assert_eq!((verdicts[0].request_id, verdicts[0].verdict), (92, proto::VERDICT_BLOCK));
    assert_eq!(
        resolved_of(&harness.drain()),
        vec![PromptResolved {
            prompt_id: prompt.prompt_id,
            allowed: false,
            reason: PromptOutcome::Timeout,
        }]
    );
    assert!(harness.core.prompts().is_empty());
    assert_eq!(harness.stored_flows().len(), 1);

    // 92 随后的超时通知已经没有对应的询问了，不应有任何动静。
    harness.core.handle_event(Event::PendResolved {
        timestamp: 0,
        request_id: 92,
        verdict: proto::VERDICT_BLOCK,
        reason: proto::RESOLVE_TIMEOUT,
    });
    assert!(harness.backend.take_verdicts().is_empty());
    assert!(resolved_of(&harness.drain()).is_empty());
}

#[test]
fn switching_back_to_monitor_mode_ends_the_prompts_as_allowed() {
    let mut harness = Harness::new(block_mode());
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        95,
        BROWSER,
        tcp_out("192.168.1.5:50000", "93.184.216.34:443"),
    ));
    let prompt = prompt_of(&harness.drain()).remove(0);

    // 驱动在切回监控模式时把挂着的连接全部放行，并逐个通知。
    harness.core.handle_event(Event::PendResolved {
        timestamp: 0,
        request_id: 95,
        verdict: proto::VERDICT_ALLOW,
        reason: proto::RESOLVE_MODE,
    });
    assert!(harness.backend.take_verdicts().is_empty());
    assert_eq!(
        resolved_of(&harness.drain()),
        vec![PromptResolved {
            prompt_id: prompt.prompt_id,
            allowed: true,
            reason: PromptOutcome::ModeChanged,
        }]
    );
    assert!(harness.core.prompts().is_empty());
    assert!(harness.stored_flows().is_empty(), "放行的连接不该记成被拦截");
}

#[test]
fn prompts_expire_even_if_the_timeout_notification_is_lost() {
    let mut harness = Harness::new(block_mode());
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        101,
        BROWSER,
        tcp_out("192.168.1.5:50000", "93.184.216.34:443"),
    ));
    let prompt = prompt_of(&harness.drain()).remove(0);

    harness.core.tick(prompt.expires_at + 1_000);
    assert_eq!(harness.core.prompts().len(), 1, "给驱动的通知留几秒余量");
    harness.core.tick(prompt.expires_at + 6_000);
    assert!(harness.core.prompts().is_empty());
    assert_eq!(harness.backend.take_verdicts()[0].verdict, proto::VERDICT_BLOCK);
    assert_eq!(resolved_of(&harness.drain())[0].reason, PromptOutcome::Timeout);
}

#[test]
fn losing_the_driver_ends_every_prompt_and_falls_back_to_monitor() {
    let mut harness = Harness::new(Settings {
        offline_policy: OfflinePolicy::Deny,
        ..block_mode()
    });
    assert_eq!(harness.core.status().mode, Mode::Block);
    harness.core.handle_event(connect(
        proto::ACTION_PENDING,
        111,
        BROWSER,
        tcp_out("192.168.1.5:50000", "93.184.216.34:443"),
    ));
    let prompt = prompt_of(&harness.drain()).remove(0);

    harness.core.set_backend(Arc::new(NoBackend));
    let pushes = harness.drain();
    assert_eq!(
        resolved_of(&pushes),
        vec![PromptResolved {
            prompt_id: prompt.prompt_id,
            allowed: false,
            reason: PromptOutcome::Unknown,
        }]
    );
    let status = pushes
        .iter()
        .find_map(|push| match push {
            Push::StatusChanged(status) => Some(status.clone()),
            _ => None,
        })
        .expect("驱动断开要通知界面");
    assert!(!status.driver_connected);
    assert_eq!(status.mode, Mode::Monitor);
    assert_eq!(status.pending_prompts, 0);
}

// ---------------------------------------------------------------------------
// 域名
// ---------------------------------------------------------------------------

#[test]
fn the_server_name_in_the_tls_hello_names_the_flow() {
    let mut harness = Harness::new(Settings::default());
    // 按地址查到的名字是 CDN 的别名……
    harness.core.handle_event(dns_event("edge.cdn.example", [93, 184, 216, 34]));
    let endpoints = tcp_out("192.168.1.5:50000", "93.184.216.34:443");
    harness.core.handle_event(established(1, BROWSER, endpoints));
    assert_eq!(
        harness.core.active_flows()[0].remote_host.as_deref(),
        Some("edge.cdn.example")
    );
    harness.drain();

    // ……程序在握手里报出的名字更准。握手分两段到达。
    let hello = skynet_proxy::sni::build_client_hello(Some("www.example.com"), &[b"h2", b"http/1.1"]);
    let (head, tail) = hello.split_at(40);
    let data = |offset: usize, bytes: &[u8]| {
        Event::Data(DataEvent {
            timestamp: 0,
            flow_id: 1,
            offset: offset as u32,
            direction: proto::DIR_OUT,
            kind: proto::DATA_STREAM_HEAD,
            data: bytes.to_vec(),
        })
    };
    harness.core.handle_event(data(0, head));
    assert!(harness.drain().is_empty(), "握手还不完整");
    harness.core.handle_event(data(head.len(), tail));
    let pushes = harness.drain();
    assert!(
        matches!(&pushes[..], [Push::FlowUpdated(update)] if update.remote_host.as_deref() == Some("www.example.com"))
    );

    // 之后的数据不再解析。
    harness.core.handle_event(data(hello.len(), b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n"));
    assert!(harness.drain().is_empty());
    assert_eq!(
        harness.core.active_flows()[0].remote_host.as_deref(),
        Some("www.example.com")
    );
}

#[test]
fn the_host_header_names_plain_http_flows() {
    let mut harness = Harness::new(Settings::default());
    harness
        .core
        .handle_event(established(1, BROWSER, tcp_out("192.168.1.5:50000", "93.184.216.34:80")));
    harness.drain();
    harness.core.handle_event(Event::Data(DataEvent {
        timestamp: 0,
        flow_id: 1,
        offset: 0,
        direction: proto::DIR_OUT,
        kind: proto::DATA_STREAM_HEAD,
        data: b"GET /index.html HTTP/1.1\r\nHost: plain.example.com\r\nAccept: */*\r\n\r\n".to_vec(),
    }));
    assert_eq!(
        harness.core.active_flows()[0].remote_host.as_deref(),
        Some("plain.example.com")
    );
}

// ---------------------------------------------------------------------------
// 设置与解密
// ---------------------------------------------------------------------------

#[test]
fn settings_are_normalized_saved_and_pushed_to_the_driver() {
    let mut harness = Harness::new(Settings::default());
    let config = harness.backend.last_config();
    assert_eq!(config.mode, proto::MODE_MONITOR);
    assert_eq!(config.size as usize, size_of::<proto::Config>());
    assert_ne!(config.flags & proto::CFG_CAPTURE_DNS, 0);
    assert_eq!(config.flags & (proto::CFG_REPORT_LOOPBACK | proto::CFG_BLOCK_QUIC), 0);

    let saved = harness
        .core
        .set_settings(Settings {
            mode: Mode::Block,
            pend_timeout_secs: 100_000,
            offline_policy: OfflinePolicy::Deny,
            report_loopback: true,
            ..Settings::default()
        })
        .unwrap();
    assert_eq!(saved.pend_timeout_secs, 300, "超出范围的值被收回到上限");

    let config = harness.backend.last_config();
    assert_eq!(config.mode, proto::MODE_BLOCK);
    assert_eq!(config.pend_timeout_ms, 300_000);
    assert_eq!(config.offline_policy, proto::OFFLINE_DENY);
    assert_ne!(config.flags & proto::CFG_REPORT_LOOPBACK, 0);
    assert_eq!(config.flags & proto::CFG_BLOCK_QUIC, 0, "没有在解密就不该封 QUIC");

    assert_eq!(crate::settings::load(&harness.core.paths().settings).unwrap(), saved);
    assert!(harness
        .drain()
        .iter()
        .any(|push| matches!(push, Push::StatusChanged(status) if status.mode == Mode::Block)));
}

fn decrypting() -> Settings {
    Settings {
        tls: skynet_ipc::TlsSettings {
            enabled: true,
            ports: vec![8443, 443],
            apps: vec![BROWSER_DOS.into()],
            scope: TlsScope::Only,
            ..skynet_ipc::TlsSettings::default()
        },
        ..Settings::default()
    }
}

#[test]
fn decryption_needs_a_trusted_ca_before_anything_is_redirected() {
    let harness = Harness::new(Settings::default());
    let settings = harness.core.set_settings(decrypting()).unwrap();
    assert_eq!(settings.tls.ports, vec![443, 8443]);

    // 设置开了，但还没有根证书：不重定向，也不封 QUIC。
    let (redirect, _) = harness.backend.last_redirect();
    assert_eq!(redirect.enabled, 0);
    assert_eq!(harness.backend.last_config().flags & proto::CFG_BLOCK_QUIC, 0);
    let status = harness.core.tls_status();
    assert!(!status.active);
    assert_eq!(status.inactive_reason.as_deref(), Some("还没有生成根证书"));

    // 装上根证书（装进的是内存里的假信任库）：代理启动，驱动开始重定向。
    let status = harness.core.install_ca().unwrap();
    assert!(status.active && status.ca_installed);
    let (redirect, hashes) = harness.backend.last_redirect();
    assert_eq!(redirect.enabled, 1);
    assert_eq!(redirect.proxy_pid, std::process::id(), "驱动靠这个进程号放过代理自己的连接");
    assert_eq!(Some(redirect.proxy_port_v4), status.proxy_port);
    assert_eq!(redirect.scope, proto::REDIRECT_ONLY);
    assert_eq!(redirect.port_count, 2);
    assert_eq!(&redirect.ports[..2], &[443, 8443]);
    assert_eq!(hashes, vec![proto::hash_app_id(BROWSER)], "完整的程序范围被下发");
    assert_ne!(harness.backend.last_config().flags & proto::CFG_BLOCK_QUIC, 0);
    let port = status.proxy_port.unwrap();
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());

    // 卸载根证书：先停重定向，再停代理，设置里的开关也关掉。
    let status = harness.core.uninstall_ca().unwrap();
    assert!(!status.active && !status.ca_generated && !status.ca_installed);
    assert_eq!(harness.backend.last_redirect().0.enabled, 0);
    assert_eq!(harness.backend.last_config().flags & proto::CFG_BLOCK_QUIC, 0);
    assert!(!harness.core.settings().tls.enabled);
    assert!(harness.fakes.trust.installed.lock().is_empty());
    assert!(!crate::settings::load(&harness.core.paths().settings).unwrap().tls.enabled);
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
}

#[test]
fn decryption_stops_when_the_driver_goes_away() {
    let harness = Harness::new(Settings::default());
    harness.core.install_ca().unwrap();
    harness.core.set_settings(decrypting()).unwrap();
    assert!(harness.core.tls_status().active);

    harness.core.set_backend(Arc::new(NoBackend));
    let status = harness.core.tls_status();
    assert!(!status.active);
    assert_eq!(
        status.inactive_reason.as_deref(),
        Some("驱动没有连接，无法把连接转给解密代理")
    );

    // 驱动回来之后自动恢复。
    let backend = FakeBackend::new("driver");
    harness.core.set_backend(backend.clone());
    assert!(harness.core.tls_status().active);
    assert_eq!(backend.last_redirect().0.enabled, 1);
}

#[test]
fn short_redirect_retains_decryption_when_capture_writer_is_busy() {
    let h = Harness::new(Settings::default());
    let wire = tcp_out("127.0.0.1:50000", "127.0.0.1:8443");
    let conn = ConnInfo {
        client: wire.local(),
        remote: addr("93.184.216.34:443"),
        pid: 100,
        server_name: Some("short.example".into()),
    };
    let Event::Connect(mut auth) = connect(proto::ACTION_OBSERVED, 0, BROWSER, wire) else { unreachable!() };
    auth.flags = proto::EVF_REDIRECTED | proto::EVF_ORIG_DEST_VALID;
    auth.original_remote = Some(conn.remote);
    let Event::FlowEstablished(mut open) = established(9, BROWSER, wire) else { unreachable!() };
    open.flags = proto::EVF_REDIRECTED;
    h.core.handle_event(Event::Connect(auth));
    h.core.handle_event(Event::FlowEstablished(open));
    {
        let _busy = h.core.state.lock();
        h.core.note_proxy_connection(&conn, ConnMode::Decrypted);
    }
    h.core.handle_event(Event::FlowClosed(stats(9, 1, 2)));
    h.core.tick(now_ms());
    let flows = h.stored_flows();
    assert!(flows[0].decrypted);
    assert_eq!(flows[0].remote_host.as_deref(), Some("short.example"));
}

#[test]
fn proxy_mode_reconciles_early_events_and_rejects_stale_identity() {
    let h = Harness::new(Settings::default());
    let ep = tcp_out("127.0.0.1:50000", "93.184.216.34:443");
    let conn = ConnInfo { client: ep.local(), remote: ep.remote(), pid: 100, server_name: None };
    let open = |id| {
        let Event::FlowEstablished(mut e) = established(id, BROWSER, ep) else { unreachable!() };
        e.flags = proto::EVF_REDIRECTED;
        h.core.handle_event(Event::FlowEstablished(e));
    };
    h.core.note_proxy_connection(&conn, ConnMode::Decrypted);
    open(1);
    assert!(h.core.active_flows()[0].decrypted);
    open(2);
    h.core.handle_event(Event::FlowClosed(stats(1, 0, 0)));
    for other in [
        ConnInfo { pid: 101, ..conn.clone() },
        ConnInfo { remote: addr("93.184.216.34:444"), ..conn.clone() },
        ConnInfo { remote: addr("93.184.216.35:443"), ..conn.clone() },
    ] {
        h.core.note_proxy_connection(&other, ConnMode::Decrypted);
        assert!(!h.core.active_flows()[0].decrypted);
        assert!(Core::flow_of(&h.core.state.lock(), &other, now_ms()).is_none());
    }
    {
        let _busy = h.core.state.lock();
        h.core.note_proxy_connection(&conn, ConnMode::Decrypted);
    }
    h.core.tick(now_ms());
    assert!(h.core.active_flows()[0].decrypted);
    h.core.handle_event(Event::FlowClosed(stats(2, 0, 0)));
    h.core.note_proxy_connection(&conn, ConnMode::Decrypted);
    h.core.handle_event(Event::Lost { timestamp: 0, count: 1 });
    open(3);
    assert!(!h.core.active_flows()[0].decrypted);
}

#[test]
fn decrypted_exchanges_are_linked_to_their_flow_and_redacted() {
    let mut harness = Harness::new(Settings::default());
    harness.core.install_ca().unwrap();
    harness.core.set_settings(decrypting()).unwrap();

    // 驱动把这条连接转给了代理：线路上的远端是代理，原始目的地在授权事件里。
    let proxy_port = harness.core.tls_status().proxy_port.unwrap();
    let wire = tcp_out("127.0.0.1:50000", &format!("127.0.0.1:{proxy_port}"));
    let Event::Connect(mut event) = connect(proto::ACTION_OBSERVED, 0, BROWSER, wire) else {
        unreachable!()
    };
    event.flags = proto::EVF_REDIRECTED | proto::EVF_ORIG_DEST_VALID;
    event.original_remote = Some(addr("93.184.216.34:443"));
    harness.core.handle_event(Event::Connect(event));
    let Event::FlowEstablished(mut event) = established(9, BROWSER, wire) else {
        unreachable!()
    };
    event.flags = proto::EVF_REDIRECTED;
    harness.core.handle_event(Event::FlowEstablished(event));

    let flow = harness.core.active_flows().remove(0);
    assert_eq!(
        (flow.remote_ip.as_str(), flow.remote_port),
        ("93.184.216.34", 443),
        "记录里是真正的目的地，不是代理"
    );
    assert!(!flow.decrypted);
    harness.drain();

    let conn = ConnInfo {
        client: addr("127.0.0.1:50000"),
        remote: addr("93.184.216.34:443"),
        pid: 100,
        server_name: Some("www.example.com".into()),
    };
    let exchange = Exchange {
        started_at_ms: now_ms(),
        duration_ms: 12,
        protocol: "h2",
        method: "POST".into(),
        host: "www.example.com".into(),
        path: "/login?next=%2F".into(),
        status: 200,
        request_headers: vec![
            ("authorization".into(), "Bearer secret-token".into()),
            ("content-type".into(), "application/json".into()),
        ],
        response_headers: vec![("content-type".into(), "text/plain".into())],
        request_body: Some(skynet_proxy::Body {
            data: br#"{"user":"alice"}"#.to_vec(),
            size: 16,
            truncated: false,
        }),
        response_body: Some(skynet_proxy::Body {
            data: b"welcome back".to_vec(),
            size: 12,
            truncated: false,
        }),
        request_bytes: 200,
        response_bytes: 120,
    };
    harness.core.note_proxy_connection(&conn, ConnMode::Decrypted);
    harness.core.handle_proxy_events(vec![ProxyEvent::Exchange(conn.clone(), Box::new(exchange))]);

    let pushes = harness.drain();
    assert!(pushes.iter().any(|push| matches!(
        push,
        Push::FlowUpdated(update) if update.decrypted && update.remote_host.as_deref() == Some("www.example.com")
    )));
    let summary = pushes
        .iter()
        .find_map(|push| match push {
            Push::HttpCaptured(summary) => Some(summary.clone()),
            _ => None,
        })
        .expect("应当推送捕获到的请求");
    assert_eq!((summary.method.as_str(), summary.status), ("POST", 200));
    assert_eq!(summary.app_path, BROWSER_DOS);
    assert_eq!(summary.host, "www.example.com");

    let detail = harness.core.store().get_http(summary.id).unwrap().unwrap();
    let authorization = &detail
        .request_headers
        .iter()
        .find(|(name, _)| name == "authorization")
        .unwrap()
        .1;
    assert!(!authorization.contains("secret-token"), "凭据默认不落盘");
    assert!(authorization.contains(skynet_store::REDACTED));

    harness.core.store().flush().unwrap();
    let found = harness
        .core
        .store()
        .query_http(&HttpQuery {
            text: Some("welcome".into()),
            ..HttpQuery::default()
        })
        .unwrap();
    assert_eq!(found.total, 1);

    // 流结束后写进历史记录时带着"已解密"的标记。
    harness.core.handle_event(Event::FlowClosed(stats(9, 500, 700)));
    let stored = harness.stored_flows();
    assert!(stored[0].decrypted);
    assert_eq!(stored[0].remote_host.as_deref(), Some("www.example.com"));

    // 进程可以先于写库线程退出。请求始于该流的生存期时仍须保留原始归属。
    let late_request = |started_at_ms| ProxyEvent::Exchange(
        conn.clone(),
        Box::new(Exchange {
            protocol: "http/1.1",
            method: "GET".into(),
            path: "/delayed".into(),
            started_at_ms,
            ..Exchange::default()
        }),
    );
    let start = stored[0].started_at;
    let end = stored[0].ended_at.unwrap();
    {
        let state = harness.core.state.lock();
        assert!(Core::flow_of(&state, &conn, start - 1).is_none());
        assert!(Core::flow_of(&state, &conn, end + 1).is_none());
        assert!(Core::flow_of(&state, &ConnInfo { pid: 101, ..conn.clone() }, start).is_none());
    }
    harness.core.handle_proxy_events(vec![late_request(start)]);
    assert!(harness.drain().iter().any(|push| matches!(
        push, Push::HttpCaptured(row) if row.app_path == BROWSER_DOS
    )));
    harness.core.handle_event(Event::Lost { timestamp: 0, count: 1 });
    harness.core.handle_proxy_events(vec![late_request(start)]);
    assert!(harness.drain().iter().any(|push| matches!(
        push, Push::HttpCaptured(row) if row.app_path == r"C:\by-pid\100.exe"
    )));

    // 跟踪中断后退回按进程号查。
    harness.core.handle_proxy_events(vec![ProxyEvent::Exchange(
        conn,
        Box::new(Exchange {
            protocol: "http/1.1",
            method: "GET".into(),
            path: "/late".into(),
            started_at_ms: now_ms(),
            ..Exchange::default()
        }),
    )]);
    let late = harness
        .drain()
        .into_iter()
        .find_map(|push| match push {
            Push::HttpCaptured(summary) => Some(summary),
            _ => None,
        })
        .unwrap();
    assert_eq!(late.app_path, r"C:\by-pid\100.exe");
    assert_eq!(late.host, "www.example.com", "请求里没有主机名时用握手里的名字");
}

#[test]
fn turning_redaction_off_keeps_headers_verbatim() {
    let mut harness = Harness::new(Settings::default());
    let mut settings = Settings::default();
    settings.tls.redact_headers = false;
    harness.core.set_settings(settings).unwrap();
    harness.drain();

    harness.core.handle_proxy_events(vec![ProxyEvent::Exchange(
        ConnInfo {
            client: addr("127.0.0.1:50000"),
            remote: addr("93.184.216.34:443"),
            pid: 100,
            server_name: None,
        },
        Box::new(Exchange {
            protocol: "http/1.1",
            method: "GET".into(),
            path: "/".into(),
            started_at_ms: now_ms(),
            request_headers: vec![("Cookie".into(), "sid=abc123".into())],
            ..Exchange::default()
        }),
    )]);
    let summary = harness
        .drain()
        .into_iter()
        .find_map(|push| match push {
            Push::HttpCaptured(summary) => Some(summary),
            _ => None,
        })
        .unwrap();
    assert_eq!(summary.host, "93.184.216.34", "什么名字都没有时用地址");
    let detail = harness.core.store().get_http(summary.id).unwrap().unwrap();
    assert_eq!(detail.request_headers, vec![("Cookie".to_owned(), "sid=abc123".to_owned())]);
}

#[test]
fn data_survives_a_restart() {
    let harness = Harness::new(block_mode());
    let rule = harness.core.save_rule(allow_rule(BROWSER_DOS)).unwrap();
    harness
        .core
        .handle_event(established(1, BROWSER, tcp_out("192.168.1.5:50000", "93.184.216.34:443")));
    harness.core.shutdown();
    let Harness { core, dir, .. } = harness;
    let first_flow_id = core.store().query_flows(&FlowQuery::default()).unwrap().rows[0].id;
    drop(core);

    let paths = Paths::new(dir.path());
    let store = Store::open(&paths.store).unwrap();
    assert_eq!(store.query_flows(&FlowQuery::default()).unwrap().total, 1);
    assert!(store.next_flow_id() > first_flow_id, "重启后流编号不能重复");
    let rules = RuleEngine::load(&paths.rules).unwrap();
    assert!(rules.list().iter().any(|saved| saved.id == rule.id));
}

#[path = "phase_cd_tests.rs"]
mod phase_cd;

#[path = "phase_ab_tests.rs"]
mod phase_ab;

#[path = "review_tests.rs"]
mod review;
