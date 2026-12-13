//! 一个假的 Skynet 服务，只给界面这一侧联调用。
//!
//! 它在 skynet-ipc 约定的命名管道上监听，用 skynet-ipc 的类型应答每一个方法，
//! 订阅之后推送几条流、定时推送一个询问。数据是写死的几条样例，没有任何防火墙功能。
//!
//! 用途：真实的服务还没有写出来的时候，检查 Tauri 后端的中继和网页之间这一段
//! （命令、事件、数据形状）是通的：
//!
//! ```text
//! cargo run -p skynet-relay --example fake_service      # 在 app/src-tauri 目录下
//! pnpm tauri:dev                                        # 另一个终端，在 app 目录下
//! ```
//!
//! 加上 `-- --flows 5000 --updates 2000` 可以摆出 5000 条活动流、每秒推送 2000 次更新，
//! 用来看管道、Tauri 事件和实时表格这一路在大流量下顺不顺。
//!
//! 它不是前端里的模拟后端（`src/api/mock.ts`，那个不经过管道，数据也丰富得多），
//! 更不代表真实服务的行为。

#![cfg(windows)]

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use skynet_ipc::*;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::mpsc;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

fn sample_app(name: &str, publisher: Option<&str>) -> AppInfo {
    AppInfo {
        path: format!(r"C:\Program Files\Fake\{name}"),
        name: name.to_owned(),
        signature: if publisher.is_some() {
            SignatureState::Valid
        } else {
            SignatureState::Unsigned
        },
        publisher: publisher.map(str::to_owned),
        sha256: None,
        services: Vec::new(),
    }
}

fn sample_flow(id: u64, host: &str, action: FlowAction) -> FlowInfo {
    FlowInfo {
        id,
        started_at: now_ms() - 5_000,
        ended_at: None,
        pid: 4321,
        app: sample_app("fake-browser.exe", Some("Fake Publisher")),
        direction: Direction::Outbound,
        protocol: Protocol::Tcp,
        protocol_number: 6,
        local_ip: "192.168.1.23".to_owned(),
        local_port: (50_000 + id % 10_000) as u16,
        remote_ip: "203.0.113.7".to_owned(),
        remote_port: 443,
        remote_host: Some(host.to_owned()),
        bytes_out: 1_200,
        bytes_in: 48_000,
        packets_out: 9,
        packets_in: 40,
        state: FlowState::Active,
        action,
        rule_id: None,
        decrypted: false,
    }
}

fn sample_http(id: u64) -> HttpSummary {
    HttpSummary {
        id,
        ts: now_ms() - 60_000,
        pid: 4321,
        app_path: r"C:\Program Files\Fake\fake-browser.exe".to_owned(),
        app_name: "fake-browser.exe".to_owned(),
        protocol: "h2".to_owned(),
        method: "GET".to_owned(),
        host: "fake.example".to_owned(),
        path: "/api/hello?from=fake_service".to_owned(),
        status: 200,
        content_type: Some("application/json".to_owned()),
        request_bytes: 310,
        response_bytes: 96,
        duration_ms: 42,
        remote_ip: "203.0.113.7".to_owned(),
        remote_port: 443,
    }
}

/// 命令行选项。
#[derive(Clone, Copy)]
struct Options {
    /// 活动流的数量。
    flows: u64,
    /// 每秒推送多少次 flow_updated。
    updates_per_sec: u64,
}

impl Options {
    fn from_args() -> Options {
        let mut options = Options {
            flows: 2,
            updates_per_sec: 1,
        };
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            let value = args.next().and_then(|text| text.parse::<u64>().ok());
            match (arg.as_str(), value) {
                ("--flows", Some(value)) => options.flows = value.max(1),
                ("--updates", Some(value)) => options.updates_per_sec = value.max(1),
                _ => {
                    eprintln!("用法：fake_service [--flows N] [--updates 每秒次数]");
                    std::process::exit(2);
                }
            }
        }
        options
    }
}

struct State {
    options: Options,
    started: SystemTime,
    settings: Settings,
    rules: BTreeMap<u64, Rule>,
    next_rule_id: u64,
    prompts: BTreeMap<u64, PromptInfo>,
    next_prompt_id: u64,
}

impl State {
    fn status(&self) -> Status {
        Status {
            service_version: "0.0.0-fake".to_owned(),
            backend: "driver".to_owned(),
            driver_connected: true,
            driver_version: Some("0.0".to_owned()),
            driver_stats: Some(DriverStats::default()),
            mode: self.settings.mode,
            tls: TlsStatus {
                inactive_reason: Some("假服务没有解密功能".to_owned()),
                ..TlsStatus::default()
            },
            active_flows: self.options.flows,
            pending_prompts: self.prompts.len() as u64,
            uptime_secs: self.started.elapsed().map(|e| e.as_secs()).unwrap_or(0),
            store: StoreStatus::default(),
            ..Status::default()
        }
    }

    fn new_prompt(&mut self) -> PromptInfo {
        let id = self.next_prompt_id;
        self.next_prompt_id += 1;
        let now = now_ms();
        let prompt = PromptInfo {
            prompt_id: id,
            revision: 0,
            request_count: 1,
            members: Vec::new(),
            awaiting_driver: false,
            created_at: now,
            expires_at: now + i64::from(self.settings.pend_timeout_secs) * 1000,
            pid: 9876,
            app: sample_app("fake-tool.exe", None),
            parents: vec![ProcessRef {
                pid: 1234,
                name: "explorer.exe".to_owned(),
                path: Some(r"C:\Windows\explorer.exe".to_owned()),
            }],
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            protocol_number: 6,
            local_ip: "192.168.1.23".to_owned(),
            local_port: 51_000,
            remote_ip: "198.51.100.20".to_owned(),
            remote_port: 8443,
            remote_host: Some(format!("prompt-{id}.fake.example")),
        };
        self.prompts.insert(id, prompt.clone());
        prompt
    }
}

type Shared = Arc<Mutex<State>>;
type Outbox = mpsc::UnboundedSender<ServerMessage>;

fn respond(state: &Shared, outbox: &Outbox, request: Request) -> ServerMessage {
    let id = request.id;
    let mut state = state.lock().unwrap();
    match request.call {
        Call::GetStatus => ServerMessage::ok(id, &state.status()),
        Call::GetSettings => ServerMessage::ok(id, &state.settings),
        Call::SetSettings(settings) => {
            state.settings = settings;
            let _ = outbox.send(ServerMessage::Event(Push::StatusChanged(state.status())));
            ServerMessage::ok(id, &state.settings)
        }
        Call::Subscribe => ServerMessage::ok(id, &()),
        Call::ListActiveFlows => {
            let flows: Vec<FlowInfo> = (1..=state.options.flows)
                .map(|flow_id| {
                    let host = match flow_id {
                        1 => "fake.example".to_owned(),
                        2 => "cdn.fake.example".to_owned(),
                        _ => format!("host-{}.fake.example", flow_id % 97),
                    };
                    sample_flow(flow_id, &host, FlowAction::Allowed)
                })
                .collect();
            ServerMessage::ok(id, &flows)
        }
        Call::ListPrompts => {
            ServerMessage::ok(id, &state.prompts.values().cloned().collect::<Vec<_>>())
        }
        Call::ResolvePrompt(answer) => match state.prompts.remove(&answer.prompt_id) {
            Some(_) => {
                let _ = outbox.send(ServerMessage::Event(Push::PromptResolved(PromptResolved {
                    prompt_id: answer.prompt_id,
                    allowed: answer.allow,
                    reason: PromptOutcome::Answered,
                })));
                ServerMessage::ok(id, &())
            }
            None => ServerMessage::err(id, "not_found", "没有这个询问"),
        },
        Call::ListRules => ServerMessage::ok(id, &state.rules.values().cloned().collect::<Vec<_>>()),
        Call::SaveRule(mut rule) => {
            if rule.id == 0 {
                rule.id = state.next_rule_id;
                state.next_rule_id += 1;
                rule.created_at = now_ms();
            } else if !state.rules.contains_key(&rule.id) {
                return ServerMessage::err(id, "not_found", "没有这条规则");
            }
            state.rules.insert(rule.id, rule.clone());
            ServerMessage::ok(id, &rule)
        }
        Call::DeleteRule { id: rule_id } => match state.rules.remove(&rule_id) {
            Some(_) => ServerMessage::ok(id, &()),
            None => ServerMessage::err(id, "not_found", "没有这条规则"),
        },
        Call::QueryFlows(_) => {
            let mut closed = sample_flow(3, "old.fake.example", FlowAction::Blocked);
            closed.state = FlowState::Closed;
            closed.ended_at = Some(closed.started_at);
            let rows = vec![sample_flow(1, "fake.example", FlowAction::Allowed), closed];
            ServerMessage::ok(id, &FlowPage { total: 2, rows })
        }
        Call::QueryStats(_) => ServerMessage::ok(
            id,
            &vec![StatRow {
                key: r"C:\Program Files\Fake\fake-browser.exe".to_owned(),
                flows: 2,
                blocked: 1,
                bytes_out: 2_400,
                bytes_in: 96_000,
            }],
        ),
        Call::QueryTimeline(query) => ServerMessage::ok(
            id,
            &vec![TimeBucket {
                ts: query.to - i64::from(query.bucket_secs) * 1000,
                flows: 2,
                bytes_out: 2_400,
                bytes_in: 96_000,
            }],
        ),
        Call::QueryHttp(_) => ServerMessage::ok(
            id,
            &HttpPage {
                total: 1,
                rows: vec![sample_http(1)],
            },
        ),
        Call::GetHttp { id: 1 } => {
            let text = r#"{"hello":"world","from":"fake_service"}"#;
            ServerMessage::ok(
                id,
                &HttpDetail {
                    summary: sample_http(1),
                    request_headers: vec![("host".to_owned(), "fake.example".to_owned())],
                    response_headers: vec![(
                        "content-type".to_owned(),
                        "application/json".to_owned(),
                    )],
                    request_body: None,
                    response_body: Some(HttpBody {
                        size: text.len() as u64,
                        stored: text.len() as u64,
                        truncated: false,
                        text: Some(text.to_owned()),
                        base64: None,
                    }),
                },
            )
        }
        Call::GetHttp { .. } => ServerMessage::err(id, "not_found", "没有这条记录"),
        Call::GetTlsStatus
        | Call::InstallCa
        | Call::UninstallCa
        | Call::ClearAutoBypass { .. } => ServerMessage::ok(id, &state.status().tls),
        Call::ExportCa => ServerMessage::err(id, "unavailable", "假服务没有根证书"),
        Call::RunRetention => ServerMessage::ok(id, &StoreStatus::default()),
    }
}

/// 订阅之后的推送：按选项里的速率轮流更新各条流（默认每秒更新一次 1 号流）；
/// 没有等待中的询问时，每 20 秒来一个。
async fn push_loop(state: Shared, outbox: Outbox) {
    let options = state.lock().unwrap().options;
    // 每 100 毫秒发一批；速率不是 10 的整数倍时，把零头攒到够一次再发。
    let mut interval = tokio::time::interval(Duration::from_millis(100));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut slices: u64 = 0;
    let mut owed: u64 = 0;
    let mut sent: u64 = 0;
    loop {
        interval.tick().await;
        slices += 1;
        owed += options.updates_per_sec;
        while owed >= 10 {
            owed -= 10;
            let flow_id = sent % options.flows + 1;
            // 同一条流每被更新一次，计数就往上涨一截。
            let round = sent / options.flows + 1;
            sent += 1;
            let update = Push::FlowUpdated(FlowUpdate {
                id: flow_id,
                bytes_out: 1_200 + round * 300,
                bytes_in: 48_000 + round * 9_000,
                packets_out: 9 + round,
                packets_in: 40 + round * 7,
                remote_host: None,
                action: FlowAction::Allowed,
                decrypted: false,
            });
            if outbox.send(ServerMessage::Event(update)).is_err() {
                return;
            }
        }
        if !slices.is_multiple_of(10) {
            continue;
        }
        let ticks = slices / 10;
        if ticks % 20 == 3 {
            let prompt = {
                let mut state = state.lock().unwrap();
                if state.settings.mode == Mode::Block && state.prompts.is_empty() {
                    Some(state.new_prompt())
                } else {
                    None
                }
            };
            if let Some(prompt) = prompt {
                println!("  推送询问 #{}", prompt.prompt_id);
                let _ = outbox.send(ServerMessage::Event(Push::Prompt(prompt)));
            }
        }
    }
}

async fn serve(pipe: NamedPipeServer, state: Shared) -> io::Result<()> {
    let (read_half, mut write_half) = tokio::io::split(pipe);
    let (outbox, mut outgoing) = mpsc::unbounded_channel::<ServerMessage>();

    let writer = tokio::spawn(async move {
        while let Some(message) = outgoing.recv().await {
            let mut line = serde_json::to_string(&message).expect("消息可以序列化");
            line.push('\n');
            if write_half.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
    });

    let mut pusher = None;
    let mut lines = BufReader::new(read_half).lines();
    while let Some(line) = lines.next_line().await? {
        let request: Request = match serde_json::from_str(&line) {
            Ok(request) => request,
            Err(error) => {
                println!("  无法解析的请求：{error}：{line}");
                continue;
            }
        };
        let shown: String = line.chars().take(160).collect();
        println!("  收到 {shown}");
        let subscribe = matches!(request.call, Call::Subscribe);
        let response = respond(&state, &outbox, request);
        let _ = outbox.send(response);
        if subscribe && pusher.is_none() {
            pusher = Some(tokio::spawn(push_loop(state.clone(), outbox.clone())));
        }
    }

    if let Some(pusher) = pusher {
        pusher.abort();
    }
    writer.abort();
    Ok(())
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let options = Options::from_args();
    let state: Shared = Arc::new(Mutex::new(State {
        options,
        started: SystemTime::now(),
        settings: Settings {
            mode: Mode::Block,
            ..Settings::default()
        },
        rules: BTreeMap::new(),
        next_rule_id: 1,
        prompts: BTreeMap::new(),
        next_prompt_id: 1,
    }));

    println!(
        "假的 Skynet 服务，监听 {PIPE_NAME}（Ctrl+C 结束）：{} 条活动流，每秒 {} 次更新",
        options.flows, options.updates_per_sec
    );
    let mut listener = ServerOptions::new()
        .first_pipe_instance(true)
        .create(PIPE_NAME)?;
    loop {
        listener.connect().await?;
        let connected = listener;
        // 先建好下一个实例再处理这条连接，免得新的客户端连不上。
        listener = ServerOptions::new().create(PIPE_NAME)?;
        println!("界面已连接");
        let state = state.clone();
        tokio::spawn(async move {
            match serve(connected, state).await {
                Ok(()) => println!("界面已断开"),
                Err(error) => println!("连接出错：{error}"),
            }
        });
    }
}
