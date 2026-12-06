//! 用一个假的命名管道服务端检查中继的行为。
//!
//! 这里的“服务端”只是测试自己开的一个管道，按 skynet-ipc 的行格式收发；
//! 它验证的是中继本身（连接、订阅、配对、超时、断线重连），不代表真实服务的行为。

#![cfg(windows)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use skynet_ipc::{Push, Request, ServerMessage};
use skynet_relay::{ConnectionState, Relay, RelayConfig, Sink};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::mpsc;
use tokio::time::timeout;

const STEP: Duration = Duration::from_secs(5);

fn unique_pipe_name() -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    format!(
        r"\\.\pipe\skynet-relay-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

struct ChannelSink {
    pushes: mpsc::UnboundedSender<Push>,
    states: mpsc::UnboundedSender<ConnectionState>,
}

impl Sink for ChannelSink {
    fn push(&self, push: Push) {
        let _ = self.pushes.send(push);
    }

    fn connection(&self, state: ConnectionState) {
        let _ = self.states.send(state);
    }
}

struct Harness {
    relay: Relay,
    pipe_name: String,
    pushes: mpsc::UnboundedReceiver<Push>,
    states: mpsc::UnboundedReceiver<ConnectionState>,
}

impl Harness {
    fn start(call_timeout: Duration) -> Self {
        let pipe_name = unique_pipe_name();
        let relay = Relay::new(RelayConfig {
            pipe_name: pipe_name.clone(),
            call_timeout,
            retry_min: Duration::from_millis(20),
            retry_max: Duration::from_millis(100),
        });
        let (push_tx, pushes) = mpsc::unbounded_channel();
        let (state_tx, states) = mpsc::unbounded_channel();
        tokio::spawn(relay.clone().run(Arc::new(ChannelSink {
            pushes: push_tx,
            states: state_tx,
        })));
        Harness {
            relay,
            pipe_name,
            pushes,
            states,
        }
    }

    async fn next_state(&mut self) -> ConnectionState {
        timeout(STEP, self.states.recv())
            .await
            .expect("等待连接状态超时")
            .expect("状态通道已关闭")
    }

    /// 跳过中间的重试状态，等到下一次“已连接”。
    async fn wait_connected(&mut self) {
        loop {
            if self.next_state().await.connected {
                return;
            }
        }
    }

    async fn wait_disconnected(&mut self) -> ConnectionState {
        loop {
            let state = self.next_state().await;
            if !state.connected {
                return state;
            }
        }
    }
}

/// 假服务端的一条连接。
struct Peer {
    reader: BufReader<tokio::io::ReadHalf<NamedPipeServer>>,
    writer: tokio::io::WriteHalf<NamedPipeServer>,
}

impl Peer {
    /// 开管道并等中继连上来。
    async fn accept(pipe_name: &str) -> Peer {
        // 上一条连接刚丢掉时，它的管道实例可能还没完全关闭（重叠 I/O 收尾是异步的），
        // 这时立刻用同一个名字建“第一个实例”会被拒绝，稍等再试。
        let mut attempts = 0;
        let server = loop {
            match ServerOptions::new()
                .first_pipe_instance(true)
                .create(pipe_name)
            {
                Ok(server) => break server,
                Err(_) if attempts < 100 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("创建测试管道失败：{error}"),
            }
        };
        timeout(STEP, server.connect())
            .await
            .expect("等待中继连接超时")
            .expect("管道连接失败");
        let (read_half, writer) = tokio::io::split(server);
        Peer {
            reader: BufReader::new(read_half),
            writer,
        }
    }

    async fn read_request(&mut self) -> Request {
        let mut line = String::new();
        let read = timeout(STEP, self.reader.read_line(&mut line))
            .await
            .expect("等待请求超时")
            .expect("读管道失败");
        assert!(read > 0, "中继关闭了连接");
        assert!(line.ends_with('\n'), "请求必须以换行结尾");
        serde_json::from_str(&line).expect("请求不是合法的 skynet-ipc Request")
    }

    async fn send(&mut self, message: &ServerMessage) {
        let mut text = serde_json::to_string(message).unwrap();
        text.push('\n');
        self.writer.write_all(text.as_bytes()).await.unwrap();
    }

    async fn send_raw(&mut self, text: &str) {
        self.writer.write_all(text.as_bytes()).await.unwrap();
    }

    /// 应答中继连上之后的第一条请求（必须是 subscribe）。
    async fn expect_subscribe(&mut self) {
        let request = self.read_request().await;
        assert!(
            matches!(request.call, skynet_ipc::Call::Subscribe),
            "连上之后的第一条请求应当是 subscribe，实际是 {:?}",
            request.call
        );
        self.send(&ServerMessage::ok(request.id, &Value::Null)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribes_then_reports_connected() {
    let mut harness = Harness::start(STEP);
    assert!(!harness.relay.state().connected);

    // 服务还没起来：调用立刻以 unavailable 失败，不会挂住。
    let error = harness.relay.call("get_status", None).await.unwrap_err();
    assert_eq!(error.code, "unavailable");

    let mut peer = Peer::accept(&harness.pipe_name).await;
    // 订阅得到应答之前不算已连接。
    assert!(!harness.relay.state().connected);
    peer.expect_subscribe().await;
    harness.wait_connected().await;
    assert_eq!(
        harness.relay.state(),
        ConnectionState {
            connected: true,
            reason: None,
            message: None
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairs_responses_with_requests() {
    let mut harness = Harness::start(STEP);
    let mut peer = Peer::accept(&harness.pipe_name).await;
    peer.expect_subscribe().await;
    harness.wait_connected().await;

    // 两个请求同时在路上，应答的顺序和请求相反。
    let relay = harness.relay.clone();
    let first = tokio::spawn(async move { relay.call("get_status", None).await });
    let first_request = peer.read_request().await;
    let relay = harness.relay.clone();
    let second =
        tokio::spawn(async move { relay.call("get_http", Some(json!({ "id": 12 }))).await });
    let second_request = peer.read_request().await;

    assert!(matches!(first_request.call, skynet_ipc::Call::GetStatus));
    assert!(matches!(
        second_request.call,
        skynet_ipc::Call::GetHttp { id: 12 }
    ));
    assert_ne!(first_request.id, second_request.id);

    peer.send(&ServerMessage::err(
        second_request.id,
        "not_found",
        "没有这条记录",
    ))
    .await;
    peer.send(&ServerMessage::ok(
        first_request.id,
        &json!({ "backend": "driver" }),
    ))
    .await;

    let error = second.await.unwrap().unwrap_err();
    assert_eq!(error.code, "not_found");
    assert_eq!(error.message, "没有这条记录");
    assert_eq!(first.await.unwrap().unwrap(), json!({ "backend": "driver" }));

    // result 为 null 的应答（例如 delete_rule）得到 JSON null。
    let relay = harness.relay.clone();
    let third =
        tokio::spawn(async move { relay.call("delete_rule", Some(json!({ "id": 3 }))).await });
    let request = peer.read_request().await;
    peer.send(&ServerMessage::ok(request.id, &Value::Null)).await;
    assert_eq!(third.await.unwrap().unwrap(), Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_pushes_in_order() {
    let mut harness = Harness::start(STEP);
    let mut peer = Peer::accept(&harness.pipe_name).await;
    peer.expect_subscribe().await;
    harness.wait_connected().await;

    // 按线路上的文本发，顺便确认推送的 JSON 形状能被解析回来。
    peer.send_raw(concat!(
        r#"{"type":"event","event":"events_lost","data":{"count":3}}"#,
        "\r\n",
        r#"{"type":"event","event":"prompt_resolved","data":{"prompt_id":5,"allowed":false,"reason":"timeout"}}"#,
        "\n",
        "这一行不是 JSON，应当被丢弃而不影响后面的消息\n",
        r#"{"type":"event","event":"flow_updated","data":{"id":7,"bytes_out":10,"bytes_in":20,"packets_out":1,"packets_in":2,"remote_host":"example.com","action":"allowed"}}"#,
        "\n",
    ))
    .await;

    let push = timeout(STEP, harness.pushes.recv()).await.unwrap().unwrap();
    assert!(matches!(push, Push::EventsLost { count: 3 }));
    let push = timeout(STEP, harness.pushes.recv()).await.unwrap().unwrap();
    let Push::PromptResolved(resolved) = push else {
        panic!("应当是 prompt_resolved");
    };
    assert_eq!(resolved.prompt_id, 5);
    assert!(!resolved.allowed);
    let push = timeout(STEP, harness.pushes.recv()).await.unwrap().unwrap();
    let Push::FlowUpdated(update) = push else {
        panic!("应当是 flow_updated");
    };
    assert_eq!(update.id, 7);
    assert_eq!(update.remote_host.as_deref(), Some("example.com"));

    // 交给前端的载荷就是 {event, data}。
    assert_eq!(
        serde_json::to_value(Push::EventsLost { count: 3 }).unwrap(),
        json!({ "event": "events_lost", "data": { "count": 3 } })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fails_pending_calls_when_pipe_drops_and_reconnects() {
    let mut harness = Harness::start(STEP);
    let mut peer = Peer::accept(&harness.pipe_name).await;
    peer.expect_subscribe().await;
    harness.wait_connected().await;

    let relay = harness.relay.clone();
    let call = tokio::spawn(async move { relay.call("list_rules", None).await });
    let _request = peer.read_request().await;
    // 服务没应答就没了。
    drop(peer);

    let error = timeout(STEP, call).await.unwrap().unwrap().unwrap_err();
    assert_eq!(error.code, "unavailable");
    let state = harness.wait_disconnected().await;
    assert!(state.reason.is_some());
    assert!(state.message.is_some());

    // 断开期间的调用立刻失败。
    let error = harness.relay.call("list_rules", None).await.unwrap_err();
    assert_eq!(error.code, "unavailable");

    // 服务回来之后自动重连，并且重新订阅。
    let mut peer = Peer::accept(&harness.pipe_name).await;
    peer.expect_subscribe().await;
    harness.wait_connected().await;

    let relay = harness.relay.clone();
    let call = tokio::spawn(async move { relay.call("list_rules", None).await });
    let request = peer.read_request().await;
    peer.send(&ServerMessage::ok(request.id, &json!([]))).await;
    assert_eq!(call.await.unwrap().unwrap(), json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn times_out_when_service_does_not_answer() {
    let mut harness = Harness::start(Duration::from_millis(300));
    let mut peer = Peer::accept(&harness.pipe_name).await;
    peer.expect_subscribe().await;
    harness.wait_connected().await;

    let relay = harness.relay.clone();
    let call = tokio::spawn(async move { relay.call("get_settings", None).await });
    let request = peer.read_request().await;
    let error = timeout(STEP, call).await.unwrap().unwrap().unwrap_err();
    assert_eq!(error.code, "timeout");

    // 迟到的应答被忽略，连接照常可用。
    peer.send(&ServerMessage::ok(request.id, &json!({}))).await;
    let relay = harness.relay.clone();
    let call = tokio::spawn(async move { relay.call("get_status", None).await });
    let request = peer.read_request().await;
    peer.send(&ServerMessage::ok(request.id, &json!({ "mode": "block" })))
        .await;
    assert_eq!(call.await.unwrap().unwrap(), json!({ "mode": "block" }));
    assert!(harness.relay.state().connected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_bad_requests_without_writing_them() {
    let mut harness = Harness::start(STEP);
    let mut peer = Peer::accept(&harness.pipe_name).await;
    peer.expect_subscribe().await;
    harness.wait_connected().await;

    let error = harness.relay.call("no_such_method", None).await.unwrap_err();
    assert_eq!(error.code, "bad_request");

    // 管道上的下一条请求是后面这个合法的调用，说明非法请求没有写出去。
    let relay = harness.relay.clone();
    let call = tokio::spawn(async move { relay.call("list_prompts", None).await });
    let request = peer.read_request().await;
    assert!(matches!(request.call, skynet_ipc::Call::ListPrompts));
    peer.send(&ServerMessage::ok(request.id, &json!([]))).await;
    assert_eq!(call.await.unwrap().unwrap(), json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retries_when_subscribe_is_refused() {
    let mut harness = Harness::start(STEP);
    let mut peer = Peer::accept(&harness.pipe_name).await;
    let request = peer.read_request().await;
    peer.send(&ServerMessage::err(request.id, "internal", "暂时不行"))
        .await;

    // 订阅被拒绝：不进入已连接，断开后重试。
    // （管道建好之前中继已经报告过几次“服务没有运行”，跳过它们。）
    loop {
        let state = harness.next_state().await;
        assert!(!state.connected, "订阅被拒绝时不应当进入已连接");
        if state.reason.as_deref() == Some("protocol") {
            assert!(state.message.unwrap().contains("暂时不行"));
            break;
        }
    }
    drop(peer);

    let mut peer = Peer::accept(&harness.pipe_name).await;
    peer.expect_subscribe().await;
    harness.wait_connected().await;
}
