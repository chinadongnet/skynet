//! 界面一侧的命名管道客户端。
//!
//! 只做转接，不含业务逻辑：
//!
//! - 维持一条到服务命名管道的连接，服务不在或者断开时按退避间隔重连；
//! - 每次连上之后先发 `subscribe`，订阅成功才算“已连接”；
//! - [`Relay::call`] 分配请求编号、写出一行 JSON，等到编号相同的应答后返回；
//!   管道断开时所有未完成的请求以 `unavailable` 失败，迟迟没有应答的以 `timeout` 失败；
//! - 服务的每个推送和连接状态的每次变化都交给 [`Sink`]。
//!
//! 这个包不依赖 Tauri，所以可以用一个假的管道服务端做测试（见 `tests/relay.rs`）。

#![cfg(windows)]

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use skynet_ipc::{Call, IpcError, Push, Request, ServerMessage, MAX_MESSAGE_BYTES, PIPE_NAME};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::sync::{mpsc, oneshot};

/// `unavailable`、`bad_request`、`internal` 是 skynet-ipc 约定的错误类别；
/// `timeout` 是这里额外加的，表示服务在限定时间内没有应答。
pub const CODE_UNAVAILABLE: &str = "unavailable";
pub const CODE_BAD_REQUEST: &str = "bad_request";
pub const CODE_INTERNAL: &str = "internal";
pub const CODE_TIMEOUT: &str = "timeout";

/// 与服务的连接状态。会原样序列化给前端。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct ConnectionState {
    /// 管道已连上并且订阅成功。
    pub connected: bool,
    /// 未连接的原因类别：`not_running`（管道不存在）、`access_denied`（没有权限）、
    /// `busy`、`closed`（服务关闭了连接）、`protocol`、`other`。已连接时为空。
    pub reason: Option<String>,
    /// 给人看的说明。已连接时为空。
    pub message: Option<String>,
}

/// 推送和连接状态变化的去处。两个方法都在中继的任务里被调用，不要在里面阻塞。
pub trait Sink: Send + Sync + 'static {
    fn push(&self, push: Push);
    fn connection(&self, state: ConnectionState);
}

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub pipe_name: String,
    /// 一次调用最多等多久。
    pub call_timeout: Duration,
    /// 重连的最短和最长间隔，每失败一次间隔翻倍。
    pub retry_min: Duration,
    pub retry_max: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        RelayConfig {
            pipe_name: PIPE_NAME.to_owned(),
            call_timeout: Duration::from_secs(30),
            retry_min: Duration::from_millis(250),
            retry_max: Duration::from_secs(5),
        }
    }
}

type CallResult = Result<Value, IpcError>;

struct Inner {
    state: ConnectionState,
    /// 订阅成功之后才有；发往写任务的整行文本（含结尾的换行）。
    writer: Option<mpsc::UnboundedSender<String>>,
    pending: HashMap<u64, oneshot::Sender<CallResult>>,
}

struct Shared {
    config: RelayConfig,
    next_id: AtomicU64,
    inner: Mutex<Inner>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // 锁里只有简单的表操作，不会 panic；即便中毒了数据也仍然可用。
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// 更新连接状态，有变化才通知。
    fn publish(&self, state: ConnectionState, sink: &Arc<dyn Sink>) {
        let changed = {
            let mut inner = self.lock();
            if inner.state == state {
                false
            } else {
                inner.state = state.clone();
                true
            }
        };
        if changed {
            sink.connection(state);
        }
    }

    /// 连接结束（或者没连上）之后的收尾：撤掉写端，让所有等待中的请求失败。
    /// 返回这次连接是否曾经进入过“已连接”。
    fn disconnected(&self, failure: Failure, sink: &Arc<dyn Sink>) -> bool {
        let (was_connected, pending) = {
            let mut inner = self.lock();
            inner.writer = None;
            (inner.state.connected, std::mem::take(&mut inner.pending))
        };
        for (_, waiter) in pending {
            let _ = waiter.send(Err(ipc_error(
                CODE_UNAVAILABLE,
                format!("与服务的连接已断开，请求没有得到应答（{}）", failure.message),
            )));
        }
        self.publish(
            ConnectionState {
                connected: false,
                reason: Some(failure.reason.to_owned()),
                message: Some(failure.message),
            },
            sink,
        );
        was_connected
    }
}

/// 连接失败或中断的原因。
struct Failure {
    reason: &'static str,
    message: String,
}

impl Failure {
    fn closed() -> Self {
        Failure {
            reason: "closed",
            message: "服务关闭了连接".to_owned(),
        }
    }

    fn protocol(message: impl Into<String>) -> Self {
        Failure {
            reason: "protocol",
            message: message.into(),
        }
    }

    fn from_io(error: &io::Error) -> Self {
        const ERROR_FILE_NOT_FOUND: i32 = 2;
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_BROKEN_PIPE: i32 = 109;
        const ERROR_PIPE_BUSY: i32 = 231;
        const ERROR_NO_DATA: i32 = 232;
        const ERROR_PIPE_NOT_CONNECTED: i32 = 233;
        match error.raw_os_error() {
            Some(ERROR_FILE_NOT_FOUND) => Failure {
                reason: "not_running",
                message: "Skynet 服务没有运行（找不到它的命名管道）".to_owned(),
            },
            Some(ERROR_ACCESS_DENIED) => Failure {
                reason: "access_denied",
                message: "没有权限连接服务的命名管道，界面需要以管理员身份运行".to_owned(),
            },
            Some(ERROR_PIPE_BUSY) => Failure {
                reason: "busy",
                message: "服务的命名管道正忙".to_owned(),
            },
            Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED) => Failure::closed(),
            _ => Failure {
                reason: "other",
                message: format!("与服务通信失败：{error}"),
            },
        }
    }
}

fn ipc_error(code: &str, message: impl Into<String>) -> IpcError {
    IpcError {
        code: code.to_owned(),
        message: message.into(),
    }
}

/// 请求没有完成就被丢弃（超时，或者调用方不等了）时，把登记的等待项清掉。
struct PendingGuard<'a> {
    shared: &'a Shared,
    id: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.shared.lock().pending.remove(&self.id);
    }
}

/// 到服务的中继。克隆之后指向同一条连接。
#[derive(Clone)]
pub struct Relay {
    shared: Arc<Shared>,
}

impl Default for Relay {
    fn default() -> Self {
        Relay::new(RelayConfig::default())
    }
}

impl Relay {
    pub fn new(config: RelayConfig) -> Self {
        Relay {
            shared: Arc::new(Shared {
                config,
                next_id: AtomicU64::new(1),
                inner: Mutex::new(Inner {
                    state: ConnectionState {
                        connected: false,
                        reason: Some("connecting".to_owned()),
                        message: Some("正在连接服务".to_owned()),
                    },
                    writer: None,
                    pending: HashMap::new(),
                }),
            }),
        }
    }

    /// 当前的连接状态。
    pub fn state(&self) -> ConnectionState {
        self.shared.lock().state.clone()
    }

    /// 调用服务的一个方法。`method` 和 `params` 就是线路上的 `method`、`params`。
    ///
    /// 发出之前会按 skynet-ipc 的 [`Request`] 校验一遍，不合约定的请求直接以
    /// `bad_request` 失败，不会写到管道上。
    pub async fn call(&self, method: &str, params: Option<Value>) -> CallResult {
        let shared = &*self.shared;
        let id = shared.next_id();
        let line = encode_call(id, method, params)?;

        let (sender, receiver) = oneshot::channel();
        {
            let mut inner = shared.lock();
            let Some(writer) = inner.writer.as_ref() else {
                let detail = inner
                    .state
                    .message
                    .clone()
                    .unwrap_or_else(|| "未连接".to_owned());
                return Err(ipc_error(
                    CODE_UNAVAILABLE,
                    format!("服务未连接：{detail}"),
                ));
            };
            if writer.send(line).is_err() {
                return Err(ipc_error(CODE_UNAVAILABLE, "与服务的连接已断开"));
            }
            inner.pending.insert(id, sender);
        }
        let _guard = PendingGuard { shared, id };

        match tokio::time::timeout(shared.config.call_timeout, receiver).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => Err(ipc_error(
                CODE_UNAVAILABLE,
                "与服务的连接已断开，请求没有得到应答",
            )),
            Err(_) => Err(ipc_error(
                CODE_TIMEOUT,
                format!(
                    "服务在 {} 秒内没有应答 {method}",
                    shared.config.call_timeout.as_secs()
                ),
            )),
        }
    }

    /// 连接循环，永不返回。放在一个任务里跑。
    pub async fn run(self, sink: Arc<dyn Sink>) {
        let shared = &self.shared;
        let mut delay = shared.config.retry_min;
        loop {
            let failure = match ClientOptions::new().open(&shared.config.pipe_name) {
                Ok(pipe) => session(shared, &sink, pipe).await,
                Err(error) => Failure::from_io(&error),
            };
            if shared.disconnected(failure, &sink) {
                // 刚才是连着的，说明服务大概只是重启了，从最短间隔重新开始。
                delay = shared.config.retry_min;
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(shared.config.retry_max);
        }
    }
}

/// 一条连接从建立到结束。返回结束的原因。
async fn session(shared: &Arc<Shared>, sink: &Arc<dyn Sink>, pipe: NamedPipeClient) -> Failure {
    let (read_half, mut write_half) = tokio::io::split(pipe);
    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();

    // 先订阅。订阅成功之前不对外开放写端，这样界面拿到“已连接”再去取快照时，
    // 推送已经在路上了，快照和推送之间不会有空档。
    let subscribe_id = shared.next_id();
    let (subscribed_tx, subscribed_rx) = oneshot::channel();
    shared.lock().pending.insert(subscribe_id, subscribed_tx);
    let subscribe = match serde_json::to_string(&Request {
        id: subscribe_id,
        call: Call::Subscribe,
    }) {
        Ok(text) => text + "\n",
        Err(error) => return Failure::protocol(format!("无法编码订阅请求：{error}")),
    };
    let _ = line_tx.send(subscribe);

    let writer = async {
        while let Some(line) = line_rx.recv().await {
            if let Err(error) = write_half.write_all(line.as_bytes()).await {
                return Failure::from_io(&error);
            }
        }
        Failure::closed()
    };

    let handshake = async {
        match tokio::time::timeout(shared.config.call_timeout, subscribed_rx).await {
            Ok(Ok(Ok(_))) => {
                shared.lock().writer = Some(line_tx.clone());
                shared.publish(
                    ConnectionState {
                        connected: true,
                        reason: None,
                        message: None,
                    },
                    sink,
                );
                // 订阅完成，之后由读写两端决定连接什么时候结束。
                std::future::pending::<Failure>().await
            }
            Ok(Ok(Err(error))) => {
                Failure::protocol(format!("服务拒绝了订阅请求：{}", error.message))
            }
            Ok(Err(_)) => Failure::closed(),
            Err(_) => Failure::protocol("服务没有应答订阅请求"),
        }
    };

    tokio::select! {
        failure = writer => failure,
        failure = read_loop(shared, sink, read_half) => failure,
        failure = handshake => failure,
    }
}

async fn read_loop(
    shared: &Arc<Shared>,
    sink: &Arc<dyn Sink>,
    read_half: ReadHalf<NamedPipeClient>,
) -> Failure {
    let mut reader = BufReader::with_capacity(64 * 1024, read_half);
    let mut line = Vec::with_capacity(4096);
    loop {
        line.clear();
        // 多读一个字节的余量给换行符；读满了还没有换行就是超长。
        let limit = MAX_MESSAGE_BYTES as u64 + 1;
        match (&mut reader).take(limit).read_until(b'\n', &mut line).await {
            Ok(0) => return Failure::closed(),
            Ok(_) => {}
            Err(error) => return Failure::from_io(&error),
        }
        if line.last() != Some(&b'\n') {
            if line.len() > MAX_MESSAGE_BYTES {
                return Failure::protocol("服务发来的消息超过了长度上限");
            }
            // 一行没写完连接就结束了。
            return Failure::closed();
        }
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }
        handle_line(shared, sink, &line);
    }
}

fn handle_line(shared: &Arc<Shared>, sink: &Arc<dyn Sink>, line: &[u8]) {
    match serde_json::from_slice::<ServerMessage>(line) {
        Ok(ServerMessage::Response { id, result, error }) => {
            let outcome = match error {
                Some(error) => Err(error),
                None => Ok(result.unwrap_or(Value::Null)),
            };
            let waiter = shared.lock().pending.remove(&id);
            if let Some(waiter) = waiter {
                let _ = waiter.send(outcome);
            }
        }
        Ok(ServerMessage::Event(push)) => sink.push(push),
        Err(error) => {
            // 解析不了的行：如果看得出它是哪个请求的应答，就让那个请求立刻失败，
            // 而不是一直等到超时；其余的丢弃。
            let id = serde_json::from_slice::<Value>(line)
                .ok()
                .and_then(|value| value.get("id").and_then(Value::as_u64));
            if let Some(id) = id {
                let waiter = shared.lock().pending.remove(&id);
                if let Some(waiter) = waiter {
                    let _ = waiter.send(Err(ipc_error(
                        CODE_INTERNAL,
                        format!("无法解析服务的应答：{error}"),
                    )));
                }
            }
            eprintln!("[skynet-relay] 丢弃了一条无法解析的消息：{error}");
        }
    }
}

/// 把界面给的 `method`、`params` 编码成一行请求。
fn encode_call(id: u64, method: &str, params: Option<Value>) -> Result<String, IpcError> {
    let mut object = serde_json::Map::new();
    object.insert("id".to_owned(), Value::from(id));
    object.insert("method".to_owned(), Value::from(method));
    if let Some(params) = params.filter(|params| !params.is_null()) {
        object.insert("params".to_owned(), params);
    }
    let request: Request = serde_json::from_value(Value::Object(object)).map_err(|error| {
        ipc_error(
            CODE_BAD_REQUEST,
            format!("请求 {method} 不符合 skynet-ipc 的约定：{error}"),
        )
    })?;
    let mut line = serde_json::to_string(&request)
        .map_err(|error| ipc_error(CODE_INTERNAL, format!("无法编码请求：{error}")))?;
    if line.len() > MAX_MESSAGE_BYTES {
        return Err(ipc_error(CODE_BAD_REQUEST, "请求超过了单条消息的长度上限"));
    }
    line.push('\n');
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_calls_in_contract_format() {
        assert_eq!(
            encode_call(1, "get_status", None).unwrap(),
            "{\"id\":1,\"method\":\"get_status\"}\n"
        );
        assert_eq!(
            encode_call(2, "get_status", Some(Value::Null)).unwrap(),
            "{\"id\":2,\"method\":\"get_status\"}\n"
        );
        assert_eq!(
            encode_call(3, "delete_rule", Some(serde_json::json!({ "id": 9 }))).unwrap(),
            "{\"id\":3,\"method\":\"delete_rule\",\"params\":{\"id\":9}}\n"
        );
        // 可选的参数字段不给也可以，写到线路上时是显式的 null。
        assert_eq!(
            encode_call(4, "clear_auto_bypass", Some(serde_json::json!({}))).unwrap(),
            "{\"id\":4,\"method\":\"clear_auto_bypass\",\"params\":{\"host\":null}}\n"
        );
    }

    #[test]
    fn rejects_calls_outside_the_contract() {
        let error = encode_call(1, "no_such_method", None).unwrap_err();
        assert_eq!(error.code, CODE_BAD_REQUEST);

        let error = encode_call(2, "delete_rule", None).unwrap_err();
        assert_eq!(error.code, CODE_BAD_REQUEST);

        // 带字段的方法即使字段全是可选的，也必须给 params（哪怕是 {}）。
        let error = encode_call(4, "clear_auto_bypass", None).unwrap_err();
        assert_eq!(error.code, CODE_BAD_REQUEST);
        let error = encode_call(5, "query_flows", None).unwrap_err();
        assert_eq!(error.code, CODE_BAD_REQUEST);

        let error = encode_call(
            3,
            "resolve_prompt",
            Some(serde_json::json!({ "prompt_id": 1, "allow": true, "duration": "a_week" })),
        )
        .unwrap_err();
        assert_eq!(error.code, CODE_BAD_REQUEST);
    }
}
