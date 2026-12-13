//! Skynet 服务与界面之间的契约。
//!
//! 传输：命名管道 [`PIPE_NAME`]，UTF-8 文本，每行一个 JSON 对象（以 `\n` 结尾）。
//!
//! - 界面发给服务：[`Request`]，形如 `{"id":1,"method":"get_status"}` 或
//!   `{"id":2,"method":"query_flows","params":{...}}`
//! - 服务发给界面：[`ServerMessage`]
//!   - 应答：`{"type":"response","id":1,"result":...}` 或
//!     `{"type":"response","id":1,"error":{"code":"...","message":"..."}}`
//!   - 推送：`{"type":"event","event":"flow_opened","data":{...}}`
//!
//! 所有时间戳都是 Unix 毫秒（UTC）。数据模型在 [`model`] 里，
//! 界面一侧的 TypeScript 类型（`app/src/api/types.ts`）与之对应。

pub mod model;

use serde::{Deserialize, Serialize};

pub use model::*;

/// 服务监听的命名管道。
pub const PIPE_NAME: &str = r"\\.\pipe\skynet-service";

/// 单条消息的最大长度。超过这个长度的行会被当作协议错误并断开连接。
///
/// 明文记录的单个正文上限是 16 MiB；一次 `get_http` 可能同时带回请求和响应正文，
/// Base64 大约再膨胀 4/3，再加上 JSON 头字段，32 MiB 不够，所以留到 64 MiB。
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    /// 由界面分配，应答里原样带回。
    pub id: u64,
    #[serde(flatten)]
    pub call: Call,
}

/// 界面可以调用的方法。每个变体的注释里写明了应答 `result` 的类型。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Call {
    /// → [`Status`]
    GetStatus,
    /// → [`Settings`]
    GetSettings,
    /// 整体替换设置。→ [`Settings`]（服务规范化之后的结果）
    SetSettings(Settings),

    /// 订阅推送。没有订阅的连接不会收到任何推送。→ `null`
    Subscribe,

    /// 当前活动的流。→ `Vec<FlowInfo>`
    ListActiveFlows,
    /// 正在等待决定的询问。→ `Vec<PromptInfo>`
    ListPrompts,
    /// 回答一个询问。→ `null`
    ResolvePrompt(PromptAnswer),

    /// → `Vec<Rule>`
    ListRules,
    /// `id` 为 0 表示新建。→ [`Rule`]（保存后的结果）
    SaveRule(Rule),
    /// → `null`
    DeleteRule { id: u64 },

    /// 历史连接记录。→ [`FlowPage`]
    QueryFlows(FlowQuery),
    /// 按程序、域名等分组的流量统计。→ `Vec<StatRow>`
    QueryStats(StatsQuery),
    /// 流量随时间的变化。→ `Vec<TimeBucket>`
    QueryTimeline(TimelineQuery),

    /// 解密得到的 HTTP 记录。→ [`HttpPage`]
    QueryHttp(HttpQuery),
    /// 一条 HTTP 记录的完整内容。→ [`HttpDetail`]
    GetHttp { id: u64 },

    /// → [`TlsStatus`]
    GetTlsStatus,
    /// 生成（如果还没有）根证书并装入系统受信任根存储。→ [`TlsStatus`]
    InstallCa,
    /// 从系统受信任根存储移除根证书，并关闭解密。→ [`TlsStatus`]
    UninstallCa,
    /// 根证书的 PEM 文本，用于导入 Firefox、Java 等自带信任库的程序。→ `String`
    ExportCa,
    /// 把一个域名从自动免解密名单里移除，下次连接会重新尝试解密；
    /// `host` 为空表示清空整个名单。→ [`TlsStatus`]
    ClearAutoBypass {
        #[serde(default)]
        host: Option<String>,
    },

    /// 立即按保留策略清理一次。→ [`StoreStatus`]
    RunRetention,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Response {
        id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<IpcError>,
    },
    Event(Push),
}

impl ServerMessage {
    pub fn ok<T: Serialize>(id: u64, result: &T) -> Self {
        match serde_json::to_value(result) {
            Ok(value) => ServerMessage::Response {
                id,
                result: Some(value),
                error: None,
            },
            Err(error) => ServerMessage::err(id, "internal", error.to_string()),
        }
    }

    pub fn err(id: u64, code: &str, message: impl Into<String>) -> Self {
        ServerMessage::Response {
            id,
            result: None,
            error: Some(IpcError {
                code: code.to_owned(),
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    /// 机器可读的错误类别：`bad_request`、`not_found`、`unavailable`、`internal`、`remember_failed`。
    pub code: String,
    /// 给人看的说明。
    pub message: String,
}

/// 服务主动推送的事件。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum Push {
    /// 一条新的流（或一次被拒绝的连接尝试）。
    FlowOpened(FlowInfo),
    /// 活动流的计数或域名有更新。
    FlowUpdated(FlowUpdate),
    /// 流结束。携带最终状态。
    FlowClosed(FlowInfo),
    /// 阻止模式下有连接在等待决定。
    Prompt(PromptInfo),
    /// 询问已经有了结果（用户回答、超时或服务断开）。
    PromptResolved(PromptResolved),
    /// 捕获到一条 HTTP 记录。
    HttpCaptured(HttpSummary),
    /// 状态有变化（模式切换、驱动连接状态、证书状态等）。
    StatusChanged(Status),
    /// 驱动事件队列溢出，丢了 `count` 个事件，界面上的实时数据可能不完整。
    EventsLost { count: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_wire_format() {
        let request: Request = serde_json::from_str(r#"{"id":1,"method":"get_status"}"#).unwrap();
        assert_eq!(request.id, 1);
        assert!(matches!(request.call, Call::GetStatus));

        let request: Request =
            serde_json::from_str(r#"{"id":2,"method":"delete_rule","params":{"id":9}}"#).unwrap();
        assert!(matches!(request.call, Call::DeleteRule { id: 9 }));

        let request: Request = serde_json::from_str(
            r#"{"id":3,"method":"resolve_prompt","params":{"prompt_id":5,"allow":true,"duration":"forever","scope":"host"}}"#,
        )
        .unwrap();
        let Call::ResolvePrompt(answer) = request.call else {
            panic!("应当是 resolve_prompt");
        };
        assert_eq!(answer.prompt_id, 5);
        assert!(answer.allow);
        assert_eq!(answer.duration, RememberDuration::Forever);
        assert_eq!(answer.scope, RememberScope::Host);

        let text = serde_json::to_string(&Request {
            id: 4,
            call: Call::GetHttp { id: 12 },
        })
        .unwrap();
        assert_eq!(text, r#"{"id":4,"method":"get_http","params":{"id":12}}"#);
    }

    #[test]
    fn query_params_are_all_optional() {
        let request: Request =
            serde_json::from_str(r#"{"id":1,"method":"query_flows","params":{}}"#).unwrap();
        let Call::QueryFlows(query) = request.call else {
            panic!("应当是 query_flows");
        };
        assert_eq!(query.limit, 200);
        assert_eq!(query.offset, 0);
        assert!(query.app.is_none());
    }

    #[test]
    fn phase_ab_accepts_legacy_status_and_rules() {
        let mut old = serde_json::to_value(Status::default()).unwrap();
        for field in [
            "apply_error",
            "cache_pending",
            "rules_revision",
            "flushed_revision",
            "redirect_receipt",
        ] {
            old.as_object_mut().unwrap().remove(field);
        }
        old["tls"].as_object_mut().unwrap().remove("redirect_uncertain");
        assert_eq!(serde_json::from_value::<Status>(old).unwrap(), Status::default());
        let mut rule: Rule = serde_json::from_str(r#"{"name":"全局规则"}"#).unwrap();
        assert!(!rule.from_prompt);
        rule.from_prompt = true;
        let wire = serde_json::to_value(&rule).unwrap();
        assert_eq!(serde_json::from_value::<Rule>(wire).unwrap(), rule);
        let error = serde_json::to_value(ServerMessage::err(9, "remember_failed", "未保存")).unwrap();
        assert_eq!(error["error"]["code"], "remember_failed");
    }

    #[test]
    fn response_wire_format() {
        let ok = ServerMessage::ok(7, &vec![1, 2, 3]);
        assert_eq!(
            serde_json::to_string(&ok).unwrap(),
            r#"{"type":"response","id":7,"result":[1,2,3]}"#
        );

        let err = ServerMessage::err(8, "not_found", "没有这条规则");
        assert_eq!(
            serde_json::to_string(&err).unwrap(),
            r#"{"type":"response","id":8,"error":{"code":"not_found","message":"没有这条规则"}}"#
        );
    }

    #[test]
    fn push_wire_format() {
        let push = ServerMessage::Event(Push::EventsLost { count: 3 });
        assert_eq!(
            serde_json::to_string(&push).unwrap(),
            r#"{"type":"event","event":"events_lost","data":{"count":3}}"#
        );

        let push = ServerMessage::Event(Push::PromptResolved(PromptResolved {
            prompt_id: 5,
            allowed: false,
            reason: PromptOutcome::Timeout,
        }));
        assert_eq!(
            serde_json::to_string(&push).unwrap(),
            r#"{"type":"event","event":"prompt_resolved","data":{"prompt_id":5,"allowed":false,"reason":"timeout"}}"#
        );
    }

    #[test]
    fn settings_round_trip_and_defaults() {
        let defaults = Settings::default();
        let text = serde_json::to_string(&defaults).unwrap();
        let parsed: Settings = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, defaults);

        // 旧版本写下的、缺字段的设置文件仍然能读。
        let partial: Settings = serde_json::from_str(r#"{"mode":"block"}"#).unwrap();
        assert_eq!(partial.mode, Mode::Block);
        assert_eq!(partial.pend_timeout_secs, defaults.pend_timeout_secs);
        assert_eq!(partial.tls, defaults.tls);
    }
}
