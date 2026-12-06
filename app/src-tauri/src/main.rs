//! Skynet 界面的 Tauri 后端。
//!
//! 这里没有业务逻辑，只是把服务的命名管道转接给网页：
//!
//! - 命令 `ipc_call(method, params)`：调用服务的一个方法，返回应答里的 `result`，
//!   失败时返回 `{code, message}`；
//! - 命令 `ipc_state()`：当前与服务的连接状态；
//! - 事件 [`EVENT_PUSH`]：服务的每一个推送，载荷是 `{event, data}`；
//! - 事件 [`EVENT_CONNECTION`]：连接状态的每一次变化，载荷是 `{connected, reason, message}`。
//!
//! 连接、重连和请求配对都在 `skynet-relay` 里。

// 发布版不要弹出控制台窗口。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;

use serde_json::Value;
use skynet_ipc::{IpcError, Push};
use skynet_relay::{ConnectionState, Relay, RelayConfig, Sink};
use tauri::{AppHandle, Emitter, Manager, State, UserAttentionType};

/// 服务推送。载荷：`{ "event": "flow_opened", "data": { ... } }`。
const EVENT_PUSH: &str = "skynet:push";
/// 连接状态变化。载荷：[`ConnectionState`]。
const EVENT_CONNECTION: &str = "skynet:connection";
const MAIN_WINDOW: &str = "main";

#[tauri::command]
async fn ipc_call(
    relay: State<'_, Relay>,
    method: String,
    params: Option<Value>,
) -> Result<Value, IpcError> {
    relay.call(&method, params).await
}

#[tauri::command]
fn ipc_state(relay: State<'_, Relay>) -> ConnectionState {
    relay.state()
}

struct WebviewSink {
    app: AppHandle,
}

impl Sink for WebviewSink {
    fn push(&self, push: Push) {
        // 先把窗口叫出来再发事件也无妨，两者都不阻塞。
        if matches!(push, Push::Prompt(_)) {
            alert_user(&self.app);
        }
        // `Push` 序列化出来正好是 {event, data}。
        let _ = self.app.emit(EVENT_PUSH, &push);
    }

    fn connection(&self, state: ConnectionState) {
        let _ = self.app.emit(EVENT_CONNECTION, &state);
    }
}

/// 有连接在等用户决定：它被挂起着，超时（默认 30 秒）就按拒绝处理，所以必须让用户注意到。
fn alert_user(app: &AppHandle) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW) else {
        return;
    };
    let _ = window.unminimize();
    let _ = window.show();
    if window.is_focused().unwrap_or(false) {
        return;
    }
    // Windows 不一定允许后台程序抢走前台：先短暂置顶，把窗口提到其他窗口上面，再请求焦点。
    // 焦点没拿到的话，任务栏按钮会一直闪烁到用户点开为止。
    let _ = window.set_always_on_top(true);
    let _ = window.set_focus();
    let _ = window.set_always_on_top(false);
    let _ = window.request_user_attention(Some(UserAttentionType::Critical));
}

fn main() {
    // 开发时服务可能用 `--pipe` 换了管道名，这里用环境变量跟着换。
    let relay = match std::env::var("SKYNET_PIPE") {
        Ok(pipe_name) if !pipe_name.is_empty() => Relay::new(RelayConfig {
            pipe_name,
            ..RelayConfig::default()
        }),
        _ => Relay::default(),
    };

    tauri::Builder::default()
        .manage(relay.clone())
        .invoke_handler(tauri::generate_handler![ipc_call, ipc_state])
        .setup(move |app| {
            let sink = Arc::new(WebviewSink {
                app: app.handle().clone(),
            });
            tauri::async_runtime::spawn(relay.run(sink));
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("启动 Skynet 界面失败");
}
