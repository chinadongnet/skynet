//! 用界面的中继连一次真实的服务，把看到的东西打印出来。
//!
//! 界面连不上服务、或者怀疑界面和服务的数据格式对不上时用它来排查：
//! 它走的是和界面完全相同的连接、订阅、调用路径，只是没有窗口。
//!
//! ```text
//! cargo run -p skynet-relay --example probe                      # 连默认的管道
//! cargo run -p skynet-relay --example probe -- \\.\pipe\my-pipe  # 连指定的管道
//! ```
//!
//! 所有调用都成功时退出码为 0。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use skynet_ipc::Push;
use skynet_relay::{ConnectionState, Relay, RelayConfig, Sink};

#[derive(Default)]
struct Printer {
    pushes: AtomicUsize,
}

impl Sink for Printer {
    fn push(&self, push: Push) {
        let seen = self.pushes.fetch_add(1, Ordering::Relaxed);
        // 只打印前几条，推送可能很多。
        if seen < 5 {
            let text = serde_json::to_string(&push).unwrap_or_default();
            println!("推送  {}", shorten(&text, 160));
        }
    }

    fn connection(&self, state: ConnectionState) {
        match state.message {
            Some(message) => println!("连接  {message}"),
            None => println!("连接  已连接并订阅"),
        }
    }
}

fn shorten(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_owned();
    }
    let head: String = text.chars().take(limit).collect();
    format!("{head}…")
}

fn describe(value: &Value) -> String {
    match value {
        Value::Array(items) => format!("{} 项", items.len()),
        Value::Object(map) => match (map.get("total"), map.get("rows")) {
            (Some(total), Some(Value::Array(rows))) => format!("共 {total} 条，返回 {} 条", rows.len()),
            _ => shorten(&value.to_string(), 200),
        },
        other => shorten(&other.to_string(), 200),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut config = RelayConfig {
        call_timeout: Duration::from_secs(10),
        ..RelayConfig::default()
    };
    if let Some(pipe) = std::env::args().nth(1) {
        config.pipe_name = pipe;
    }
    println!("管道  {}", config.pipe_name);

    let relay = Relay::new(config);
    let printer = Arc::new(Printer::default());
    tokio::spawn(relay.clone().run(printer.clone()));

    // 等连接建立，最多 5 秒。
    for _ in 0..50 {
        if relay.state().connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !relay.state().connected {
        let state = relay.state();
        eprintln!("没有连上服务：{}", state.message.unwrap_or_else(|| "原因未知".to_owned()));
        std::process::exit(2);
    }

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0);
    let calls: Vec<(&str, Option<Value>)> = vec![
        ("get_status", None),
        ("get_settings", None),
        ("list_active_flows", None),
        ("list_prompts", None),
        ("list_rules", None),
        ("query_flows", Some(json!({ "limit": 5 }))),
        ("query_stats", Some(json!({ "group_by": "app", "limit": 5 }))),
        (
            "query_timeline",
            Some(json!({ "from": now_ms - 3_600_000, "to": now_ms, "bucket_secs": 300 })),
        ),
        ("query_http", Some(json!({ "limit": 5 }))),
        ("get_tls_status", None),
    ];

    let mut failures = 0;
    for (method, params) in calls {
        match relay.call(method, params).await {
            Ok(value) => println!("调用  {method:<18} 成功  {}", describe(&value)),
            Err(error) => {
                failures += 1;
                println!("调用  {method:<18} 失败  [{}] {}", error.code, error.message);
            }
        }
    }

    // 再听几秒推送。
    tokio::time::sleep(Duration::from_secs(3)).await;
    println!("推送  共收到 {} 条", printer.pushes.load(Ordering::Relaxed));

    std::process::exit(if failures == 0 { 0 } else { 1 });
}
