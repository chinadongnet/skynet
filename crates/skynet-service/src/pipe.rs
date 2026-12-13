//! 界面接口：命名管道上的 JSON 行协议（见 [`skynet_ipc`]）。
//!
//! 这个接口能改防火墙规则、安装根证书、读解密后的明文，所以管道默认只允许
//! SYSTEM 和管理员连接，并拒绝来自网络的连接。

use std::ffi::c_void;
use std::ptr;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use skynet_ipc::{Call, Push, Request, ServerMessage, MAX_MESSAGE_BYTES};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{broadcast, mpsc, watch, Semaphore};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

use crate::core::Core;

/// 只有 SYSTEM 和管理员可以连接。
pub const SDDL_ADMINS_ONLY: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
/// 开发用：额外允许本机登录的普通用户读写。
pub const SDDL_WITH_INTERACTIVE_USERS: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

/// 每个连接同时在执行的调用数上限。
const MAX_CONCURRENT_CALLS: usize = 16;

/// 由 SDDL 文本构造的安全描述符。
struct SecurityDescriptor(*mut c_void);

// SAFETY: 安全描述符构造之后只读。
unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<SecurityDescriptor> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = ptr::null_mut();
        // SAFETY: wide 以 0 结尾；descriptor 是有效的输出，成功后由 LocalFree 释放。
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("解析管道的访问控制描述失败");
        }
        Ok(SecurityDescriptor(descriptor))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: 指针由 ConvertStringSecurityDescriptorToSecurityDescriptorW 分配。
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn create_instance(name: &str, security: &SecurityDescriptor, first: bool) -> std::io::Result<NamedPipeServer> {
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.0,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        // 第一个实例必须由我们创建：防止别的进程抢先占用这个名字冒充服务。
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // SAFETY: attributes 指向一个填写完整、在调用期间有效的 SECURITY_ATTRIBUTES。
    unsafe { options.create_with_security_attributes_raw(name, (&mut attributes as *mut SECURITY_ATTRIBUTES).cast()) }
}

/// 在 `name` 上提供接口，直到 `shutdown` 变为 true。
pub async fn serve(core: Arc<Core>, name: String, sddl: &str, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let security = SecurityDescriptor::from_sddl(sddl)?;
    let mut server = create_instance(&name, &security, true)
        .map_err(|error| anyhow!("创建管道 {name} 失败：{error}（是不是已经有一个服务在运行？）"))?;
    tracing::info!(name, "界面接口已就绪");

    loop {
        tokio::select! {
            connected = server.connect() => {
                // 先备好下一个实例再处理这个连接，中间不留"没有实例可连"的空档。
                let next = create_instance(&name, &security, false).context("创建管道实例失败")?;
                let client = std::mem::replace(&mut server, next);
                match connected {
                    Ok(()) => {
                        let core = core.clone();
                        tokio::spawn(async move {
                            if let Err(error) = handle_client(core, client).await {
                                tracing::debug!(error = format!("{error:#}"), "界面连接结束");
                            }
                        });
                    }
                    Err(error) => tracing::warn!(%error, "接受界面连接失败"),
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
            }
        }
    }
}

/// 要写给界面的东西。
enum Outgoing {
    Message(ServerMessage),
    /// 从现在起把推送也发给这个连接。
    Subscribe(broadcast::Receiver<Arc<Push>>),
}

async fn write_message<W: AsyncWriteExt + Unpin>(writer: &mut W, message: &ServerMessage) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(message).map_err(std::io::Error::other)?;
    line.push(b'\n');
    writer.write_all(&line).await
}

async fn handle_client(core: Arc<Core>, pipe: NamedPipeServer) -> Result<()> {
    let (reader, mut writer) = tokio::io::split(pipe);
    let (outgoing, mut queue) = mpsc::channel::<Outgoing>(1024);

    // 写的一侧：应答和推送都从这里出去，保证每一行是完整的。
    let writer_task = tokio::spawn(async move {
        let mut pushes: Option<broadcast::Receiver<Arc<Push>>> = None;
        loop {
            tokio::select! {
                item = queue.recv() => match item {
                    Some(Outgoing::Message(message)) => write_message(&mut writer, &message).await?,
                    Some(Outgoing::Subscribe(receiver)) => pushes = Some(receiver),
                    None => return Ok::<(), std::io::Error>(()),
                },
                push = async {
                    match pushes.as_mut() {
                        Some(receiver) => receiver.recv().await,
                        None => std::future::pending().await,
                    }
                } => match push {
                    Ok(push) => write_message(&mut writer, &ServerMessage::Event((*push).clone())).await?,
                    // 界面读得太慢，中间的推送被丢了：告诉它数据不完整了。
                    Err(broadcast::error::RecvError::Lagged(count)) => {
                        write_message(&mut writer, &ServerMessage::Event(Push::EventsLost { count })).await?
                    }
                    Err(broadcast::error::RecvError::Closed) => pushes = None,
                },
            }
        }
    });

    let calls = Arc::new(Semaphore::new(MAX_CONCURRENT_CALLS));
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    let result = loop {
        line.clear();
        let count = (&mut reader)
            .take(MAX_MESSAGE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .await;
        match count {
            Ok(0) => break Ok(()),
            Ok(_) if !line.ends_with(b"\n") && line.len() > MAX_MESSAGE_BYTES => {
                break Err(anyhow!("收到超过 {MAX_MESSAGE_BYTES} 字节的消息"));
            }
            Ok(_) => {}
            Err(error) => break Err(error.into()),
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim();
        if text.is_empty() {
            continue;
        }

        let request: Request = match serde_json::from_str(text) {
            Ok(request) => request,
            Err(error) => {
                // 尽量把请求里的 id 带回去，界面才知道是哪个调用出了错。
                let id = serde_json::from_str::<serde_json::Value>(text)
                    .ok()
                    .and_then(|value| value.get("id").and_then(serde_json::Value::as_u64))
                    .unwrap_or(0);
                let message = ServerMessage::err(id, "bad_request", format!("无法解析请求：{error}"));
                if outgoing.send(Outgoing::Message(message)).await.is_err() {
                    break Ok(());
                }
                continue;
            }
        };

        if matches!(request.call, Call::Subscribe) {
            // 先订阅再应答：应答之后发生的事情一件都不会漏。
            let subscribed = outgoing.send(Outgoing::Subscribe(core.subscribe())).await.is_ok()
                && outgoing
                    .send(Outgoing::Message(ServerMessage::ok(request.id, &())))
                    .await
                    .is_ok();
            if !subscribed {
                break Ok(());
            }
            continue;
        }

        // 调用放到阻塞线程上并发执行：一个慢查询不会挡住"回答询问"。
        let Ok(permit) = calls.clone().acquire_owned().await else {
            break Ok(());
        };
        let core = core.clone();
        let outgoing = outgoing.clone();
        tokio::spawn(async move {
            let id = request.id;
            let message = tokio::task::spawn_blocking(move || crate::api::dispatch(&core, id, request.call))
                .await
                .unwrap_or_else(|error| ServerMessage::err(id, "internal", format!("处理请求时出错：{error}")));
            let _ = outgoing.send(Outgoing::Message(message)).await;
            drop(permit);
        });
    };

    drop(outgoing);
    // 还在执行的调用各自拿着发送端，它们结束后写的一侧自然退出；界面已经断开时直接中止。
    writer_task.abort();
    result
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{json, Value};
    use skynet_ipc::Settings;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};

    use super::*;
    use crate::core::tests::{established, tcp_out, Harness, BROWSER};

    fn unique_name(tag: &str) -> String {
        format!(r"\\.\pipe\skynet-test-{tag}-{}", std::process::id())
    }

    struct Client {
        reader: BufReader<tokio::io::ReadHalf<NamedPipeClient>>,
        writer: tokio::io::WriteHalf<NamedPipeClient>,
    }

    impl Client {
        async fn connect(name: &str) -> Client {
            // 服务端的任务刚启动时管道可能还没建好。
            for _ in 0..100 {
                match ClientOptions::new().open(name) {
                    Ok(pipe) => {
                        let (reader, writer) = tokio::io::split(pipe);
                        return Client {
                            reader: BufReader::new(reader),
                            writer,
                        };
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
            panic!("连不上 {name}");
        }

        async fn send(&mut self, line: &str) {
            self.writer.write_all(line.as_bytes()).await.unwrap();
            self.writer.write_all(b"\n").await.unwrap();
        }

        async fn receive(&mut self) -> Value {
            let mut line = String::new();
            let count = tokio::time::timeout(Duration::from_secs(10), self.reader.read_line(&mut line))
                .await
                .expect("等待服务应答超时")
                .unwrap();
            assert_ne!(count, 0, "服务关闭了连接");
            serde_json::from_str(&line).unwrap()
        }

        async fn call(&mut self, request: Value) -> Value {
            self.send(&request.to_string()).await;
            self.receive().await
        }
    }

    #[test]
    fn calls_errors_and_pushes_over_a_real_pipe() {
        let harness = Harness::new(Settings::default());
        let core = harness.core.clone();
        let name = unique_name("calls");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (shutdown, signal) = watch::channel(false);
        let server = {
            let core = core.clone();
            let name = name.clone();
            runtime.spawn(async move { serve(core, name, SDDL_WITH_INTERACTIVE_USERS, signal).await })
        };

        runtime.block_on(async {
            let mut client = Client::connect(&name).await;

            let reply = client.call(json!({"id": 1, "method": "get_status"})).await;
            assert_eq!(reply["type"], "response");
            assert_eq!(reply["id"], 1);
            assert_eq!(reply["result"]["backend"], "driver");
            assert_eq!(reply["result"]["mode"], "monitor");
            assert_eq!(reply["result"]["rules_revision"], 0);
            assert_eq!(reply["result"]["cache_pending"], false);
            std::fs::create_dir(core.paths().rules.with_extension("tmp")).unwrap();
            let reply = client
                .call(json!({"id": 2, "method": "save_rule", "params": {"name":"测试写失败"}}))
                .await;
            assert_eq!(reply["error"]["code"], "internal");
            std::fs::remove_dir(core.paths().rules.with_extension("tmp")).unwrap();

            // 写错的请求得到带原编号的错误，连接不断。
            let reply = client.call(json!({"id": 7, "method": "no_such_method"})).await;
            assert_eq!((&reply["id"], &reply["error"]["code"]), (&json!(7), &json!("bad_request")));
            client.send("this is not json").await;
            let reply = client.receive().await;
            assert_eq!(reply["error"]["code"], "bad_request");

            let reply = client.call(json!({"id": 8, "method": "get_http", "params": {"id": 424242}})).await;
            assert_eq!(reply["error"]["code"], "not_found");

            // 没订阅的连接收不到推送：这条流的事件不应该出现在后面的应答之前。
            core.handle_event(established(1, BROWSER, tcp_out("10.0.0.2:40000", "1.1.1.1:443")));
            let reply = client.call(json!({"id": 9, "method": "subscribe"})).await;
            assert_eq!((&reply["type"], &reply["id"]), (&json!("response"), &json!(9)));

            core.handle_event(established(2, BROWSER, tcp_out("10.0.0.2:40001", "1.1.1.1:443")));
            let event = client.receive().await;
            assert_eq!(event["type"], "event");
            assert_eq!(event["event"], "flow_opened");
            assert_eq!(event["data"]["local_port"], 40001);
            assert_eq!(event["data"]["app"]["name"], "browser.exe");

            // 一个会改状态的调用，以及它引出的推送。
            let reply = client
                .call(json!({"id": 10, "method": "save_rule", "params": {
                    "name": "放行浏览器", "enabled": true, "action": "allow", "app_path": r"C:\apps\browser.exe"
                }}))
                .await;
            // 应答和状态推送由不同任务发送，两种先后顺序都合法。
            let other = client.receive().await;
            let (reply, event) = if reply["type"] == "response" {
                (reply, other)
            } else {
                (other, reply)
            };
            assert_eq!(reply["id"], 10);
            assert!(reply["result"]["id"].as_u64().unwrap() >= 1000, "{reply}");
            assert_eq!(event["event"], "status_changed");
            assert_eq!(event["data"]["rules_revision"], 1);
            assert_eq!(event["data"]["flushed_revision"], 1);
            let reply = client.call(json!({"id": 11, "method": "list_active_flows"})).await;
            assert_eq!(reply["result"].as_array().unwrap().len(), 2);

            // 第二个连接可以同时使用。
            let mut second = Client::connect(&name).await;
            let reply = second.call(json!({"id": 1, "method": "list_rules"})).await;
            assert!(reply["result"].as_array().unwrap().iter().any(|rule| rule["name"] == "放行浏览器"));
        });

        shutdown.send(true).unwrap();
        runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(5), server).await })
            .expect("服务端应当在收到停止信号后退出")
            .unwrap()
            .unwrap();
    }

    #[test]
    fn a_second_server_cannot_take_over_the_name() {
        let harness = Harness::new(Settings::default());
        let name = unique_name("exclusive");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (_shutdown, signal) = watch::channel(false);
        let first = runtime.spawn(serve(harness.core.clone(), name.clone(), SDDL_ADMINS_ONLY, signal.clone()));
        runtime.block_on(async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let error = serve(harness.core.clone(), name.clone(), SDDL_ADMINS_ONLY, signal)
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("已经有一个服务在运行"), "{error:#}");
        });
        first.abort();
    }

    #[test]
    fn oversized_messages_end_the_connection() {
        let harness = Harness::new(Settings::default());
        let name = unique_name("oversized");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (_shutdown, signal) = watch::channel(false);
        let server = runtime.spawn(serve(
            harness.core.clone(),
            name.clone(),
            SDDL_WITH_INTERACTIVE_USERS,
            signal,
        ));
        runtime.block_on(async {
            let mut client = Client::connect(&name).await;
            let chunk = vec![b'x'; 1 << 20];
            let mut closed = false;
            for _ in 0..(MAX_MESSAGE_BYTES >> 20) + 2 {
                if client.writer.write_all(&chunk).await.is_err() {
                    closed = true;
                    break;
                }
            }
            if !closed {
                let mut line = String::new();
                let result = tokio::time::timeout(Duration::from_secs(10), client.reader.read_line(&mut line))
                    .await
                    .expect("服务应当断开连接");
                assert!(matches!(result, Ok(0) | Err(_)), "不应当收到应答：{line}");
            }
        });
        server.abort();
    }
}