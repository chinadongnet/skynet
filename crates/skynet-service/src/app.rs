//! 把各个部件组装起来运行。

use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use anyhow::{Context, Result};
use skynet_proxy::{BypassReason, CaptureSink, ConnInfo, ConnMode, Exchange};
use skynet_store::Store;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};

use crate::core::{Core, Paths, ProxyEvent};
use crate::driver::DriverTask;
use crate::iphlp::IphlpTask;
use crate::process::ProcessInspector;
use crate::rules::RuleEngine;
use crate::tls::{SystemTrust, TlsDeps, TlsManager};
use crate::util::now_ms;

pub struct Options {
    pub data_dir: PathBuf,
    /// 不连接驱动，改用系统的连接表（只能查看，不能拦截）。
    pub no_driver: bool,
    /// 管道的访问控制，SDDL 文本。
    pub pipe_sddl: String,
    pub pipe_name: String,
    /// 把数据目录的访问权限收紧到 SYSTEM 和管理员。
    pub secure_data_dir: bool,
}

/// 默认的数据目录：`%ProgramData%\Skynet`。
pub fn default_data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(base).join("Skynet")
}

/// 把一个目录的访问权限设为"只有 SYSTEM 和管理员，子项继承，不从上级继承"。
///
/// 数据目录里有解密出来的明文和连接历史；`%ProgramData%` 下新建的目录默认所有用户可读。
pub fn restrict_to_admins(dir: &Path) -> Result<()> {
    let sddl: Vec<u16> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let path: Vec<u16> = dir.as_os_str().to_string_lossy().encode_utf16().chain(Some(0)).collect();
    let mut descriptor = ptr::null_mut();
    // SAFETY: 两个字符串都以 0 结尾；descriptor 成功后由 LocalFree 释放；
    // dacl 指向 descriptor 内部，只在释放之前使用。
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error()).context("构造访问控制列表失败");
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        let ok = GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
        let status = if ok == 0 || present == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            match SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            ) {
                0 => Ok(()),
                code => Err(std::io::Error::from_raw_os_error(code as i32)),
            }
        };
        LocalFree(descriptor);
        status.with_context(|| format!("收紧 {} 的访问权限失败", dir.display()))
    }
}

/// 代理输出队列的容量。满了就丢弃新事件并计数，不能让写库拖垮转发和内存。
const CAPTURE_QUEUE_CAPACITY: usize = 4096;

/// 代理的输出先进有界队列，由专门的线程交给核心（写库可能慢，不能挡住转发）。
struct ChannelSink {
    tx: mpsc::SyncSender<ProxyEvent>,
    dropped: Arc<AtomicU64>,
}

impl ChannelSink {
    fn try_push(&self, event: ProxyEvent) {
        if self.tx.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl CaptureSink for ChannelSink {
    fn connection(&self, conn: &ConnInfo, mode: ConnMode) {
        self.try_push(ProxyEvent::Connection(conn.clone(), mode));
    }
    fn exchange(&self, conn: &ConnInfo, exchange: Exchange) {
        self.try_push(ProxyEvent::Exchange(conn.clone(), Box::new(exchange)));
    }
    fn bypassed(&self, _conn: &ConnInfo, host: &str, reason: BypassReason, detail: &str) {
        self.try_push(ProxyEvent::Bypassed {
            host: host.to_owned(),
            reason,
            detail: detail.to_owned(),
        });
    }
}

enum BackendTask {
    Driver(DriverTask),
    Iphlp(IphlpTask),
}

/// 启动服务并一直运行到 `wait` 返回。
pub fn run(options: Options, wait: impl FnOnce(&tokio::runtime::Runtime)) -> Result<()> {
    std::fs::create_dir_all(&options.data_dir)
        .with_context(|| format!("创建数据目录 {} 失败", options.data_dir.display()))?;
    if options.secure_data_dir {
        restrict_to_admins(&options.data_dir)?;
    }
    let paths = Paths::new(&options.data_dir);
    tracing::info!(dir = %options.data_dir.display(), version = env!("CARGO_PKG_VERSION"), "Skynet 服务启动");

    let settings = crate::settings::load(&paths.settings)?;
    let rules = RuleEngine::load(&paths.rules)?;
    let store = Arc::new(Store::open(&paths.store).context("打开存储失败")?);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("skynet-async")
        .build()
        .context("创建异步运行时失败")?;

    // 代理要通过核心向驱动查询连接的来历，而核心又要先有代理才能建出来：
    // 先给代理一个空位，核心建好之后再填进去。
    let core_slot: Arc<std::sync::OnceLock<std::sync::Weak<Core>>> = Arc::new(std::sync::OnceLock::new());
    let lookup = {
        let core_slot = core_slot.clone();
        move |family: u8, local_port: u16| core_slot.get()?.upgrade()?.query_redirect(family, local_port)
    };

    let (proxy_events, proxy_queue) = mpsc::sync_channel::<ProxyEvent>(CAPTURE_QUEUE_CAPACITY);
    let capture_dropped = Arc::new(AtomicU64::new(0));
    let tls = TlsManager::new(
        &paths.ca,
        TlsDeps {
            trust: Arc::new(SystemTrust),
            protector: Arc::new(skynet_proxy::dpapi::Dpapi),
            origdst: Arc::new(skynet_proxy::origdst::WfpRedirect::new(Arc::new(lookup))),
            upstream: Arc::new(skynet_proxy::platform_upstream_config),
            runtime: runtime.handle().clone(),
        },
        Arc::new(ChannelSink {
            tx: proxy_events,
            dropped: capture_dropped.clone(),
        }),
    );
    let core = Core::new(
        paths,
        store,
        Arc::new(ProcessInspector::new()),
        tls,
        settings,
        rules,
    );

    let _ = core_slot.set(Arc::downgrade(&core));

    // 服务启动之前解析过的名字不会再出现在网络上，从系统的 DNS 缓存里补上，
    // 否则按域名写的规则对这些地址不起作用。放在后台做，不耽误启动。
    {
        let core = core.clone();
        let _ = std::thread::Builder::new().name("skynet-dnsseed".into()).spawn(move || {
            let answers = crate::dnscache::read_system_cache();
            let added = core.seed_names(&answers);
            tracing::info!(names = answers.len(), addresses = added, "已从系统 DNS 缓存补上域名");
        });
    }

    let stop = Arc::new(AtomicBool::new(false));
    let capture_stop = Arc::new(AtomicBool::new(false));

    // 代理的输出：攒成一批交给核心。
    let capture_thread = {
        let core = core.clone();
        let stop = capture_stop.clone();
        let dropped = capture_dropped;
        std::thread::Builder::new()
            .name("skynet-capture".into())
            .spawn(move || {
                let report_drops = |core: &Core, dropped: &AtomicU64| {
                    let count = dropped.swap(0, Ordering::Relaxed);
                    if count > 0 {
                        tracing::warn!(count, "明文捕获队列已满，丢弃了事件");
                        core.note_capture_drops(count);
                    }
                };
                loop {
                    report_drops(&core, &dropped);
                    let first = match proxy_queue.recv_timeout(Duration::from_millis(250)) {
                        Ok(event) => event,
                        Err(mpsc::RecvTimeoutError::Timeout) if stop.load(Ordering::SeqCst) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    let mut batch = vec![first];
                    while batch.len() < 256 {
                        match proxy_queue.try_recv() {
                            Ok(event) => batch.push(event),
                            Err(_) => break,
                        }
                    }
                    core.handle_proxy_events(batch);
                    // 停止之后不再等代理连接源源不断地送来新事件（监听任务 abort 后
                    // 已建立的转发仍可能继续跑）：再非阻塞地掏空队列就退出。
                    if stop.load(Ordering::SeqCst) {
                        let mut rest = Vec::new();
                        while rest.len() < 1024 {
                            match proxy_queue.try_recv() {
                                Ok(event) => rest.push(event),
                                Err(_) => break,
                            }
                        }
                        if !rest.is_empty() {
                            core.handle_proxy_events(rest);
                        }
                        break;
                    }
                }
                report_drops(&core, &dropped);
            })
            .context("创建线程失败")?
    };

    // 定时处理：每秒一次小的，每小时一次保留策略（启动一分钟后先跑一次）。
    let timer_thread = {
        let core = core.clone();
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("skynet-timer".into())
            .spawn(move || {
                let mut quarters = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(250));
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    quarters += 1;
                    if quarters % 4 != 0 {
                        continue;
                    }
                    let elapsed = quarters / 4;
                    core.tick(now_ms());
                    if elapsed % 3600 == 60 {
                        if let Err(error) = core.run_retention() {
                            tracing::error!(error = format!("{error:#}"), "按保留策略清理失败");
                        }
                    }
                }
            })
            .context("创建线程失败")?
    };

    let mut backend = if options.no_driver {
        tracing::warn!("以无驱动模式运行：只能查看 TCP 连接，不能拦截，也不能解密");
        BackendTask::Iphlp(IphlpTask::start(core.clone()))
    } else {
        BackendTask::Driver(DriverTask::start(core.clone()))
    };

    let (shutdown, shutdown_signal) = tokio::sync::watch::channel(false);
    let pipe_task = {
        let core = core.clone();
        let name = options.pipe_name.clone();
        let sddl = options.pipe_sddl.clone();
        runtime.spawn(async move {
            if let Err(error) = crate::pipe::serve(core, name, &sddl, shutdown_signal).await {
                tracing::error!(error = format!("{error:#}"), "界面接口停止工作");
            }
        })
    };

    wait(&runtime);
    tracing::info!("正在停止");

    // 收尾的顺序：先停接口和定时器；趁驱动还连着关掉重定向、停代理、数据落盘；
    // 最后断开驱动（之后驱动按离线策略处理连接）。
    let _ = shutdown.send(true);
    stop.store(true, Ordering::SeqCst);
    let _ = timer_thread.join();
    core.shutdown();
    match &mut backend {
        BackendTask::Driver(task) => task.stop(),
        BackendTask::Iphlp(task) => task.stop(),
    }
    // 代理停了之后队列里可能还有没处理完的记录：等这个线程把它们写完。
    capture_stop.store(true, Ordering::SeqCst);
    let _ = capture_thread.join();
    // 第一次收尾之后、后端停下之前到达的事件，再收一次。
    core.shutdown();
    pipe_task.abort();
    drop(backend);
    drop(core);
    runtime.shutdown_timeout(Duration::from_secs(5));
    tracing::info!("已停止");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 整个服务以无驱动模式起停一遍。只读系统的连接表，数据写在临时目录里。
    #[test]
    fn starts_and_stops_cleanly_without_a_driver() {
        let dir = tempfile::tempdir().unwrap();
        let pipe_name = format!(r"\\.\pipe\skynet-test-app-{}", std::process::id());
        let options = Options {
            data_dir: dir.path().join("data"),
            no_driver: true,
            pipe_sddl: crate::pipe::SDDL_ADMINS_ONLY.to_owned(),
            pipe_name: pipe_name.clone(),
            secure_data_dir: false,
        };
        let mut pipe_was_up = false;
        run(options, |_| {
            // 等连接表至少被读过一轮、接口也起来了。
            std::thread::sleep(Duration::from_millis(1500));
            pipe_was_up = std::fs::metadata(&pipe_name).is_ok()
                || std::fs::read_dir(r"\\.\pipe\")
                    .map(|entries| {
                        entries
                            .flatten()
                            .any(|entry| pipe_name.ends_with(&*entry.file_name().to_string_lossy()))
                    })
                    .unwrap_or(false);
        })
        .unwrap();
        assert!(pipe_was_up, "运行期间接口的管道应当存在");

        // 停下来之后数据都落了盘，文件没有被占着，可以重新打开。
        let paths = Paths::new(&dir.path().join("data"));
        let store = Store::open(&paths.store).unwrap();
        let page = store.query_flows(&skynet_ipc::FlowQuery::default()).unwrap();
        assert!(page.rows.iter().all(|flow| flow.ended_at.is_some()), "收尾时活动的流都记成了结束");
        drop(store);
        dir.close().unwrap();
    }
}