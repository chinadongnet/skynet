//! 和内核驱动通信。
//!
//! 设备以重叠（异步）方式打开：读事件的线程长时间阻塞在 `IOCTL_GET_EVENTS` 上，
//! 同时别的线程还要能下发决定。同步句柄上的 I/O 是串行的，会把后者卡住。

use std::cell::Cell;
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use parking_lot::Mutex;
use skynet_proto as proto;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_IO_PENDING, ERROR_NOT_FOUND, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING};
use windows_sys::Win32::Foundation::ERROR_SERVICE_ALREADY_RUNNING;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, StartServiceW, SC_MANAGER_CONNECT, SERVICE_START,
};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};

use crate::core::{Backend, Core, NoBackend};

/// 一次取事件用的缓冲。驱动会把队列里的事件尽量装满它。
const EVENT_BUFFER_BYTES: usize = 256 * 1024;
/// 驱动没装或没启动时，隔多久再试一次。
const RETRY_INTERVAL: Duration = Duration::from_secs(3);
/// 每连续失败这么多次，尝试启动一次驱动服务（约 30 秒一次）。
const START_EVERY_N_FAILURES: u32 = 10;

thread_local! {
    /// 每个线程一个事件对象，用来等自己发出的重叠 I/O。
    static WAIT_EVENT: Cell<HANDLE> = const { Cell::new(ptr::null_mut()) };
}

fn wait_event() -> io::Result<HANDLE> {
    WAIT_EVENT.with(|slot| {
        let mut event = slot.get();
        if event.is_null() {
            // SAFETY: 参数都是合法的常量；返回的句柄在线程存活期间一直使用。
            event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            slot.set(event);
        }
        Ok(event)
    })
}

pub struct DriverLink {
    handle: HANDLE,
    connected: AtomicBool,
    version: u32,
}

// SAFETY: 句柄是内核对象的引用，可以在线程间共享；每次 I/O 都用自己的 OVERLAPPED。
unsafe impl Send for DriverLink {}
unsafe impl Sync for DriverLink {}

impl DriverLink {
    /// 打开驱动设备并确认协议版本一致。
    pub fn open() -> Result<DriverLink> {
        let path: Vec<u16> = proto::WIN32_DEVICE_PATH.encode_utf16().chain(Some(0)).collect();
        // SAFETY: path 以 0 结尾；其余参数是常量。
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error()).context("打开驱动设备失败");
        }
        let mut link = DriverLink {
            handle,
            connected: AtomicBool::new(true),
            version: 0,
        };

        let mut buffer = [0u8; size_of::<proto::VersionInfo>()];
        let returned = link
            .ioctl(proto::IOCTL_GET_VERSION, &[], &mut buffer)
            .context("查询驱动版本失败")?;
        let info: proto::VersionInfo =
            proto::read_pod(&buffer[..returned]).ok_or_else(|| anyhow!("驱动返回的版本信息不完整"))?;
        if info.protocol_version != proto::PROTOCOL_VERSION {
            return Err(anyhow!(
                "驱动的协议版本是 {}，服务需要 {}。请安装同一版本的驱动和服务",
                info.protocol_version,
                proto::PROTOCOL_VERSION
            ));
        }
        link.version = info.driver_version;
        Ok(link)
    }

    /// 发一个 IOCTL 并等它完成，返回写进 `output` 的字节数。
    fn ioctl(&self, code: u32, input: &[u8], output: &mut [u8]) -> io::Result<usize> {
        // SAFETY: OVERLAPPED 全零是合法的初始状态。
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = wait_event()?;
        let mut returned = 0u32;
        // SAFETY: 输入输出缓冲的指针和长度来自切片；overlapped 和两个缓冲在本函数返回前
        // 一直有效，而本函数在 I/O 完成之前不会返回（下面无限期等待）。
        unsafe {
            let ok = DeviceIoControl(
                self.handle,
                code,
                if input.is_empty() { ptr::null() } else { input.as_ptr().cast() },
                input.len() as u32,
                if output.is_empty() { ptr::null_mut() } else { output.as_mut_ptr().cast() },
                output.len() as u32,
                &mut returned,
                &mut overlapped,
            );
            if ok == 0 {
                let error = GetLastError();
                if error != ERROR_IO_PENDING {
                    return Err(io::Error::from_raw_os_error(error as i32));
                }
                if GetOverlappedResult(self.handle, &overlapped, &mut returned, 1) == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(returned as usize)
    }

    /// 阻塞到驱动有事件为止，返回事件占用的字节数。
    pub fn read_events(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.ioctl(proto::IOCTL_GET_EVENTS, &[], buffer)
    }

    /// 让阻塞在这个设备上的 I/O 立刻以"已取消"返回。
    pub fn cancel(&self) {
        // SAFETY: 句柄有效；第二个参数为空表示取消这个句柄上所有的 I/O。
        unsafe {
            CancelIoEx(self.handle, ptr::null());
        }
    }

    fn mark_disconnected(&self) {
        self.connected.store(false, Ordering::SeqCst);
    }

    fn send(&self, code: u32, input: &[u8], what: &str) -> Result<()> {
        if !self.connected() {
            return Err(anyhow!("驱动未连接"));
        }
        self.ioctl(code, input, &mut [])
            .map(|_| ())
            .with_context(|| format!("{what}失败"))
    }
}

impl Drop for DriverLink {
    fn drop(&mut self) {
        // SAFETY: 句柄由 open 创建，只在这里关闭一次。
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

impl Backend for DriverLink {
    fn kind(&self) -> &'static str {
        "driver"
    }

    fn connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    fn driver_version(&self) -> Option<u32> {
        Some(self.version)
    }

    fn stats(&self) -> Option<proto::Stats> {
        if !self.connected() {
            return None;
        }
        let mut buffer = [0u8; size_of::<proto::Stats>()];
        let returned = self.ioctl(proto::IOCTL_GET_STATS, &[], &mut buffer).ok()?;
        proto::read_pod(&buffer[..returned])
    }

    fn set_verdict(&self, verdict: proto::Verdict) {
        // 请求已经超时或被了结时驱动会返回"找不到"，这是正常的竞争，不用报错。
        if let Err(error) = self.send(proto::IOCTL_SET_VERDICT, proto::pod_bytes(&verdict), "下发决定") {
            tracing::debug!(request_id = verdict.request_id, error = format!("{error:#}"), "决定没有送达");
        }
    }

    fn flush_cache(&self) {
        if let Err(error) = self.send(proto::IOCTL_FLUSH_CACHE, &[], "清空驱动缓存") {
            tracing::warn!(error = format!("{error:#}"), "清空驱动缓存失败");
        }
    }

    fn set_config(&self, config: proto::Config) {
        if let Err(error) = self.send(proto::IOCTL_SET_CONFIG, proto::pod_bytes(&config), "下发配置") {
            tracing::error!(error = format!("{error:#}"), "下发驱动配置失败");
        }
    }

    fn set_redirect(&self, config: proto::RedirectConfig, app_hashes: &[u64]) -> Result<()> {
        let bytes = proto::encode_redirect_config(config, app_hashes);
        self.send(proto::IOCTL_SET_REDIRECT, &bytes, "下发重定向配置")
    }

    fn query_redirect(&self, family: u8, local_port: u16) -> Option<proto::RedirectContext> {
        if !self.connected() {
            return None;
        }
        let query = proto::RedirectQuery {
            family,
            local_port,
            ..Default::default()
        };
        let mut buffer = [0u8; size_of::<proto::RedirectContext>()];
        match self.ioctl(proto::IOCTL_QUERY_REDIRECT, proto::pod_bytes(&query), &mut buffer) {
            Ok(returned) => proto::read_pod(&buffer[..returned]),
            // "找不到"是正常情况：这条连接不是被重定向来的（比如有程序来取吊销列表）。
            Err(error) if error.raw_os_error() == Some(ERROR_NOT_FOUND as i32) => None,
            Err(error) => {
                tracing::warn!(%error, local_port, "向驱动查询原始目的地址失败");
                None
            }
        }
    }
}

/// 内核驱动在服务控制管理器里的名字（和 skynet.inf 里的一致）。
pub const DRIVER_SERVICE_NAME: &str = "skynet";

/// 启动驱动的内核服务。已经在运行也算成功。
fn start_driver_service() -> io::Result<()> {
    let name: Vec<u16> = DRIVER_SERVICE_NAME.encode_utf16().chain(Some(0)).collect();
    // SAFETY: 字符串以 0 结尾；两个句柄都在返回前关闭。
    unsafe {
        let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(io::Error::last_os_error());
        }
        let service = OpenServiceW(manager, name.as_ptr(), SERVICE_START);
        let result = if service.is_null() {
            Err(io::Error::last_os_error())
        } else {
            let result = if StartServiceW(service, 0, ptr::null()) != 0 {
                Ok(())
            } else {
                match io::Error::last_os_error() {
                    error if error.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING as i32) => Ok(()),
                    error => Err(error),
                }
            };
            CloseServiceHandle(service);
            result
        };
        CloseServiceHandle(manager);
        result
    }
}

/// 驱动连接的管理：连不上就定时重试，连上后读事件交给核心，断开后回到重试。
pub struct DriverTask {
    stop: Arc<AtomicBool>,
    current: Arc<Mutex<Option<Arc<DriverLink>>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DriverTask {
    pub fn start(core: Arc<Core>) -> DriverTask {
        let stop = Arc::new(AtomicBool::new(false));
        let current: Arc<Mutex<Option<Arc<DriverLink>>>> = Arc::new(Mutex::new(None));
        let thread = {
            let stop = stop.clone();
            let current = current.clone();
            std::thread::Builder::new()
                .name("skynet-driver".into())
                .spawn(move || run(core, stop, current))
                .expect("创建线程失败")
        };
        DriverTask {
            stop,
            current,
            thread: Some(thread),
        }
    }

    /// 停止并等线程退出。之后设备句柄被关闭，驱动转入离线策略。
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            // 取消只对已经发出的 I/O 有效。线程可能刚检查完停止标志、还没发出读请求，
            // 所以反复取消，直到它真的退出。
            while !thread.is_finished() {
                if let Some(link) = self.current.lock().as_ref() {
                    link.cancel();
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = thread.join();
        }
    }
}

impl Drop for DriverTask {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(core: Arc<Core>, stop: Arc<AtomicBool>, current: Arc<Mutex<Option<Arc<DriverLink>>>>) {
    let mut reported = false;
    let mut failures = 0u32;
    let mut buffer = vec![0u8; EVENT_BUFFER_BYTES];
    while !stop.load(Ordering::SeqCst) {
        let link = match DriverLink::open() {
            Ok(link) => Arc::new(link),
            Err(error) => {
                if !reported {
                    tracing::warn!(error = format!("{error:#}"), "连不上驱动，稍后重试（期间只能查看历史数据）");
                }
                // 驱动是按需启动的内核服务：装了但还没启动的话，这里把它启动起来。
                // 第一次失败时立刻试，之后每隔一阵再试（驱动可能是服务启动之后才装上的）；
                // 不每次都试，是因为每次失败系统都会往事件日志里记一条。
                if failures % START_EVERY_N_FAILURES == 0 {
                    match start_driver_service() {
                        Ok(()) => {
                            tracing::info!("已启动驱动服务");
                            failures += 1;
                            reported = true;
                            continue;
                        }
                        Err(error) if !reported => {
                            tracing::warn!(%error, "启动驱动服务失败（没有安装驱动，或者没有开启测试签名）")
                        }
                        Err(_) => {}
                    }
                }
                failures += 1;
                reported = true;
                let deadline = std::time::Instant::now() + RETRY_INTERVAL;
                while std::time::Instant::now() < deadline && !stop.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(200));
                }
                continue;
            }
        };
        reported = false;
        failures = 0;
        tracing::info!(version = format!("{:#x}", link.version), "已连接驱动");
        *current.lock() = Some(link.clone());
        core.set_backend(link.clone());

        loop {
            // stop() 可能在我们登记 current 之前就调用过了，这里再看一眼。
            if stop.load(Ordering::SeqCst) {
                break;
            }
            match link.read_events(&mut buffer) {
                Ok(length) => {
                    for event in proto::parse_events(&buffer[..length]) {
                        match event {
                            Ok(event) => core.handle_event(event),
                            Err(error) => {
                                tracing::error!(%error, "驱动事件格式错误，丢弃这一批剩下的部分");
                                break;
                            }
                        }
                    }
                }
                Err(error) => {
                    if !stop.load(Ordering::SeqCst) {
                        tracing::error!(%error, "读取驱动事件失败，断开重连");
                    }
                    break;
                }
            }
        }

        link.mark_disconnected();
        *current.lock() = None;
        core.set_backend(Arc::new(NoBackend));
        // link 在这里被丢弃（核心也已经换掉了它的引用），句柄随之关闭。
        drop(link);
        if !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}
