//! 作为 Windows 服务运行，以及安装和卸载。
//!
//! 安装和卸载会改动系统（创建和删除服务、往 System32\drivers 里复制文件、
//! 从受信任的根证书里删除证书），都需要管理员权限。

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::mpsc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, ERROR_SERVICE_NOT_ACTIVE};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, CreateServiceW, OpenSCManagerW, SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS,
    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_KERNEL_DRIVER,
};

use crate::app::Options;
use crate::driver::DRIVER_SERVICE_NAME;

pub const SERVICE_NAME: &str = "SkynetService";
const SERVICE_DISPLAY_NAME: &str = "Skynet Firewall Service";
const SERVICE_DESCRIPTION: &str = "Skynet 应用防火墙的用户态服务：规则判定、连接记录和 TLS 解密。";
const DRIVER_DISPLAY_NAME: &str = "Skynet Application Firewall Callout Driver";

// ---------------------------------------------------------------------------
// 作为服务运行
// ---------------------------------------------------------------------------

static SERVICE_OPTIONS: OnceLock<Options> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// 由服务控制管理器启动时的入口。阻塞到服务停止。
pub fn run_as_service(options: Options) -> Result<()> {
    SERVICE_OPTIONS
        .set(options)
        .map_err(|_| anyhow!("服务入口被调用了两次"))?;
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("连接服务控制管理器失败（这个子命令只能由系统服务管理器启动；手动运行请用 run）")
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(error) = run_service() {
        tracing::error!(error = format!("{error:#}"), "服务异常退出");
    }
}

fn run_service() -> Result<()> {
    let (stop, stopped) = mpsc::channel::<()>();
    let handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .context("注册服务控制处理函数失败")?;

    let status = |state: ServiceState, exit: u32, wait: Duration| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: wait,
        process_id: None,
    };

    handle.set_service_status(status(ServiceState::StartPending, 0, Duration::from_secs(30)))?;
    let options = SERVICE_OPTIONS.get().ok_or_else(|| anyhow!("缺少服务的启动参数"))?;
    let options = Options {
        data_dir: options.data_dir.clone(),
        no_driver: options.no_driver,
        pipe_sddl: options.pipe_sddl.clone(),
        pipe_name: options.pipe_name.clone(),
        secure_data_dir: options.secure_data_dir,
    };

    let result = crate::app::run(options, |_| {
        let _ = handle.set_service_status(status(ServiceState::Running, 0, Duration::ZERO));
        let _ = stopped.recv();
        let _ = handle.set_service_status(status(ServiceState::StopPending, 0, Duration::from_secs(30)));
    });

    // 启动失败时用一个非零的退出码，服务管理器和事件日志里能看出来不是正常停止。
    let exit = if result.is_ok() { 0 } else { 1 };
    handle.set_service_status(status(ServiceState::Stopped, exit, Duration::ZERO))?;
    result
}

// ---------------------------------------------------------------------------
// 安装和卸载
// ---------------------------------------------------------------------------

fn os_code(error: &windows_service::Error) -> Option<u32> {
    match error {
        windows_service::Error::Winapi(error) => error.raw_os_error().map(|code| code as u32),
        _ => None,
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn system_drivers_dir() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join("System32").join("drivers")
}

fn installed_driver_path() -> PathBuf {
    system_drivers_dir().join("skynet.sys")
}

/// 创建驱动的内核服务（按需启动）。已经存在就保持原样。
fn create_driver_service(binary: &Path) -> Result<()> {
    let name = wide(DRIVER_SERVICE_NAME);
    let display = wide(DRIVER_DISPLAY_NAME);
    let path = wide(&binary.to_string_lossy());
    // SAFETY: 所有字符串都以 0 结尾；两个句柄都在返回前关闭。
    unsafe {
        let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CREATE_SERVICE);
        if manager.is_null() {
            return Err(io::Error::last_os_error()).context("打开服务控制管理器失败（需要管理员权限）");
        }
        let service = CreateServiceW(
            manager,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            path.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        );
        let result = if service.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) {
                Ok(())
            } else {
                Err(error).context("创建驱动服务失败")
            }
        } else {
            CloseServiceHandle(service);
            Ok(())
        };
        CloseServiceHandle(manager);
        result
    }
}

/// 安装：可选地安装驱动，然后把当前这个可执行文件注册为开机自启的服务并启动。
pub fn install(driver: Option<&Path>, data_dir: Option<&Path>, start: bool) -> Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context("打开服务控制管理器失败（需要管理员权限）")?;
    // 已注册且停止的服务同样不能覆盖，复制驱动前先检查。创建时仍处理并发注册。
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(_) => bail!("服务 {SERVICE_NAME} 已经存在。要重新安装请先运行 uninstall"),
        Err(error) if os_code(&error) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {}
        Err(error) => return Err(error).context("检查现有服务失败"),
    }
    if let Some(source) = driver {
        if !source.is_file() {
            bail!("找不到驱动文件 {}", source.display());
        }
        let target = installed_driver_path();
        std::fs::copy(source, &target)
            .with_context(|| format!("复制驱动到 {} 失败（需要管理员权限；驱动正在运行时要先卸载）", target.display()))?;
        create_driver_service(&target)?;
        println!("已安装驱动：{}", target.display());
    }

    let executable = std::env::current_exe().context("取不到当前可执行文件的路径")?;
    let mut arguments: Vec<OsString> = vec!["service".into()];
    if let Some(dir) = data_dir {
        arguments.push("--data-dir".into());
        arguments.push(dir.into());
    }

    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: SERVICE_DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: executable.clone(),
        launch_arguments: arguments,
        // 不把驱动设成依赖：驱动加载失败（比如没开测试签名）时服务仍然能启动，
        // 界面上才看得到原因。服务自己会去启动驱动。
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let service = match manager.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START) {
        Ok(service) => service,
        Err(error) if os_code(&error) == Some(ERROR_SERVICE_EXISTS) => {
            bail!("服务 {SERVICE_NAME} 已经存在。要重新安装请先运行 uninstall");
        }
        Err(error) => return Err(error).context("创建服务失败"),
    };
    let _ = service.set_description(SERVICE_DESCRIPTION);
    println!("已注册服务 {SERVICE_NAME}：{}", executable.display());

    if start {
        service.start::<OsString>(&[]).context("启动服务失败")?;
        println!("服务已启动");
    }
    Ok(())
}

/// 停止一个服务并等它停下来，然后删除。服务不存在时返回 false。
fn stop_and_delete(manager: &ServiceManager, name: &str) -> Result<bool> {
    let service = match manager.open_service(
        name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Ok(service) => service,
        Err(error) if os_code(&error) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("打开服务 {name} 失败（需要管理员权限）")),
    };

    match service.stop() {
        Ok(_) => {}
        Err(error) if os_code(&error) == Some(ERROR_SERVICE_NOT_ACTIVE) => {}
        Err(error) => return Err(error).with_context(|| format!("停止服务 {name} 失败")),
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let status = service.query_status().with_context(|| format!("查询服务 {name} 的状态失败"))?;
        if status.current_state == ServiceState::Stopped {
            break;
        }
        if Instant::now() > deadline {
            bail!("服务 {name} 在 60 秒内没有停下来，没有继续卸载");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    service.delete().with_context(|| format!("删除服务 {name} 失败"))?;
    Ok(true)
}

/// 卸载：停止并删除服务和驱动，把根证书从系统里移除；`purge` 时连数据一起删除。
///
/// 每一步都尽量做完，最后把失败的步骤一起报告——卸载到一半就停下只会更难收拾。
pub fn uninstall(data_dir: &Path, purge: bool) -> Result<()> {
    let mut failures: Vec<String> = Vec::new();

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("打开服务控制管理器失败（需要管理员权限）")?;

    // 顺序：先停服务（它会关掉重定向并断开驱动），再停驱动。
    let mut service_gone = true;
    match stop_and_delete(&manager, SERVICE_NAME) {
        Ok(true) => println!("已删除服务 {SERVICE_NAME}"),
        Ok(false) => println!("服务 {SERVICE_NAME} 不存在"),
        Err(error) => {
            service_gone = false;
            failures.push(format!("{error:#}"));
        }
    }

    let mut driver_gone = true;
    if service_gone {
        match stop_and_delete(&manager, DRIVER_SERVICE_NAME) {
            Ok(true) => println!("已删除驱动服务 {DRIVER_SERVICE_NAME}"),
            Ok(false) => println!("驱动服务 {DRIVER_SERVICE_NAME} 不存在"),
            Err(error) => {
                driver_gone = false;
                failures.push(format!("{error:#}"));
            }
        }
    } else {
        driver_gone = false;
        failures.push("服务没有停下来，所以没有动驱动".into());
    }

    if driver_gone {
        let path = installed_driver_path();
        match std::fs::remove_file(&path) {
            Ok(()) => println!("已删除 {}", path.display()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => failures.push(format!("删除 {} 失败：{error}", path.display())),
        }
    }

    // 根证书：不管是否保留数据都要从系统里移除。留着一个没人管的受信任根证书是安全隐患。
    let ca_dir = crate::core::Paths::new(data_dir).ca;
    let mut ca_removed = true;
    match skynet_proxy::CaStore::new(&ca_dir).certificate_der() {
        Ok(Some(der)) => match skynet_proxy::trust::uninstall(&der) {
            Ok(true) => println!("已把 Skynet 根证书从受信任的根证书颁发机构里移除"),
            Ok(false) => println!("系统里没有安装 Skynet 根证书"),
            Err(error) => {
                ca_removed = false;
                failures.push(format!("移除根证书失败：{error:#}"));
            }
        },
        Ok(None) => println!("没有生成过根证书"),
        Err(error) => {
            ca_removed = false;
            failures.push(format!(
                "读不出根证书（{error:#}）。请在 certlm.msc 的\u{201c}受信任的根证书颁发机构\u{201d}里检查并手动删除\u{201c}{}\u{201d}",
                crate::tls::CA_COMMON_NAME
            ));
        }
    }

    if purge {
        if !service_gone {
            failures.push("服务还在运行，没有删除数据".into());
        } else if !ca_removed {
            // 证书文件是从系统里移除根证书的依据，移除失败时不能删。
            failures.push(format!("根证书没有移除成功，保留了数据目录 {}", data_dir.display()));
        } else {
            match std::fs::remove_dir_all(data_dir) {
                Ok(()) => println!("已删除数据目录 {}", data_dir.display()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => failures.push(format!("删除数据目录 {} 失败：{error}", data_dir.display())),
            }
        }
    } else {
        println!("保留了数据目录 {}（加 --purge 可一并删除）", data_dir.display());
    }

    if failures.is_empty() {
        println!("卸载完成");
        Ok(())
    } else {
        bail!("卸载没有完全成功：\n  - {}", failures.join("\n  - "))
    }
}
