//! skynet-service 的命令行入口。

#[cfg(not(windows))]
fn main() {
    eprintln!("skynet-service 只能在 Windows 上运行");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    windows_main::main()
}

#[cfg(windows)]
mod windows_main {
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use anyhow::{Context, Result};
    use clap::{Parser, Subcommand};
    use skynet_service::app::{self, Options};
    use skynet_service::{pipe, winsvc};
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{EnvFilter, Layer};

    #[derive(Parser)]
    #[command(name = "skynet-service", version, about = "Skynet 应用防火墙的用户态服务")]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    #[derive(Subcommand)]
    enum Command {
        /// 在当前控制台里运行（开发和调试用），Ctrl+C 停止
        Run {
            /// 数据目录，默认是 %ProgramData%\Skynet
            #[arg(long)]
            data_dir: Option<PathBuf>,
            /// 不连接驱动，改读系统的 TCP 连接表：只能查看，不能拦截和解密
            #[arg(long)]
            no_driver: bool,
            /// 允许本机登录的非管理员用户连接界面接口。
            /// 接口能改规则、读解密后的明文，只应在开发时使用
            #[arg(long)]
            allow_users: bool,
            /// 界面接口的管道名
            #[arg(long, default_value = skynet_ipc::PIPE_NAME)]
            pipe: String,
        },
        /// 由 Windows 服务管理器启动时使用，不要手动运行
        Service {
            #[arg(long)]
            data_dir: Option<PathBuf>,
        },
        /// 注册为开机自启的 Windows 服务并启动（需要管理员权限）
        Install {
            /// 同时安装驱动：skynet.sys 的路径（需要已签名，并且系统开启了测试签名）
            #[arg(long)]
            driver: Option<PathBuf>,
            /// 服务使用的数据目录，默认是 %ProgramData%\Skynet
            #[arg(long)]
            data_dir: Option<PathBuf>,
            /// 只注册，不立即启动
            #[arg(long)]
            no_start: bool,
        },
        /// 停止并删除服务和驱动，并把根证书从系统里移除（需要管理员权限）
        Uninstall {
            #[arg(long)]
            data_dir: Option<PathBuf>,
            /// 同时删除全部数据（连接记录、规则、设置、根证书文件）
            #[arg(long)]
            purge: bool,
        },
    }

    /// 日志写到 `<数据目录>\logs`，按天滚动，保留 14 天；`console` 时同时输出到控制台。
    /// 用环境变量 SKYNET_LOG 调整级别（语法同 RUST_LOG，默认 info）。
    fn init_logging(logs: &Path, console: bool) -> Result<tracing_appender::non_blocking::WorkerGuard> {
        std::fs::create_dir_all(logs).with_context(|| format!("创建日志目录 {} 失败", logs.display()))?;
        let appender = tracing_appender::rolling::Builder::new()
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .filename_prefix("skynet-service")
            .filename_suffix("log")
            .max_log_files(14)
            .build(logs)
            .context("打开日志文件失败")?;
        let (writer, guard) = tracing_appender::non_blocking(appender);
        let filter = || EnvFilter::try_from_env("SKYNET_LOG").unwrap_or_else(|_| EnvFilter::new("info"));

        let file = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(writer)
            .with_filter(filter());
        let stderr = console.then(|| {
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_filter(filter())
        });
        tracing_subscriber::registry().with(file).with(stderr).init();
        Ok(guard)
    }

    fn run(cli: Cli) -> Result<()> {
        match cli.command {
            Command::Run {
                data_dir,
                no_driver,
                allow_users,
                pipe,
            } => {
                // 只有用默认目录时才收紧权限：指到别处的目录由使用者自己负责。
                let secure_data_dir = data_dir.is_none();
                let data_dir = data_dir.unwrap_or_else(app::default_data_dir);
                let _guard = init_logging(&data_dir.join("logs"), true)?;
                let options = Options {
                    data_dir,
                    no_driver,
                    pipe_sddl: if allow_users {
                        pipe::SDDL_WITH_INTERACTIVE_USERS
                    } else {
                        pipe::SDDL_ADMINS_ONLY
                    }
                    .to_owned(),
                    pipe_name: pipe,
                    secure_data_dir,
                };
                app::run(options, |runtime| {
                    runtime.block_on(async {
                        let _ = tokio::signal::ctrl_c().await;
                    });
                })
            }
            Command::Service { data_dir } => {
                let secure_data_dir = data_dir.is_none();
                let data_dir = data_dir.unwrap_or_else(app::default_data_dir);
                let _guard = init_logging(&data_dir.join("logs"), false)?;
                let result = winsvc::run_as_service(Options {
                    data_dir,
                    no_driver: false,
                    pipe_sddl: pipe::SDDL_ADMINS_ONLY.to_owned(),
                    pipe_name: skynet_ipc::PIPE_NAME.to_owned(),
                    secure_data_dir,
                });
                if let Err(error) = &result {
                    tracing::error!(error = format!("{error:#}"), "服务启动失败");
                }
                result
            }
            Command::Install {
                driver,
                data_dir,
                no_start,
            } => winsvc::install(driver.as_deref(), data_dir.as_deref(), !no_start),
            Command::Uninstall { data_dir, purge } => {
                let data_dir = data_dir.unwrap_or_else(app::default_data_dir);
                winsvc::uninstall(&data_dir, purge)
            }
        }
    }

    pub fn main() -> ExitCode {
        // 输出的是 UTF-8。中文系统的控制台默认按 GBK 解读，不改代码页的话提示全是乱码。
        // 没有控制台（作为服务运行）时这两个调用会失败，无妨。
        // SAFETY: 只是设置本进程所附着控制台的代码页，没有指针参数。
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleOutputCP(65001);
            windows_sys::Win32::System::Console::SetConsoleCP(65001);
        }
        match run(Cli::parse()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("错误：{error:#}");
                ExitCode::FAILURE
            }
        }
    }
}
