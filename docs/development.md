# 开发

本轮变更与验证见 [E 阶段集成验收](phase-e-results.md)。安装程序会在导入证书和复制文件前检查已注册的 SkynetService，已停止的服务也算已安装。升级前先备份数据和配套程序，再用原版 `scripts/uninstall.ps1` 保留数据卸载，用新包的 `scripts/install.ps1` 重新安装。重新确认驱动连接、规则、历史和 CA 状态。不要用 `-Purge` 升级。

## 需要的工具

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| Rust 1.88 或更新（MSVC 工具链） | 服务和界面的后端 | `rustup default stable-x86_64-pc-windows-msvc` |
| Visual Studio 2022 生成工具，含"使用 C++ 的桌面开发" | 驱动；Rust 的链接器；DuckDB 的编译 | 不需要安装 WDK 的 VS 扩展 |
| NuGet 版 WDK 和 SDK | 驱动的头文件、库和工具 | `driver\restore-wdk.ps1` 自动下载到 `driver\packages` |
| Node.js 20 或更新、pnpm | 界面的前端 | |
| WebView2 运行时 | 界面 | Windows 11 自带 |

磁盘：第一次编译 DuckDB 需要几分钟和 3 GB 左右的空间（调试版和发布版各一份）。

C/C++ 运行库是静态链接的（`.cargo/config.toml`），所以构建出来的 `skynet-service.exe` 和 `skynet-app.exe`
可以直接拿到没装 VC++ 运行库的虚拟机里运行。

> 不要用 `cargo check`：它会为 DuckDB 另开一个构建目录，再占几个 GB。用 `cargo build` 或 `cargo test`。

## 构建和测试

```powershell
# Rust 部分：全部测试
cargo test --workspace

# 驱动（只编译，不加载）
.\driver\build.ps1 -Configuration Debug
.\driver\build.ps1 -Configuration Release
.\driver\build.ps1 -Analyze            # 加上编译器的静态分析和 WDK 的驱动规则

# INF 检查
.\driver\packages\Microsoft.Windows.WDK.x64.10.0.26100.6584\c\tools\10.0.26100.0\x64\infverif.exe /v /w .\driver\skynet.inf

# 界面
cd app
pnpm install
pnpm typecheck
pnpm build
```

`-Analyze` 会打印大量来自 WDK 头文件自身的警告，只需要看路径在 `driver\skynet\` 下的那些；目前是零条。

测试不会加载驱动，不会改动系统：

- 驱动、进程信息、系统证书存储在测试里都换成了内存里的替身；
- 解密代理的测试只用回环地址和测试里临时生成的根证书，不会往系统里装任何证书；
- 读真实系统状态的测试只有两类，都是只读的：校验 `System32` 里几个文件的数字签名，读系统的 TCP 连接表。

## 不装驱动运行

服务有一个只用于开发的模式：不连驱动，改为每秒读一次系统的 TCP 连接表。能看到连接、程序、签名，能检索历史；
**不能拦截、看不到 UDP、没有字节计数、不能解密**，存在时间不到一秒的连接也会漏掉。

```powershell
cargo run -p skynet-service -- run --no-driver --allow-users --data-dir "$env:TEMP\skynet-dev"
```

- `--data-dir`：数据写到哪里。不指定时用 `%ProgramData%\Skynet`，并把目录权限收紧到 SYSTEM 和管理员（需要管理员权限）。
- `--allow-users`：允许非管理员连接界面接口。接口能改规则、读明文，只应在开发时用。
- `--pipe`：换一个管道名（完整写法，如 `\\.\pipe\skynet-dev`），避免和已安装的服务冲突。
  界面默认连 `\\.\pipe\skynet-service`，要连别的管道时在启动界面之前设置环境变量 `SKYNET_PIPE`。
- 没有以管理员身份运行时，系统进程和其他用户的进程查不到路径，界面上显示为"进程 1234"。

界面：

```powershell
cd app
pnpm tauri:dev          # 连本机的服务
pnpm dev:mock           # 纯浏览器，内置模拟数据，不需要服务
```

调试版界面不要求管理员权限，发布版要求（因为正式安装的服务只允许管理员连接）。
可以用环境变量 `SKYNET_APP_ELEVATE=0/1` 在构建时覆盖。发布版用 `pnpm tauri:build` 构建，
产物是 `app\src-tauri\target\release\skynet-app.exe`（单个可执行文件，不生成安装包）。

界面连不上服务，或者怀疑两边的数据格式对不上时，用不带窗口的探针排查。它走的是和界面完全相同的连接、订阅和调用路径：

```powershell
cd app\src-tauri
cargo run -p skynet-relay --example probe                          # 连默认的管道
cargo run -p skynet-relay --example probe -- \\.\pipe\skynet-dev   # 连指定的管道
```

## 命令行

```
skynet-service run [--data-dir DIR] [--no-driver] [--allow-users] [--pipe NAME]
    在控制台里运行，Ctrl+C 停止

skynet-service install [--driver skynet.sys] [--data-dir DIR] [--no-start]
    注册为开机自启的服务；给了 --driver 时同时安装驱动（需要管理员）

skynet-service uninstall [--data-dir DIR] [--purge]
    停止并删除服务和驱动，把根证书从系统里移除；--purge 同时删除数据（需要管理员）

skynet-service service
    由服务管理器调用，不要手动运行
```

日志在 `<数据目录>\logs`，按天滚动，保留 14 天。环境变量 `SKYNET_LOG` 调整级别，语法同 `RUST_LOG`，
例如 `SKYNET_LOG=skynet_service=debug,skynet_proxy=trace`。

## 界面接口

命名管道上一行一个 JSON。类型定义在 `crates/skynet-ipc`，可以直接用 PowerShell 试：

```powershell
$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'skynet-service', 'InOut')
$pipe.Connect(3000)
$writer = New-Object System.IO.StreamWriter($pipe); $writer.AutoFlush = $true; $writer.NewLine = "`n"
$reader = New-Object System.IO.StreamReader($pipe)
$writer.WriteLine('{"id":1,"method":"get_status"}'); $reader.ReadLine()
$writer.WriteLine('{"id":2,"method":"query_flows","params":{"host":"github","limit":5}}'); $reader.ReadLine()
```

发 `{"id":3,"method":"subscribe"}` 之后，这条连接会持续收到推送（新连接、流量更新、询问、状态变化）。

## 改协议时

驱动和服务之间的结构体改动必须两边同时改：`driver/include/skynet_proto.h` 和 `crates/skynet-proto/src/lib.rs`，
并把 `SKYNET_PROTOCOL_VERSION` 加一。`cargo test -p skynet-proto` 会编译头文件并逐项比对布局，对不上就失败。
服务连上驱动时先核对协议版本，不一致就拒绝工作并在日志里说明。

## 验证状态

各部分实际验证到了什么程度。驱动相关的条目都是在一台 Hyper-V 测试虚拟机里验证的，
详细结果和**没有验证的项目**见 [vm-results.md](vm-results.md)；开发机上从未加载过驱动。

| 部分 | 状态 |
| --- | --- |
| 协议（`skynet-proto`） | 14 个测试通过，含 C 头文件与 Rust 结构体的布局比对。当前协议版本 2 |
| 接口定义（`skynet-ipc`） | 5 个测试通过 |
| 存储（`skynet-store`） | 24 个测试通过：写入、查询、统计、Parquet 归档后查询、全文检索、脱敏、保留策略、重启后恢复 |
| 解密代理（`skynet-proxy`） | 64 个测试通过。集成测试用回环地址上的真实 TLS 连接覆盖：HTTP/1.1、HTTP/2、证书固定后自动免解密、上游证书无效时不担保、客户端证书、免解密名单、明文 HTTP、服务器先说话的协议 |
| 服务（`skynet-service`） | 67 个测试通过：规则引擎、DNS 和 SNI 解析、核心状态机（用替身驱动走完监控、判定、询问、超时、断线、解密的全过程）、真实命名管道上的接口、真实系统上的签名校验和进程信息 |
| 服务，无驱动模式 | 在开发机上实际运行过：列出了本机的真实连接及其程序、签名，历史记录可查询，推送正常 |
| 驱动 | Debug 和 Release 均以 `/W4 /WX` 零警告编译；静态分析（含 WDK 驱动规则）在驱动源码里零条；INF 通过 `infverif /w`；Inf2Cat 可签名性检查通过。在虚拟机里开着 Driver Verifier（含随机低资源模拟）通过了全部脚本和压力测试，卸载无泄漏 |
| 服务 ↔ 驱动 | 虚拟机里验证：监控、挂起和判定、超时、离线策略、服务被杀和重启、驱动重新加载 |
| 重定向后取原始目的地址 | 虚拟机里验证（`m4-tls.ps1`、`m5-unload-redirected.ps1`）。做法在验证过程中改过一次，见 [architecture.md](architecture.md) |
| 根证书装入系统信任库、DPAPI | 虚拟机里对真实的系统证书存储做过安装和卸载（`m4-tls.ps1`、`m5-install-cycle.ps1`）。开发机的系统存储从未被写入 |
| `install` / `uninstall` 子命令和 `scripts\` 下的安装、卸载、Verifier 脚本 | 只在虚拟机里执行过：卸载后不留服务、驱动文件、根证书和 WFP 对象，重装后历史和规则还在（`m5-install-cycle.ps1`）。`vm-prepare.ps1 -Undo` 没有执行过 |
| 界面的中继（`app/src-tauri/relay`） | 9 个测试通过（对一个假的管道服务端：订阅、请求配对、推送顺序、断线后重连、超时、拒绝不合约定的请求）。另外用探针对**真实的服务**（无驱动模式）跑过一遍全部查询和订阅，均成功 |
| 界面前端 | `pnpm typecheck` 和 `pnpm build` 通过。在浏览器里用模拟数据看过实时连接、规则、历史与统计、设置各页和询问弹窗，渲染正常。在虚拟机里对着真实的服务和驱动看过实时连接页和询问弹窗（截图在 [vm-results.md](vm-results.md)），**其余页面没有在 Tauri 窗口里逐页操作过**；类型定义是照着 `skynet-ipc` 手工对应的，没有自动校验 |
| 界面的发布版（`pnpm tauri:build`） | 构建成功，清单里是 `requireAdministrator`。在虚拟机里启动过，开发机上没有启动过 |
| 发布版的服务（`cargo build --release`） | 构建成功，只依赖系统自带的 DLL；虚拟机里安装和运行的就是它 |

驱动里最容易出问题的几处，以及它们在虚拟机里的实际表现，列在 [acceptance.md](acceptance.md#需要特别确认的实现细节)。
