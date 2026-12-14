# Skynet 调试、测试与回滚手册

配套 [开发方案](development-plan.md) · [复现用例](regression-cases.md) · 基线 `23c5e8f`

本手册保留最初的只读检查基线。每个 PR 都需在 Hyper-V 运行对应版本并复查 GitHub 反馈，具体要求见 [项目工作流程](../AGENTS.md)。分阶段结果见 [A、B](phase-ab-results.md)、[C、D](phase-cd-results.md) 和 [E 阶段私网双机、低资源与回滚验收](phase-e-results.md)。

## 1. 选择调试环境

| 环境 | 适合做什么 | 不应据此判断什么 |
|---|---|---|
| 宿主机单元测试 | 规则、裁决状态机、模拟驱动错误、临时数据库、回环 TLS、IPC | 真实 WFP 授权时序及驱动稳定性 |
| 前端模拟和无驱动模式 | 状态切换、空列表、大表格、错误提示、订阅和重连 | 拦截结果、UDP 统计或系统证书状态 |
| Hyper-V 只读检查 | 来宾可达性、服务、驱动、前端进程、实际版本与配置摘要 | 源码与已安装包是否相同，脚本能否全部通过 |
| 可恢复的隔离测试来宾 | 测试签名驱动、真实管道、安装升级、TLS、Verifier、故障恢复 | 其他系统版本、实际办公网络和长期共存情况 |

**已知来宾基线**　`skynet-test`，Windows 11 x64，系统版本 10.0.22621.0，6 GiB 内存。上次检查有 8 个标准检查点，最后一个名称为 `08-final-verifier-off`。PowerShell Direct 返回来宾管理员权限，`SkynetService` 和 `skynet` 正在运行，`skynet-app` 存在，服务 0.1.0、驱动 1.0、后端 driver、监控模式、TLS 活动、21 条活动流。数值仅代表探测时刻。历史检查点名不能证明当前 Verifier 或 CA 状态。

## 2. 宿主机构建与本地回归

### 2.1 准备源码

在完整的目标源码目录执行。只有 README 的早期分支不能直接运行下列命令。仅复现原审查时，可从已有 Git 对象导出到未使用的临时目录，不接触原目录里的构建产物。

```powershell
$review = Join-Path $env:TEMP ("skynet-baseline-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $review -ErrorAction Stop | Out-Null
$archive = Join-Path $review "source.tar"
git archive --format=tar -o $archive 23c5e8f
if ($LASTEXITCODE -ne 0) { throw "git archive failed" }
tar.exe -xf $archive -C $review
if ($LASTEXITCODE -ne 0) { throw "extract failed" }
Set-Location -LiteralPath $review
Get-Item Cargo.toml, app/package.json, scripts/hyperv-guest.ps1
```

导出目录不含 Git 元数据、项目依赖、旧产物或后来新增的本文档。做正式修改用完整版本库，保存提交号和工作区变更清单。在导出目录复现时另外记录源提交。工具基线取自仓库 `docs/development.md`，包括 Rust 1.88+ MSVC、VS 2022 C++ 工具、Node.js 20+、pnpm 和 WebView2。驱动构建脚本按需还原 NuGet WDK。记录工具实际版本及锁文件摘要。

### 2.2 原始测试与专项测试分开运行

下列命令分段执行，任一外部工具非零退出时停止并保留输出。先跑原始测试，后加入[复现附录](regression-cases.md)的测试。已有缓存时可给 cargo 加 `--offline`。工作区编译 DuckDB 占用较大，避免同时启动多套不同特性组合的构建。

```powershell
cargo test --workspace --locked
cargo test --release --locked -p skynet-store --test store -- --ignored --nocapture scale

Push-Location app/src-tauri
try {
    cargo test --locked -p skynet-relay
} finally { Pop-Location }

Push-Location app
try {
    pnpm install --frozen-lockfile
    if ($LASTEXITCODE -ne 0) { throw "pnpm install failed" }
    pnpm typecheck
    if ($LASTEXITCODE -ne 0) { throw "typecheck failed" }
    pnpm build
    if ($LASTEXITCODE -ne 0) { throw "frontend build failed" }
} finally { Pop-Location }
```

- 已知基线为工作区 179 项、中继 9 项通过，规模测试单独以 Release 运行。新增测试后数量应随用例变化。Debug 规模测试目前在测试数据生成器的端口加法处溢出，先修正辅助函数，不能将其误报为数据库故障。
- 规模结果记录数据量、热库与归档条数、写入、归档、首屏、筛选、深分页和统计。现有规模用例每个查询断言小于 5 秒。原审查中最慢的深分页为 443.3 ms。后续建议相同机器预热一次再测五次，比较中位数，明显回退时检查 SQL、归档扫描和锁等待。
- 回环测试长时间停滞时先单独复跑，记录沙箱、监听权限和超时信息。原审查中两项等待超过 60 秒，在可用的本地回环环境中复测通过。不要把环境超时计作通过。

### 2.3 UI 联调

纯模拟在 `app` 下运行 `pnpm dev:mock`。对接无驱动服务时，两个终端均从完整项目根目录开始，使用专用临时目录和管道。`--allow-users` 只用于没有真实敏感数据的隔离开发环境，正式服务保留管理员访问限制。

```powershell
# 终端 A
$data = Join-Path $env:TEMP ("skynet-dev-" + [guid]::NewGuid().ToString("N"))
cargo run --locked -p skynet-service -- run --no-driver --allow-users --pipe '\\.\pipe\skynet-dev' --data-dir $data
```

```powershell
# 终端 B
$env:SKYNET_PIPE = '\\.\pipe\skynet-dev'
Set-Location app
pnpm tauri:dev
```

检查连接状态、停止服务再启动、部分查询超时、重连期间新推送和旧快照并发。真实后端应显示 `iphlp` 和监控能力。结束后关闭开发进程并在新的终端进行发布构建，避免沿用调试环境变量。

### 2.4 发布构建与产物确认

在独立构建目录执行。`scripts/package.ps1` 会重建 `dist\skynet`、覆盖 `dist\skynet.zip`，只在已有发布版桌面可执行文件时将其纳入，不能依靠前端网页构建代替桌面构建。不在宿主机签名、安装或加载测试驱动。

```powershell
.\driver\build.ps1 -Configuration Debug -Analyze
Push-Location app
try {
    pnpm tauri:build
    if ($LASTEXITCODE -ne 0) { throw "Tauri release failed" }
} finally { Pop-Location }
.\scripts\package.ps1 -Configuration Release
$files = @('dist\skynet.zip', 'dist\skynet\skynet-service.exe',
           'dist\skynet\skynet-app.exe', 'dist\skynet\skynet.sys',
           'dist\skynet\skynet.pdb')
Get-FileHash -LiteralPath $files -Algorithm SHA256 -ErrorAction Stop
```

记录提交、配置、协议版本、ZIP、EXE、SYS、PDB 摘要。核对包内 UI 与本次 `app\src-tauri\target\release\skynet-app.exe` 一致。来宾内嵌签名会改变 SYS 摘要，应分别记录签名前和签名后的值，用来宾签名后文件与实际安装的驱动比较。

## 3. Hyper-V 只读诊断

以下代码在宿主机完整源码根目录运行。仅使用已授权的项目测试来宾。`hyperv-guest.ps1` 从虚拟机目录读取已有凭据，不打印、复制或提交凭据文件。权限不足和 VM 不存在要分别处理。上次宿主机沙箱看不到 Hyper-V 管理接口，正常宿主环境可查询。

```powershell
$vm = 'skynet-test'
Get-Service vmms, vmcompute
Get-VM -Name $vm | Select-Object Name, State, Status, MemoryAssigned, CheckpointType
Get-VMSnapshot -VMName $vm | Select-Object Name, CreationTime
. .\scripts\hyperv-guest.ps1 -Name $vm -Root 'I:\hyper-v'
if (-not (Wait-Guest -TimeoutSeconds 30)) { throw 'Guest did not respond' }
Invoke-Guest {
    $env:COMPUTERNAME
    Get-Service SkynetService, skynet | Select-Object Name, Status
    Get-Process -Name skynet-app -ErrorAction SilentlyContinue | Select-Object Id, Path
    $call = 'C:\skynet\scripts\skynet-call.ps1'
    if (-not (Test-Path -LiteralPath $call)) { throw 'Missing guest helper' }
    $s = & $call get_status -TimeoutSeconds 10
    $s | Select-Object service_version, backend, driver_connected, driver_version, mode, active_flows, pending_prompts
    $s.driver_stats | Select-Object pending_now, pends_timed_out, pends_failed, events_dropped, cache_hits, redirects
    $s.tls | Select-Object active, ca_installed, inactive_reason
    Get-FileHash -LiteralPath "$env:ProgramFiles\Skynet\skynet-service.exe", "$env:SystemRoot\System32\drivers\skynet.sys"
}
```

**通过条件**　虚拟机运行、来宾正确、管道应答、`backend=driver`、`driver_connected=true`。UI 进程存在只能证明启动过，窗口交互需进入来宾桌面确认。脚本目录位置以本次实际包为准；只读探测中原先直接通过命名管道调用，以上例子使用包内助手，先确认其版本及来源。

### 3.1 定位故障的顺序

| 现象 | 第一组证据 | 下一步 |
|---|---|---|
| 宿主机找不到来宾 | Hyper-V 模块、vmms、管理上下文、虚拟机名称和状态 | 区分沙箱权限与宿主服务故障，不重建原来宾 |
| Direct 连接失败 | 来宾是否启动完毕、VM 标识与已有凭据配置 | 有限等待后记录错误，通过虚拟机控制台检查登录状态 |
| 服务运行但窗口离线 | 管道访问权限、`get_status`、中继重连原因与订阅确认 | 使用 `app/src-tauri` 中的 `cargo run -p skynet-relay --example probe`，探针须在能访问目标本地管道的环境运行 |
| 服务在线但驱动断开 | 服务日志、SCM 系统事件、驱动服务状态、版本与签名 | 对比当前协议和安装清单，在来宾检查驱动加载错误，不改宿主机启动配置 |
| 用户说放行但网络失败 | 请求号、截止时间、驱动接受结果、流建立事件和受控端点记录 | 区分 Skynet 拒绝、其他防火墙、DNS、上游不可达和 TLS 失败 |
| 明文缺失或不该出现 | 是否新连接、实际排除项、端口、TLS 状态、捕获丢弃、证书与自动免解密状态 | 用合成标记贯穿代理、数据库、索引和界面，不以代理进程存在判定解密已生效 |
| 明细和统计不一致 | 固定相同时间范围、组键、查询条件、是否归档、搜索截断 | 在临时库复现，分别核对 SQL 与页面组键。不要直接修改正式数据库 |

## 4. 候选版本部署和隔离

**先保留当前状态。** 优先使用独立、可丢弃的测试来宾。使用现有 `skynet-test` 时，应在任何安装、卸载、重启、证书或规则修改前确认其没有未保存的其他工作，记录当时配置和程序版本，创建并核对本轮专用检查点。旧检查点不会包含其创建之后的新数据。检查点不是长期备份，导出必要证据后再恢复。

以下是后续测试阶段的操作示例，与第 3 节沿用相同的宿主机 PowerShell 会话。仅在明确选定测试来宾后执行。先确认检查点可用，再进行复制。

```powershell
$run = Get-Date -Format 'yyyyMMdd-HHmmss'
$checkpoint = "skynet-before-$run"
Checkpoint-VM -Name $vm -SnapshotName $checkpoint -ErrorAction Stop
Get-VMSnapshot -VMName $vm -Name $checkpoint -ErrorAction Stop
$zip = "C:\skynet-$run.zip"
$stage = "C:\skynet-$run"
$expected = (Get-FileHash -LiteralPath .\dist\skynet.zip -Algorithm SHA256).Hash
Copy-ToGuest -Path .\dist\skynet.zip -Destination $zip
Invoke-Guest {
    param($zip, $stage, $expected)
    $ErrorActionPreference = 'Stop'
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) { throw 'Archive mismatch' }
    if (Test-Path -LiteralPath $stage) { throw 'Staging path already exists' }
    Expand-Archive -LiteralPath $zip -DestinationPath $stage
    $package = Join-Path $stage 'skynet'
    Get-Item "$package\skynet.sys", "$package\skynet-service.exe", "$package\skynet-app.exe"
} -ArgumentList @($zip, $stage, $expected)
```

**来宾安装顺序**

1. 将 `$stage\skynet` 作为本轮包。先检查脚本版本、系统测试环境和已安装实例。已有服务时先退出旧 UI，记录设置、规则、CA 状态和应用路径。只在可恢复的来宾内使用匹配旧包的 `scripts\uninstall.ps1`，正常换版不要传 `-Purge`。普通卸载也会移除系统中的解密根证书，需另行验证升级后状态。
2. 在来宾管理员会话使用新包 `scripts\sign-on-target.ps1 -Package <包目录>`，再用 `scripts\install.ps1 -Package <包目录>`。这里的驱动签名证书与 TLS 解密 CA 是两种证书。后者仅在对应的隔离测试中安装。`install.ps1` 安装服务和驱动，桌面程序需从本轮包运行。
3. 重新执行只读检查。比较已安装服务 EXE、驱动 SYS 与来宾已签名包的摘要，确认交互桌面运行新 UI。PowerShell Direct 会话和交互桌面不同，远程进程存在不能代替截图或窗口验收。
4. 常规来宾脚本从本轮包的 `scripts\vm-tests` 运行。`host-m2-inbound.ps1` 固定引用来宾 `C:\skynet\scripts\vm-tests`，且默认监听 18080。先核验该目录与候选包脚本相同、来宾已有经批准的测试网络条件。版本不一致时用独立测试副本统一目录或先把脚本路径参数化，防止混用旧版。
5. 若任一步失败，停止后续验收，记录失败阶段和验证结果，按第 7 节回滚。证书、服务和驱动操作只发生在测试来宾。

### 每个 PR 的来宾实测

服务与 UI 改动可以使用 [pr-smoke.ps1](../scripts/vm-tests/pr-smoke.ps1)。它适用于已安装匹配驱动、监控模式、离线放行、没有待答请求的专用来宾。测试账号应已登录一个 Windows 桌面，允许执行本地 PowerShell 脚本。脚本暂时停止原服务，以独立管道和数据目录运行候选服务，使用一次性任务在交互桌面启动候选 UI，验证后在 `finally` 中注销任务并重启原服务。不要在个人工作环境运行。驱动修改必须另行安装配套候选驱动。

在宿主机完成构建、创建本轮检查点并确认后运行。使用新目录，不复用旧包。示例从仓库根目录启动，依赖第 3 节加载的来宾工具。先检查 PowerShell Direct 账户、来宾系统盘和目标目录是否符合实际环境。

```powershell
$ErrorActionPreference = 'Stop'
$stage = 'C:\Program Files\Skynet-PR-' + (git rev-parse --short HEAD) + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
$files = @('target\release\skynet-service.exe', 'app\src-tauri\target\release\skynet-app.exe', 'scripts\skynet-call.ps1')
$hashes = @($files | ForEach-Object { (Get-FileHash -LiteralPath $_).Hash })
Invoke-Guest { param($dir) New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null } -ArgumentList $stage
foreach ($file in $files) {
    Copy-ToGuest -Path $file -Destination (Join-Path $stage (Split-Path $file -Leaf))
}
Invoke-Command -VMName $vm -Credential (Get-GuestCredential) -FilePath .\scripts\vm-tests\pr-smoke.ps1 -ArgumentList $stage,$hashes[0],$hashes[1],$hashes[2]
```

核对脚本逐项输出和实际恢复结果。失败时先检查原服务、临时任务与候选进程，保存脱敏证据并修复后复测。仅清理已核验的本轮目录。涉及 UI 的 PR 还要确认对应页面的实际显示与交互。按改动范围补充第 5 节的专项测试。提交后复查 PR 会话、reviews、行内评论、未解决线程与检查任务，并把实际结果回填到 PR。

## 5. 逐层测试矩阵

### 5.1 现有脚本与副作用

脚本均位于 `scripts/vm-tests/`，除 host 前缀外在来宾管理员环境运行。部分脚本使用外部站点或 DNS。先确认测试目标可达，优先使用可控端点，不能替换的网络依赖需记入报告。现有部分脚本只打印 `PASS/FAIL` 与汇总，不能只看 PowerShell 退出码。

| 步骤 | 脚本或检查 | 副作用与验收 |
|---|---|---|
| M0 环境 | 服务、驱动、协议、签名、加载和卸载 | 独立测试中完成 20 次启停，检查无蓝屏、无异常残留；需要停止驱动时先停持有设备句柄的服务 |
| M1 监控 | 受控 TCP/UDP、入站、IPv4、IPv6、已知大小下载 | 分别关闭和开启 TLS 观察干预差异。核对方向、字节和历史。IPv6 回环不能代替真实出口 |
| M2 拦截 | `m2-block.ps1`、`m2-pending-stress.ps1`、宿主机 `host-m2-inbound.ps1` | 会清用户规则、切模式，部分会停止服务或驱动。验证允许、拒绝、超时、离线、并发挂起和入站，结束后 pending_now 回零 |
| M3 存储 | `m3-store.ps1` | 会清规则、切模式、重启服务并运行清理。核对历史、字节、筛选、重启后 ID 递增及归档 |
| M4 TLS | `m4-tls.ps1` | 改系统信任、配置和免解密状态。只用合成数据，并记录测试前后 CA。默认收尾会移除 CA，避免在保留日常数据的系统执行 |
| M5 压力 | `m5-stress.ps1`、`m5-unload-redirected.ps1`、`pooltags.ps1` | 可能清规则、修改证书、强制结束服务、触发卸载或系统崩溃。确认无挂死、残留和泄漏，保留所有失败项 |
| M5 安装生命周期 | `m5-install-cycle.ps1 -Package <包目录>` | **包含清除数据的卸载测试**，仅使用可丢弃的数据集，单独建检查点并最后执行。核对普通重装保留与清除重装的区别 |

### 5.2 每个问题如何做端到端验证

| 编号 | 操作及对照 | 必须留存的证据 |
|---|---|---|
| P01 | 替身模拟未知路径，另用两个已知测试程序验证不同身份。未知路径难在真实系统稳定产生时，保留模拟标签 | 规则生成前后应用约束、另一程序实际动作、重启后规则 |
| P02 | 先正常排除测试程序，再配置不可映射测试卷，恢复后重试；分别测仅指定与排除模式 | 实际下发项计数、状态提示、受控端点可达、排除程序没有新增测试明文 |
| P03 | 临时目录注入写入错误和恢复，不破坏来宾正式规则文件；另在 VM 正常创建、禁用、删除并重启 | API 错误、UI 提示、内存与重启后内容、重复提交记录 |
| P04 | 对受控连接在截止前、截止附近、截止后回答，混合切模式与重复提交。建议每种边界至少 30 次 | 每次驱动结果、请求 ID、界面结果、受控服务接收记录、重复和未知数量 |
| P05 | 测试监听器分别使用 IPv4 和 IPv6 回环，组合开关与显式规则 | 询问数、规则命中、监听端收到的连接、无内部递归 |
| P06 | 同域名两个测试地址，两条连接合并后增加只匹配第一条的规则 | 剩余任务的地址、端口、PID、修订号、回答影响范围 |
| P07 | 分开测试窗口重连、后端断开、服务重启、关闭事件丢失。真实断开无法稳定触发时用替身补足 | 活动列表与历史变化、后端会话标识、断线原因、无旧映射污染 |
| P08 | 导入无域名和相似 IP 等合成记录，在固定时间窗逐组点开，复测归档后数据 | 各组条数、上下行合计、明细过滤参数和页面截图 |
| P09 | 临时库生成 50,001 条同词记录，检查最早窗口、主机与状态过滤，手工核对截断提示 | 结构化查询与全文组合结果、分页是否重复、耗时与完整性字段 |

### 5.3 六页真实窗口回归

1. **实时连接**　按程序筛选，切换高频与空列表，检查关闭后的短暂停留、总数、速率和断线提示。
2. **拦截询问**　核对倒计时、明细、合并数量、回答中禁用按钮、超时和记住失败提示。关闭窗口再打开验证快照。
3. **规则**　创建、冲突、禁用、过期、删除、保存失败、重启恢复。确认内置规则不能被删除。
4. **历史与统计**　固定时间范围，分组、下钻、返回、翻页、空键和跨日边界，比较筛选前后总数。
5. **明文流量**　HTTP/1.1、HTTP/2、无正文、压缩与截断、实时追加和快照交叠、清理后旧详情、搜索范围提示。仅使用测试数据。
6. **设置**　确认 CA、解密、QUIC 与规则模式分开显示；模拟保存冲突、错误重试和未保存草稿，检查清理提示及实际占用。

前端目前有类型检查与构建。建议另引入组件测试和模拟时钟，覆盖快照乱序、询问修订号、延迟应答和重复推送。未配置测试工具前不把此项列作已通过。

### 5.4 稳定性与兼容性

- **驱动改动**按现有 `docs/acceptance.md` 在专用来宾使用 `scripts/verifier.ps1 -Enable`，重启后用 `-Status` 复核目标驱动，再复测 M0–M4。低资源模拟 `-Enable -LowResources` 独立执行，重启后复测。最后 `-Disable` 并重启核验，保留最初的配置记录。
- **压力**按项目计划执行 `scripts/stress.ps1 -Seconds 1800 -Workers 16` 的 30 分钟场景，期间覆盖规则修改、回答、模式切换与至少 20 次服务启停。混合故障脚本 `m5-stress.ps1` 默认只有 300 秒，需单独记录实际参数。停止后核对挂起数、掉事件增量、服务恢复、池标签与卸载情况。
- **长期运行**建议另做 24 小时初筛和 72 小时持续试验。每分钟采集服务内存、句柄数、队列、捕获丢弃、驱动事件丢弃、磁盘、代理状态和查询延迟。每轮空闲后检查是否持续增长。用同一负载比较 P50、P95、P99，人工回答耗时单列。
- **共存**按环境逐项覆盖 Windows 防火墙、Defender、VPN、第三方安全软件、系统代理、休眠唤醒、网卡切换和真实 IPv6。测试不具备条件时记录“未验证”。单独记录目标设备上的 WSL2、Docker、Hyper-V 网络场景，避免把单一 Windows 11 虚拟机结果外推到所有平台。

## 6. 故障证据与内核调试

- 来宾日志默认位于 `%ProgramData%\Skynet\logs`。将测试起止时间对齐到 UTC，同时保留来宾时区。记录相关系统事件、服务版本、已签名驱动摘要、调用和推送顺序及匿名化状态差异。遇到超时要保留事件原始发生时间和服务接收时间。
- 发生蓝屏或挂死先停止压测，记录屏幕、停止码和触发步骤。能够进入来宾后核查 `C:\Windows\MEMORY.DMP` 和 `C:\Windows\Minidump`，仅把必要证据留在受控位置。完整转储可能含明文、密钥和个人信息，不放入版本库。
- **实时内核调试待验证**。按基线 `docs/vm-setup.md`、`docs/debugging.md` 准备调试通道。仅在 WinDbg 确认目标连接、`lm m skynet` 显示目标模块并能加载匹配 PDB 后，记录为可用。离线转储先检查 `!analyze -v`、`kv`、`lmvm skynet` 和相关 Verifier 记录。无调试器时仅报告服务日志、系统事件和池标签能支持的结论。
- 手工记录每个检查的通过、失败、阻塞或未执行。区分外部站点不可达、环境权限、脚本错误和产品行为。测试未观察到故障不能证明所有异常路径正确。

## 7. 回滚与交付

1. 停止本轮触发器，先取出最小化证据并核对文件可读。保留失败版本及对应 PDB。若在低资源模式中异常，记录当前验证器配置。
2. 仅需回滚代码且数据格式兼容时，可在测试来宾按旧安装包重新部署，确认根证书、应用范围、规则与配置。格式不兼容时恢复配套数据副本。
3. 需要整机恢复时，在 Hyper-V 管理器逐项核对来宾名、检查点名称与时间。**恢复会丢弃检查点之后的来宾变更**，确认没有需保留的新数据再执行。不得把历史的 `08-final-verifier-off` 自动当作本轮回滚点。
4. 恢复后复做第 3 节，验证来宾可进入、服务及驱动状态符合恢复前基线、界面可用、受控连接正常、CA 与 Verifier 状态相符。检查是否留下额外监听器、测试规则和任务。未确认恢复成功前保留回滚点。

### 单次验收记录模板

| 字段 | 填写内容 |
|---|---|
| 运行编号、时间与负责人 | 日期、时区、开始及结束时间、执行人 |
| 版本和环境 | 提交、工作区差异、工具版本、包和已签名驱动哈希、OS、VM、检查点 |
| 初始状态 | 规则数量、模式、离线策略、TLS/QUIC、CA、Verifier、计数器基线 |
| 用例与预期 | P01–P09 或 M0–M5、输入、预期动作、重试与观察窗口 |
| 实际结果 | 动作、界面、数据库、重启后状态、耗时分布、错误与丢弃增量 |
| 证据与判定 | 脱敏日志或截图位置、通过／失败／阻塞／未执行、偏差和责任模块 |
| 收尾 | 回滚点、清理结果、恢复后检查、剩余风险与下轮计划 |

**发布判定**　高优先级问题需有可重复的修复证据，任何新出现的错误放行、非预期明文留存、蓝屏、永久挂起、数据损坏或无法恢复都应停止发布。对平台兼容性未验证项明确限制适用范围，不能用宿主机单元测试替代来宾验收。
