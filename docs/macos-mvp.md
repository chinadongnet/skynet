# Skynet for macOS · 开发与验收

当前开发版为 v0.1.2（构建 3），[版本规划](macos-roadmap.md)列出各阶段验收条件。目标为 macOS 15 及以上的 Apple Silicon。基线为 chinadongnet/skynet 的 23c5e8f。所有改动集中在 macos、scripts/macos 和本文档。Windows 的 WFP 驱动、服务和 Tauri 工程保持原样。

## 交付范围

第一版提供连接列表、双向计数、历史检索、规则管理、应用身份、询问窗口、菜单栏和登录时启动。分两种运行方式。

| 模式 | 数据来源 | 能力边界 |
| --- | --- | --- |
| 本地观察 | 系统 lsof 快照 | 可见的已连接 TCP 和有对端的 UDP。短连接可能漏采。不能阻断，不推断方向、域名或字节数 |
| 系统过滤 | NEFilterDataProvider | 新流的应用、方向、远端、系统可提供的主机名、带来源标记的域名推断以及统计报告。已建立的连接不追溯拦截 |

明确排除 HTTPS 解密、根证书安装、应用正文采集和驱动移植。v0.1.2 会在扩展内解析部分 DNS 应答，范围见下文。首版选择纯 Swift 以便直接用系统 SDK 编译，在没有 Rust 工具链的 Mac 上运行。数据结构与 Windows 暂时分离。待提取共享核心时，在 Rust 中定义与 IOCTL 无关的流、应用身份及决定模型，以固定样本对照两端的规则结果，再替换 Swift 规则模块。不能照搬 Windows 路径小写化和反斜杠规范化逻辑。

## 组件与信任边界

- App 是 SwiftUI 桌面应用，负责可视化、规则编辑、登录项、系统授权、存储和超时提示。
- Filter 是独立签名的系统扩展，负责识别来源、判定、挂起、恢复、统计。只交换连接元数据，不传送网络正文。
- Shared 保存值类型、校验和匹配逻辑。应用通过 XPC 下发策略并读取变化。扩展和宿主校验对端代码签名。规则判断在扩展内完成，不能在网络回调中等待 UI。
- 默认观察。用户主动开启询问后，已知连接按第一条匹配的规则执行，未知连接等待一次性或持久决定。TCP 等待 30 秒，UDP 等待 8 秒。应用退出或失联时降级为放行，避免无人值守时断网。这是面向自用的交互式工具，不能作为强制合规控制。

## 快速开始

在仓库根目录运行。需要包含 Swift 编译器、macOS SDK 和系统 Python 3 的 Xcode 或命令行工具。当前版本不下载任何第三方包。打包会读取仓库中的 `app/src-tauri/icons/icon.png`。

```bash
bash scripts/macos/test.sh
bash scripts/macos/build.sh
open macos/.build/local/Skynet.app
```

构建脚本分别编译宿主和扩展。默认仅将宿主打包成本地临时签名的应用，扩展二进制保留在 `macos/.build/Filter`，不会被加载。这个本地包未公证，供构建机自测。无需管理员权限，不需要更改系统完整性保护。

1. 打开「实时连接」，选择一行查看程序路径、签名状态和远端信息。原始快照按进程、文件描述符、协议和端点去重。每 2 秒轮询一次，快照中的开始时间指首次观察时间。
2. 选择「根据连接新建规则」或在规则页手动新增。应用身份验证失败时无法绑定应用，此时编辑器会标明适用于所有应用。请先确认范围。
3. 在「连接历史」中按应用、地址、端口、域名、签名或判定结果检索。默认按时间倒序，单次最多显示 500 条。观察版不会把本地监听端口当成已建立的连接。
4. 关闭窗口后从菜单栏盾牌图标重新打开。登录项由用户在设置中开启。它随用户登录启动，不覆盖登录前阶段。系统若要求批准，在系统设置中完成确认。

### 代码索引

| 文件 | 用途 |
| --- | --- |
| macos/Shared/Model.swift | 流模型、规则校验、CIDR 与域名匹配、挂起策略、XPC 协议 |
| macos/Shared/Identity.swift | 按审计令牌或 PID 获取进程信息并验证代码签名 |
| macos/App/Observer.swift | 解析 lsof 输出、维护连续快照身份 |
| macos/App/History.swift | SQLite 参数化查询、批量事务和保留上限 |
| macos/App/Monitor.swift | 界面状态、定时采样、用户决定、登录项 |
| macos/App/SystemFilter.swift | 系统扩展授权、配置、停用与 XPC 会话 |
| macos/App/Skynet.swift、Decisions.swift | 连接表、规则编辑器、菜单栏、弹窗和设置 |
| macos/Filter/main.swift、Audit.h | 流回调、审计令牌、用户隔离、超时、报告和状态同步 |
| scripts/macos/bundle.py | 封装应用、检查描述文件、从内向外签名 |

## 判定与数据生命周期

- 规则最多 512 条，最近新增的排在最前。所有已填条件须同时满足。规则可限制应用、方向、协议、远端 IP 或 CIDR、远端端口、ASCII 域名。国际化域名使用 Punycode。通配符 `*.example.com` 匹配子域，不匹配根域或相似后缀。规则只读取系统给出的名称，忽略推断域名。入站的远端端口通常是客户端临时端口。
- 通过有效签名和 Apple 锚点验证后使用 Team ID 与签名标识。有效代码缺少团队标识时可使用 CDHash，此类规则可能会随程序升级失效。签名校验失败时仅展示声明信息，禁用永久身份决定。永久决定绑定整个应用，覆盖所有目标和方向。只想授权特定目标时应编辑更窄的规则。
- 当前仅对活跃控制台用户、能取得来源审计令牌的 TCP/UDP 流进行过滤。其他用户、无可用令牌的流及系统默认排除的回环流不在保证范围内。只监控有正常 XPC 会话的流。每次启动和连接失败后默认观察，需要手动再次开启规则模式。切回观察时释放待定连接。
- 客户端每 0.5 秒轮询，超过 3 秒无有效请求则清空会话、放行挂起流。挂起上限 128，活动流跟踪上限 8,192。过载可能放行并丢失部分记录。增量队列满时记录丢失数并触发全量同步。系统返回的收发字节是按流累计值，不累加多次统计报告。只读模式和没有报告的流显示「—」。
- 规则存储在应用的 UserDefaults 中。连接元数据保存在当前用户的 `~/Library/Application Support/Skynet/connections.sqlite`。采用用户专用目录，数据库本身未额外加密，最多保留 10,000 条。清空历史不影响规则和活动连接，后续统计报告会继续写入。请勿把数据库、签名文件或证书提交到 Git。

## Apple Development 真机调试

开发签名由 `macos/Skynet.xcodeproj` 的两个目标完成。Skynet 依赖 SkynetFilter，将扩展嵌入 `Contents/Library/SystemExtensions`。开发版使用 `content-filter-provider`，Developer ID 分发版使用 `content-filter-provider-systemextension`。两种签名方式使用不同的描述文件。

### 在 Xcode 中构建

1. 在 [Apple Developer 会员资格详细信息](https://developer.apple.com/account/) 中确认参与开发的团队 ID 和有效期。打开 Xcode → Settings → Apple Accounts，选择注册会员的账号。个人付费账户通常显示 Individual。若有多个账户，以会员详情中的 Team ID 为准。
2. 在仓库根目录执行以下命令，用实际的 10 位 Team ID 替换示例。第一条构建命令只检查双目标 ARM64 编译和嵌入结构。第二条为本机生成自动选择团队的工程，输出在已忽略的目录中，不会把团队 ID 写入共享工程。

```bash
export TEAM_ID=ABCDEFGHIJ
bash scripts/macos/build.sh check
open "$(bash scripts/macos/build.sh project)"
```

3. 在 Xcode 选择 Skynet 和 My Mac，按 ⌘B 构建。两个目标都应使用同一个付费团队和自动签名。自动签名可能在开发者账户内注册 App ID、创建或更新描述文件。需要先完成登录或设备登记时，按 Xcode 提示操作。用 Product → Show Build Folder in Finder 定位 Debug 下的 Skynet.app。
4. 若默认标识已被占用，在前面的命令之前设置 `export SKYNET_BASE_ID=net.example.skynet`，将示例改为团队可用的唯一标识。重新生成本机工程，扩展 ID、应用组和 Mach 服务名会随之更新。生成的工程链接原始源码，重新生成会重置临时工程的设置。

如需单独校验 Xcode 构建的开发包，保留上一步导出的 `TEAM_ID`，将下方路径替换为实际位置。校验脚本使用 `codesign --display --entitlements - --xml` 读取签名权限，避免将可读文本当作 plist 解析。

```bash
python3 scripts/macos/verify-development.py development "/path/to/Debug/Skynet.app" "${SKYNET_BASE_ID:-dev.skynet.firewall}"
```

### 命令行签名与校验

安装完整 Xcode 后可以直接构建。脚本默认使用 `/Applications/Xcode.app`，通过 `DEVELOPER_DIR` 可切换版本。使用已有描述文件时运行第一行，允许 Xcode 连接 Apple 更新签名资源时运行第二行。

```bash
bash scripts/macos/build.sh development
bash scripts/macos/build.sh development --provision
```

开发签名包生成于 `macos/.build/Development/Build/Products/Debug/Skynet.app`。构建成功后自动检查二进制架构、扩展位置、签名团队、描述文件是否嵌入、签入的权限和 Mach 服务名。若命令行报告 `No Accounts` 或 `missing Xcode-Username`，请先通过已登录的 Xcode 界面构建。此错误无法单独证明会员失效。iOS 描述文件不能用于 macOS 过滤扩展。

构建和检查都不会自动安装扩展。开发包应在测试 Mac 上验收。把签名包放到「应用程序」目录，避免覆盖现有版本。首次启用时按 macOS 提示批准，确认进入「扩展观察」后再按下方清单验证实际拦截。

## Developer ID 分发构建

以下步骤仅用于 Developer ID 直接分发。需要同一团队的 Developer ID Application 签名身份、宿主和扩展各自的描述文件。可用 `security find-identity -v -p codesigning` 查看当前环境可用的身份。私钥保留在钥匙串中。

| 项目 | 配置 |
| --- | --- |
| 宿主 | `dev.skynet.firewall`，添加 System Extension 安装权限 |
| 扩展 | `dev.skynet.firewall.filter`，Filter Data Provider |
| Network Extensions | 两端使用 `content-filter-provider-systemextension` |
| 应用组与 Mach 服务 | 组名为 `<TEAM_ID>.dev.skynet.firewall.ipc`。v0.1.2 的服务名在组名后加 `.b3`，后缀随构建号变化 |
| 安装位置 | 宿主放在 /Applications，扩展嵌入 Contents/Library/SystemExtensions |

若应用标识无法注册，需要同步修改 Shared/Model.swift 和 scripts/macos/bundle.py，并使用匹配的新描述文件。将以下示例中的值替换为本机实际配置。

```bash
export TEAM_ID='ABCDEFGHIJ'
export SIGN_ID='Developer ID Application: Example (ABCDEFGHIJ)'
export APP_PROFILE="$HOME/Profiles/Skynet.provisionprofile"
export FILTER_PROFILE="$HOME/Profiles/SkynetFilter.provisionprofile"
bash scripts/macos/build.sh signed
codesign --verify --deep --strict --verbose=2 macos/.build/signed/Skynet.app
```

签名打包不等于完成公证。正式使用前，用已配置凭据的 notarytool 提交，确认 Accepted 后装订并验证。示例中的 SkynetNotary 是本地已配置的钥匙串凭据名称。

```bash
cd macos/.build/signed
ditto -c -k --keepParent Skynet.app Skynet.zip
xcrun notarytool submit Skynet.zip --keychain-profile SkynetNotary --wait
# 仅在 Accepted 后执行下面两行
xcrun stapler staple Skynet.app
spctl --assess --type execute --verbose Skynet.app
```

在独立测试 Mac 上退出本地观察版，将签名并公证的应用复制到「应用程序」。打开设置，选择「安装并启用扩展」，按系统提示批准系统扩展和内容过滤。先确认显示「扩展观察」，再切换为「规则与询问」。出现「扩展未连接」时不能视为拦截生效。排查时检查 `systemextensionsctl list`、签名团队、Mach 服务名和两个描述文件，查看系统控制台中的 Skynet 与 Filter 日志。

回退时先切回观察，停用过滤，再选择卸载扩展。确认系统不再启用该过滤器后关闭登录项并退出应用。保留应用直到卸载完成。如应用失去响应，可在系统设置中停用对应网络过滤器。

## 验收记录与待测项

在 M1 Max、32 GB、macOS 26.6 上构建。测试不需要导入证书，不主动发起外部网络请求。

| 验收项 | 结果 |
| --- | --- |
| 主程序、过滤扩展编译及链接 | ARM64 两个目标通过 |
| 规则、IPv4/IPv6、通配符、超时、消息编解码、解析、历史、当前进程身份 | 45 项检查通过 |
| NSXPCListener 匿名回环 | Request 数据往返通过，未验证系统 Mach 服务注册 |
| `bash scripts/macos/test.sh --live` | 实测一次采集 67 条连接。当前执行环境未能验证这些连接的应用签名，测试二进制自身身份校验通过。具体记录数会变化，该测试需要至少一条可见连接 |
| Xcode 开发工程 | 默认与自定义标识均通过未签名构建和嵌入检查 |
| Apple Development 签名（2026-12-17） | 默认标识下，主程序和扩展均通过签名、团队、应用组及权限检查。另行核对两个描述文件都包含本机设备标识。开发包压缩后解压复验通过 |
| 本地包 | 临时签名和包结构校验通过，未进行完整图形界面操作验收 |
| 系统扩展加载与观察（2026-12-17） | 开发版已在真机启用。系统设置显示 SkynetFilter 已开启，宿主显示「扩展观察」，规则开关关闭。现场快照为 81 条，包含 TCP、UDP 出站连接和非零收发统计 |
| 拦截与恢复、Developer ID 分发 | 尚未完成受控端到端验收。开发签名验收不覆盖公证与直接分发 |

### MVP 应用识别基线

2026-12-17 首次统计的 1,348 条扩展连接中，1,226 条具备应用名称，122 条显示「来源未知」，按连接计的名称覆盖率为 90.95%。这个指标不衡量归属准确性。复查同一时间窗时库中保留了 1,341 条，其中 1,219 条具备应用名称及身份键，覆盖率 90.90%。历史按流 ID 更新且受保留上限限制，两次快照的差异原因未确认。

以下命令仅读本机历史，按连接开始时间统计，包含起点、不包含终点。排除方向为「未知」的本地快照。named 统计有名称的连接，verified 统计有可用于规则匹配的身份键的连接。输出只含汇总数据。新一轮测试请替换成实际采样区间，记录丢失计数并及时保留汇总。

```bash
python3 scripts/macos/identity-report.py --since 2026-12-17T10:33:50+08:00 --until 2026-12-17T10:52:37+08:00
```

### 后续验收

签名后按以下顺序验收，每次测试先记下原有网络设置。只使用自有应用和获授权的测试端点。

1. 启用扩展观察，确认新 TCP 和 UDP 连接有正确的应用、方向、端口及收发字节。下载固定大小的测试文件，检查同一流的报告没有重复累加。
2. 开启询问，分别测试本次允许、本次拒绝、永久允许和永久拒绝。重新连接和重启应用验证规则持久化。切换回观察应解除所有挂起。
3. 覆盖 TCP 30 秒和 UDP 8 秒超时、迟到答复、IPv6、入站、域名缺失、同一应用多个并发请求、拒绝后无明文采集。
4. 在测试机上验证客户端退出、应用崩溃、休眠唤醒、用户切换和高负载。验证 XPC 拒绝不匹配的签名或用户。确认无会话时恢复联网。
5. 测试 VPN 共存、登录启动、停用、卸载和重启，确认不残留过滤配置。尚未执行这些步骤前，避免依赖此版保护主力设备。

## Apple 参考资料

- [Network Extension 部署条件](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
- [内容过滤示例](https://developer.apple.com/documentation/networkextension/filtering-network-traffic)
- [流挂起和超时](https://developer.apple.com/documentation/networkextension/nefilternewflowverdict/pause())
- [Network Extensions 权限](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension)
- [系统扩展签名和分发](https://developer.apple.com/documentation/systemextensions)

## v0.1.1（构建 2）应用识别实验

目标是扩展连接的应用名称覆盖率达到 99% 以上。旧版历史不包含审计令牌，无法事后重建来源。请在新版扩展确认连接后开始采样，另行记录匹配正确性和签名验证率。

- 扩展优先使用来源应用的完整审计令牌。系统只提供建连进程时标注「仅建连进程」，该类记录保留在分母。两令牌不同时另列代发进程，同一用户以外只显示通用说明。端口 53 本身不能证明应用归属。
- 先读取可执行文件及签名。缺少路径时尝试有效签名标识，或通过 proc_pidpath_audittoken 读取路径。按完整令牌缓存，未取得身份键的结果在 1 秒后随新流重试，已验证身份在 60 秒后刷新。PID 只供查看。
- 未识别的流通过已校验的 XPC 会话附带临时令牌，由宿主再次查询路径。令牌不写入连接历史。路径和辅助 Bundle ID 仅用于显示，不能产生规则身份键。保留验证错误和失败阶段。
- 实时页「已识别」随当前搜索结果变化。正式统计用上文的只读脚本，选择新版独立时间窗。named 为有可执行路径或有效签名标识的来源应用数，按流计。verified 为具备规则身份键的流数。processOnly 和 delegated 为可与其他项重叠的标记。脚本遇到旧数据不判定是否达标。
- 以 1,348 条连接为例，至少需要 1,335 条可识别，未归属最多 13 条。建议覆盖日常应用、短连接、DNS 代发和已知测试进程，检查是否有丢失或误归属。自动测试及本地 lsof 快照不能代表真机扩展覆盖率。

运行 `bash scripts/macos/test.sh --live` 检查解析、兼容性和宿主补全，`python3 scripts/macos/test-identity-report.py` 检查时间边界、分母、99% 阈值和旧数据隔离。安装前保留 v0.1.0 开发包。只在用户同意时更新系统扩展，先以观察模式验收。

## v0.1.2（构建 3）域名覆盖率与升级重连

### 如何读统计

实时和历史页只统计当前列表的扩展流。搜索会改变数字，历史页最多 500 条。完整时间窗使用下方脚本。每个流 ID 只计一次，本地快照不参与，两种口径并列显示。

| 指标 | 分母 | 分子 |
| --- | --- | --- |
| raw_nonempty | 全部扩展流 | 系统名称非空，复现旧口径，可能含短名称和 DNS 查询名 |
| direct / all_with_hints | 全部扩展流 | 合法多标签域名 / 加上有证据的推断。端口 53 的查询名不代表服务器身份 |
| eligible_direct / eligible_with_hints | 可归属出站 | 系统直接名称 / 加上 DNS 和同应用历史推断。只对后一项计算 95% 目标 |

可归属出站排除本地、私有、组播等特殊地址，排除远端端口 53、137、138、853、1900、5353、5355。保留 198.18.0.0/15、端点缺失、直接访问 IP、无候选及候选冲突。排除顺序为入站、服务、地址。代理地址段统计与 TCP、UDP 统计会重叠，不能相加。

系统名称优先，扩展收到后续流量报告时可补充名称和端点。对允许且有查询名的出站 UDP/53 流，只检查首个入站数据块（上限 4096 字节），要求问题名与系统名称一致，沿 CNAME 解析 A 或 AAAA，取最短 TTL，最长 300 秒。跳过畸形、截断、零 TTL 和无关答案。不解析加密 DNS，不主动反查，不保存原始报文或发送至客户端。

按来源应用与地址隔离缓存，最多 4096 项。同应用直接名称保留 120 秒，推断结果不再用于学习。多个候选有冲突时停止推断。首批同步、会话过期或切换用户时重置缓存。推断名称以 ≈ 标识，随连接元数据存入本地历史，可用于检索和统计，不参与策略匹配。覆盖率不能证明归属准确率。

### 复现与验收

```bash
bash scripts/macos/test.sh --live
python3 scripts/macos/test-identity-report.py
bash scripts/macos/build.sh check
db="$HOME/Library/Application Support/Skynet/connections.sqlite"
bash scripts/macos/domain-report.sh "$db" 2026-12-17T11:42:17+08:00 2026-12-17T13:12:00+08:00 --replay
```

脚本只读 SQLite，以开始时间为准，包含起点、排除终点。仅输出汇总值。正式验收改为升级后实际时间窗，去掉 `--replay`。旧版样本、回放模式、空分母均不判达标。历史最多保留 10,000 条，请及时记录采样区间和丢失计数，抽查推断正确性。

| 2026-12-17 v0.1.1 保留样本 | 系统直接提供有效域名 | 加入同应用历史回放 |
| --- | ---: | ---: |
| 全部扩展流，旧口径 829/1,467（56.51%） | 827/1,467（56.37%） | 832/1,467（56.71%） |
| 可归属出站 | 344/486（70.78%） | 349/486（71.81%） |
| 其中 198.18.0.0/15 | 341/467（73.02%） | 346/467（74.09%） |

另有入站 22 条、DNS 与发现服务 696 条、本地与特殊地址 263 条。旧数据没有 DNS 应答，回放只能模拟历史关联。按 486 条分母，至少需要 462 条有名称，回放尚差 113 条。此表不能作为 v0.1.2 实测结果。

### 升级与异常恢复

1. 备份并验证旧应用，保持「规则与询问」关闭。替换主程序不保证系统扩展已更新。客户端每次建立会话都先发送观察策略，收到构建号一致的完整观察快照才显示「扩展观察」。
2. XPC 会话中断或 1.5 秒未响应时丢弃旧会话及待答复决定，按 0.5、1、2、4 秒间隔重试，忽略过时回调。第 3 次失败和之后每 8 次失败时重新读取配置并查询系统扩展属性。唤醒时重新同步。手动关闭的过滤配置不会被自动开启。
3. 「立即重连」只重建会话。显示旧构建、等待授权、已启用但无响应时，先核对系统设置的网络扩展。经用户同意再点「修复连接」，申请启用内置扩展并保存过滤配置。遇到配置过期重新加载后重试一次。若系统提示重启或授权，完成后重新验证。若网络受影响，先在本机关闭 Skynet 网络扩展恢复连接，再排查。
4. 核对主程序和扩展同为构建 3、状态为「扩展观察」、规则关闭，确认新流与收发字节持续写入。另测关闭客户端再启动、休眠恢复、手动停用后不自动启用。不要仅凭系统开关判断连接正常。

2026-12-17 开发验证已通过 177 项检查、匿名 XPC、只读采样、未签名构建、Apple Development 签名与压缩包回读。真机原地替换后，已重现并识别「扩展构建 2，客户端构建 3」。请求修复时远程通道中断，扩展更新、会话恢复及新时间窗的覆盖率尚待核实。不能据此断定远程中断原因。
