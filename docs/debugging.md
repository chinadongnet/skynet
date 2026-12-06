# 调试手册

环境搭建见 [vm-setup.md](vm-setup.md)。这里假设驱动装在虚拟机里，WinDbg 在宿主机上。

## 先看哪里

| 现象 | 先看 |
| --- | --- |
| 界面显示"服务未连接" | `sc.exe query SkynetService`；界面是否以管理员身份运行 |
| 界面显示"驱动未连接" | 服务日志；`sc.exe query skynet`；下面的"驱动加载不了" |
| 某个程序上不了网 | 界面"历史与统计"按程序筛选、处理结果选"已阻止"，看命中的是哪条规则 |
| 所有程序都上不了网 | 下面的"紧急恢复" |
| 蓝屏 | 下面的"分析蓝屏" |
| 解密的网站打不开 | 界面"设置 → TLS 解密"里的自动免解密名单和未生效原因；服务日志里搜 `skynet_proxy` |

服务日志：`%ProgramData%\Skynet\logs\skynet-service.<日期>.log`。要更详细的日志，给服务设环境变量后重启：

```powershell
# 对已安装的服务
reg add HKLM\SYSTEM\CurrentControlSet\Services\SkynetService /v Environment /t REG_MULTI_SZ /d "SKYNET_LOG=debug" /f
Restart-Service SkynetService

# 或者停掉服务，在控制台里跑（日志同时打在屏幕上）
Stop-Service SkynetService
$env:SKYNET_LOG = 'skynet_service=debug,skynet_proxy=debug'
& "$env:ProgramFiles\Skynet\skynet-service.exe" run
```

驱动自己不打印调试信息（没有 `DbgPrint`）。它的状态通过两个途径看：界面"设置 → 运行状态"里的驱动统计
（事件数、丢弃数、挂起数、缓存命中、重定向数），以及调试器。

## 驱动加载不了

`sc.exe start skynet` 的错误码：

| 错误 | 含义 | 处理 |
| --- | --- | --- |
| 577 `ERROR_INVALID_IMAGE_HASH` | 签名不被接受 | 测试签名没开（`bcdedit /enum {current}` 看 `testsigning`）、安全启动没关、驱动没签名（`signtool verify /pa /v skynet.sys`） |
| 1275 `ERROR_DRIVER_BLOCKED` | 被策略拦下 | 多半是内存完整性（HVCI）不接受这张测试证书。在虚拟机里关闭"内核隔离 → 内存完整性"后重试 |
| 2 / 3 | 找不到文件 | `sc.exe qc skynet` 看 `BINARY_PATH_NAME`，确认 `System32\drivers\skynet.sys` 存在 |
| 1058 | 服务被禁用 | `sc.exe config skynet start= demand` |
| 1056 | 已经在运行 | 正常 |
| 其他（`DriverEntry` 返回的错误） | 初始化失败 | 最常见的是上一次没卸干净，WFP 对象还在：`netsh wfp show state` 后在 `wfpstate.xml` 里搜 Skynet。重启虚拟机即可清掉（驱动用的是动态会话，不会留到重启之后） |

系统事件日志（事件查看器 → Windows 日志 → 系统，来源 Service Control Manager）里也有同样的错误。

`sc.exe stop skynet` 停不下来：服务还开着驱动的设备句柄。先停 `SkynetService`。

## 用 WinDbg 调试驱动

连上之后（`vm-setup.md` 第 2 节）：

```
.sympath+ E:\aiAgent\cursor\skynet\driver\build\Debug     $$ skynet.pdb 所在目录
.srcpath+ E:\aiAgent\cursor\skynet\driver
.reload /f skynet.sys
lm m skynet                                                $$ 确认符号已加载（不是 deferred / export）
x skynet!Sk*                                               $$ 列出函数
```

驱动还没加载时下断点：

```
sxe ld skynet.sys          $$ 加载时中断
g
bp skynet!DriverEntry
g
```

常用断点：

```
bp skynet!SkAuthClassify           $$ 每一次连接授权（auth.c）
bp skynet!SkPendResolve            $$ 挂起的连接被了结（pend.c）
bp skynet!SkRedirectClassify       $$ 重定向判定（redirect.c）
bp skynet!SkEvtIoDeviceControl     $$ 服务发来的每个 IOCTL
```

函数名以源码为准，`x skynet!*Classify*` 可以查。授权函数被调用得非常频繁，建议加条件，或者用 `bp /1`（只中断一次）。

看状态：

```
dt skynet!SK_PEND <地址>           $$ 一条挂起的连接
dx -r1 (skynet!_LIST_ENTRY *)&skynet!SkPendWaiting     $$ 挂起队列
dd skynet!SkPendWaitingCount L1
!wdfkd.wdfdriverinfo skynet 0xff   $$ KMDF 对象
!wdfkd.wdflogdump skynet           $$ KMDF 自己的日志
```

WFP 的状态在用户态看更方便，在虚拟机里：

```powershell
netsh wfp show state                    # 生成 wfpstate.xml：所有子层、callout、过滤器
netsh wfp show filters                  # 生成 filters.xml
netsh wfp capture start; <重现问题>; netsh wfp capture stop     # 抓一段，看哪个过滤器丢了包
```

在 `wfpstate.xml` 里搜 `Skynet`：应当有 1 个子层、14 个 callout，以及每层对应的过滤器。
连接被丢弃时想知道是谁丢的，打开审计后看安全日志里的事件 5157 / 5152，里面有过滤器 ID：

```powershell
auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable
auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable
```

再拿过滤器 ID 去 `wfpstate.xml` 里查属于哪个提供者。这是区分"Skynet 拦的"还是"Windows 防火墙或别的软件拦的"最可靠的办法。

## 分析蓝屏

连着调试器时，蓝屏会停在 WinDbg 里；没连时，重启后打开 `C:\Windows\MEMORY.DMP`（WinDbg → File → Open dump file）。

```
!analyze -v
```

看三样东西：`BUGCHECK_CODE` 和它的四个参数、`MODULE_NAME` / `IMAGE_NAME`（是不是 `skynet`）、`STACK_TEXT`（调用栈）。
然后：

```
kv                         $$ 调用栈
.frame /r N                $$ 切到 skynet 的那一帧
dv /t /v                   $$ 局部变量（Debug 版驱动才准）
.trap / .cxr               $$ !analyze 提示时按它给的命令切上下文
```

常见的蓝屏代码：

| 代码 | 含义 | 在这个驱动里通常意味着 |
| --- | --- | --- |
| `0xD1 DRIVER_IRQL_NOT_LESS_OR_EQUAL` | 在高 IRQL 访问了无效或可分页的内存 | 持有自旋锁时碰了已释放的条目，或访问了分页内存 |
| `0xC4 DRIVER_VERIFIER_DETECTED_VIOLATION` | Driver Verifier 抓到违规 | 参数 1 是具体规则：`0x62` 卸载时有内存没释放；`0x13` / `0x14` 之类是池操作错误 |
| `0xC2 BAD_POOL_CALLER` / `0x19 BAD_POOL_HEADER` | 池损坏 | 重复释放或越界写。看池标签是不是驱动的 |
| `0x139 KERNEL_SECURITY_CHECK_FAILURE` | 参数 1 为 3 时是链表损坏 | 同一个条目被重复摘除或插入（挂起队列、缓存、流表） |
| `0x133 DPC_WATCHDOG_VIOLATION` | 在 DISPATCH_LEVEL 待得太久 | 持锁时间过长，或持锁时调用了会阻塞的函数 |
| `0x9F DRIVER_POWER_STATE_FAILURE` | 电源切换超时 | 休眠时有请求没完成 |
| `0x7E` / `0x3B` | 未处理的异常 | 空指针。看 `.cxr` 之后的调用栈 |

驱动的池标签（在调试器里显示时字节序是反的，这里按 `!poolused` 的显示写）：

| 标签 | 用途 | 源文件 |
| --- | --- | --- |
| `SkEv` | 待上报的事件 | `events.c` |
| `SkPn` | 挂起的连接 | `pend.c` |
| `SkCa` | 决定缓存 | `cache.c` |
| `SkFl` | 流上下文 | `flow.c` |
| `SkRd` | 解密范围里的程序名单（原始目的地址表是静态的，不占池） | `redirect.c` |
| `SkIn` | 重注入用的临时数据 | `pend.c` |

```
!poolused 2 Sk*            $$ 驱动各标签当前的分配量；持续增长就是泄漏
!verifier 3 skynet.sys     $$ Verifier 记录的该驱动的分配
!pool <地址>               $$ 某个地址属于哪次分配、什么标签
```

泄漏的定位：压力测试前后各看一次 `!poolused 2 Sk*`。停掉所有流量、等一分钟后，`SkPn` 应当回到 0，
`SkFl` 应当接近当前活动的连接数，`SkCa` 不超过 8192 条，`SkEv` 在服务正常取事件时接近 0。

**没有调试器时**，在虚拟机里用脚本看同样的数字（它用 `NtQuerySystemInformation` 读系统的池标签表）：

```powershell
C:\skynet\scripts\vm-tests\pooltags.ps1            # 每个标签的分配次数、释放次数、当前个数、字节数
. C:\skynet\scripts\vm-tests\pooltags.ps1; Get-SkPoolLine     # 一行：SkCa=0 SkEv=0 SkFl=12 ...
```

驱动卸载之后这些标签应当全部消失或者当前个数为 0。

**一个实际遇到过的例子**：解密开启时卸载驱动蓝屏 `0xC4`，参数 1 是 `0x62`。用上面的脚本在卸载前看，
`SkRd` 的当前个数等于还开着的被解密连接数，客户端一关闭套接字就归零——说明这块内存在 WFP 手里，
要等客户端关闭才还回来。修法是不再把内存交给 WFP，见 [architecture.md](architecture.md) 的"解密"一节。

**虚拟机蓝屏之后**（Hyper-V，没有连调试器）：虚拟机停在蓝屏画面上，在宿主机上
`.\scripts\hyperv-vm-screenshot.ps1 -Path bugcheck.png` 看停止代码，`Restart-VM skynet-test -Force` 重启，
然后在虚拟机里看 `Get-WinEvent -FilterHashtable @{LogName='System'; Id=1001}`（里面有蓝屏代码和四个参数）
和 `C:\Windows\Minidump\`。

## Driver Verifier

```powershell
.\scripts\verifier.ps1 -Enable        # 重启生效
.\scripts\verifier.ps1 -Status
.\scripts\verifier.ps1 -Disable       # 重启生效
```

开启后驱动的每次内存分配、锁、IRQL 切换、I/O 请求都被检查，违规立刻蓝屏 `0xC4`，比等它悄悄把内存写坏好查得多。
机器会明显变慢，属于正常。**开着 Verifier 蓝屏导致进不了系统时**：开机进恢复环境 → 疑难解答 → 高级选项 → 启动设置 → 安全模式，
在安全模式里 `verifier /reset`，重启。或者直接恢复快照。

## 紧急恢复

驱动导致断网或开机蓝屏时，按代价从小到大：

1. **切回监控模式**：界面顶部切换。监控模式下驱动不拦截任何连接。
2. **停掉服务和驱动**（管理员）：
   ```powershell
   Stop-Service SkynetService -Force
   sc.exe stop skynet
   ```
   驱动停止后它的所有过滤器立即消失，网络恢复到没装 Skynet 时的状态。
   如果服务离线策略设成了"拒绝"而服务又起不来，只停服务会断网，必须把驱动也停掉。
3. **禁止开机启动**：
   ```powershell
   sc.exe config SkynetService start= disabled
   sc.exe config skynet start= disabled
   ```
4. **安全模式**：驱动是按需启动的，没有服务去启动它就不会加载；安全模式下服务不启动。在安全模式里执行第 3 步或运行卸载脚本。
5. **进不了系统**：恢复环境 → 命令提示符，删掉或改名驱动文件（盘符在恢复环境里可能不是 C:）：
   ```
   ren C:\Windows\System32\drivers\skynet.sys skynet.sys.off
   ```
6. **恢复快照**。在虚拟机里这通常是最快的。

解密导致的问题（网站证书报错、程序连不上）：在设置里关闭解密即可，新的连接立刻不再经过代理。
如果界面打不开，停掉服务效果相同（驱动在服务断开时自动停止重定向）。
卸载 Skynet 之后浏览器仍然报证书错误的话，检查根证书是否还留在系统里，见 `vm-setup.md` 第 5 节。

## 常见问题

**阻止模式下开机后长时间没网。** 服务启动之前驱动没有加载，不会拦截；服务启动后、规则加载完之前的窗口很短。
如果确实没网，看历史记录里被拒绝的是哪些系统进程（`svchost.exe` 的 DNS、DHCP），内置规则应当放行它们；没放行就是规则匹配的问题，把那几条记录和规则列表一起留下来。

**事件丢失**（"设置 → 运行状态"里"丢弃的事件"在涨）。驱动的事件队列满了，说明服务取事件不够快。丢的只是记录，不影响拦截的判定。
流量特别大时偶尔发生属于正常；持续发生时看服务的 CPU 占用和日志。

**界面上的连接没有域名。** 域名来自三个地方：这台机器上观察到的 DNS 应答、TLS 握手里的 SNI、HTTP 的 Host 头。
程序用了加密 DNS（DoH）并且连接不是 TLS/HTTP 时，就只有 IP。程序自己缓存的 DNS 结果（比如浏览器的）在 Skynet 启动之前就有的话也对应不上，过一阵会好；
Windows 系统缓存里的名字服务启动时会读一遍。

**程序路径显示为"进程 1234"。** 连接建立时进程已经退出，或者服务没有权限打开它（只在非管理员的开发模式下出现）。

**解密开启后某个程序连不上。** 多半是证书固定。第一次失败后该域名会被自动加入免解密名单，程序重试就能连上。
没有自动恢复的，把这个程序从解密范围里排除。使用自带信任库的程序（Firefox 默认会读系统根证书；Java、部分 Python 和 Node 程序不会）
不认系统里的根证书，需要单独配置或者排除。

**服务日志里反复出现"连不上驱动"。** 驱动没装、没启动或者版本不对。日志里跟着的那一行会说明是哪一种；
协议版本不一致时重新安装同一次构建出来的驱动和服务。
