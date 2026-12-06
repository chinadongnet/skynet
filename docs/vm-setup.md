# 虚拟机环境：搭建、签名、安装、卸载

驱动的开发和调试全部在虚拟机里做。内核驱动的一个错误就是一次蓝屏，在虚拟机里蓝屏的代价是恢复一次快照。

约定：**宿主机**是写代码、编译、跑 WinDbg 的机器；**虚拟机**是加载驱动的机器。

## 1. 准备虚拟机

1. 用 Hyper-V、VMware 或 VirtualBox 建一台 Windows 11（或 Windows 10 22H2）x64 虚拟机。2 核、4 GB 内存够用。
2. **关闭安全启动（Secure Boot）**。安全启动开着的时候测试签名不生效。
   - Hyper-V：虚拟机设置 → 安全 → 取消"启用安全启动"。
   - VMware：虚拟机设置 → 选项 → 高级 → 取消"启用安全引导"。
3. 网络用 NAT 或桥接都行，虚拟机要能上网（验收时需要访问外部网站），也要能和宿主机互通（内核调试用）。
4. 装好系统后**先做一个快照**，命名为"干净系统"。

**Hyper-V 上可以全部用脚本做**（在宿主机上，需要是 Hyper-V 管理员）。`scripts\hyperv-new-test-vm.ps1`
（`-Root <文件夹> -Iso <Windows 11 安装镜像>`）新建一台独立的虚拟机并无人值守地装好 Windows 11，安全启动关闭，不改动现有的虚拟机和虚拟交换机。网卡一开始是断开的，装完之后接到 Hyper-V 自带的 NAT 交换机上：`Connect-VMNetworkAdapter -VMName skynet-test -SwitchName 'Default Switch'`。
账户和密码写在虚拟机文件夹的 `credentials.txt` 里。之后用 `scripts\hyperv-guest.ps1` 通过 PowerShell Direct 操作它，
不需要宿主机和虚拟机之间有网络：

```powershell
. .\scripts\hyperv-guest.ps1                      # 默认虚拟机 skynet-test，文件在 I:\hyper-v 下
Invoke-Guest { hostname }                         # 在虚拟机里执行命令
Copy-ToGuest -Path .\dist\skynet\* -Destination 'C:\skynet\'
Wait-Guest                                        # 重启之后等它回来
.\scripts\hyperv-vm-screenshot.ps1 -Path vm.png   # 看虚拟机的画面（比如蓝屏）
```

实际用这套办法做的验收记录在 [vm-results.md](vm-results.md)。

## 2. 开启测试签名和内核调试

在虚拟机里，以管理员身份打开 PowerShell，把仓库的 `scripts` 目录复制过去，然后：

```powershell
Set-ExecutionPolicy -Scope Process Bypass

# 只开测试签名
.\vm-prepare.ps1

# 或者：同时开网络内核调试（把地址换成宿主机的 IP）
.\vm-prepare.ps1 -DebugHost 192.168.1.10
```

脚本做三件事：`bcdedit /set testsigning on`；可选地配置 KDNET 并打印出 WinDbg 要用的端口和密钥；
把崩溃转储设成内核转储、蓝屏后不自动重启。它在不像虚拟机的机器上会拒绝运行。

**重启虚拟机。** 桌面右下角出现"测试模式"水印就是生效了。再做一个快照，命名为"测试模式"。

宿主机上的 WinDbg（从微软商店安装）：

```
windbg -k net:port=50000,key=<脚本打印出来的密钥>
```

宿主机防火墙要放行这个 UDP 端口。WinDbg 显示 `Waiting to reconnect...` 之后重启虚拟机，看到 `Connected to target` 就连上了。
连上调试器之后，虚拟机蓝屏时会停在调试器里而不是直接写转储。

撤销：`.\vm-prepare.ps1 -Undo`，重启。

## 3. 在宿主机上构建和签名

```powershell
# 一步到位：编译驱动和服务、测试签名、打包到 dist\skynet
.\scripts\package.ps1 -Configuration Release -Sign
```

`-Sign` 第一次运行时会在**当前用户**的个人证书存储里建一张自签名的代码签名证书（"Skynet Test Signing"），
之后重复使用。它不会被加进宿主机的任何受信任存储。也可以分步做：

```powershell
.\driver\build.ps1 -Configuration Release
.\scripts\sign-driver.ps1 -Configuration Release
cargo build --release -p skynet-service
```

界面要单独构建，而且要在打包之前（`cd app; pnpm install; pnpm tauri:build`）。`package.ps1` 发现发布版的
`skynet-app.exe` 就会一起打包，没有就给出警告。调试版的界面不能拿到别的机器上用：它的页面来自本机的开发服务器。

把 `dist\skynet` 整个目录复制到虚拟机，比如 `C:\skynet`。把 `skynet.pdb` 留在宿主机上 WinDbg 找得到的地方。

**不想在宿主机上建证书的话**，打包时不加 `-Sign`，把没签名的包复制到虚拟机之后在虚拟机里签：

```powershell
C:\skynet\scripts\sign-on-target.ps1 -Package C:\skynet
```

它在虚拟机里生成测试签名证书并给 `skynet.sys` 签名，宿主机的证书存储完全不用动。虚拟机验收用的就是这种方式。

> 调试阶段建议先用 `-Configuration Debug` 的驱动：没有优化，调用栈和局部变量在调试器里都是准的。

## 4. 在虚拟机里安装

以管理员身份：

```powershell
cd C:\skynet
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\install.ps1
```

脚本会检查测试签名是否开启、驱动是否已签名，然后：

- 把 `skynet-service.exe` 复制到 `%ProgramFiles%\Skynet`；
- 把 `skynet.sys` 复制到 `%SystemRoot%\System32\drivers`，注册内核服务 `skynet`（按需启动）；
- 注册 Windows 服务 `SkynetService`（开机自启）并启动它。服务启动后会自己把驱动启动起来。

确认：

```powershell
sc.exe query SkynetService      # STATE: RUNNING
sc.exe query skynet             # STATE: RUNNING
Get-Content "$env:ProgramData\Skynet\logs\*.log" -Tail 20
```

日志里出现"已连接驱动"就说明驱动加载成功，并且完成了第一次 IOCTL 往返（查询协议版本）。

然后运行 `C:\skynet\skynet-app.exe`（它会请求管理员权限）。界面需要 WebView2 运行时：Windows 11 自带，
Windows 10 上如果窗口打不开，先安装微软的"WebView2 Runtime"。服务和界面都不需要另装 VC++ 运行库。

**分步安装**（想在每一步之间下断点、看状态时）：

```powershell
# 只装驱动，不装服务
copy C:\skynet\skynet.sys $env:SystemRoot\System32\drivers\
sc.exe create skynet type= kernel start= demand binPath= System32\drivers\skynet.sys
sc.exe start skynet

# 在控制台里运行服务，日志直接打在屏幕上，Ctrl+C 停止
C:\skynet\skynet-service.exe run
```

**通过 INF 安装驱动**（另一种方式，驱动进驱动存储区）：

```powershell
.\scripts\install.ps1 -TrustCert -NoDriver     # 信任测试证书，只装服务
pnputil /add-driver C:\skynet\skynet.inf /install
```

## 5. 卸载

```powershell
C:\skynet\scripts\uninstall.ps1            # 保留历史数据
C:\skynet\scripts\uninstall.ps1 -Purge     # 连数据一起删
```

卸载会：停止并删除服务 → 停止并删除驱动 → 删除 `System32\drivers\skynet.sys` →
**把 Skynet 根证书从"受信任的根证书颁发机构"里移除** → （`-Purge`）删除 `%ProgramData%\Skynet` → 删除 `%ProgramFiles%\Skynet`。

每一步都尽量做完，最后把没成功的步骤一起报出来。服务停不下来时不会去动驱动。

卸载之后请自己确认一遍根证书确实没了：

```powershell
Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like '*Skynet*'
```

应当没有输出。如果有（比如数据目录被手动删掉了，卸载程序找不到证书文件），在 `certlm.msc` →
受信任的根证书颁发机构 → 证书 里手动删除"Skynet Local Root CA"。

驱动是通过 INF 装的话，另外执行：

```powershell
pnputil /enum-drivers                         # 找到 skynet.inf 对应的 oemNN.inf
pnputil /delete-driver oemNN.inf /uninstall
```

## 6. 装到主力机之前

在虚拟机里完成 [acceptance.md](acceptance.md) 的全部项目，尤其是 Driver Verifier 压力测试和共存测试之后再考虑。
主力机上同样需要关闭安全启动、开启测试签名，这会降低整台机器的安全性：测试模式下任何人签的驱动都能加载。
如果只是想长期使用，更稳妥的做法是一直放在一台专用的虚拟机或备用机上。

`install.ps1` 在不像虚拟机的机器上默认拒绝安装驱动，确认要装时加 `-NotAVirtualMachine`。
装之前建一个系统还原点，并确认知道怎么进安全模式（驱动是按需启动的，安全模式下不会加载，可以在那里卸载）。
