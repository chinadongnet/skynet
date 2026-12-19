# Skynet

## macOS · Apple Silicon MVP

[开发计划](docs/macos-roadmap.md) · [更新日志](docs/macos-changelog.md) · [开发文档、签名和验收说明](docs/macos-mvp.md)

macOS 15+，ARM64。只读观察版使用系统 SDK 构建。需要实际拦截时，另行构建并授权签名的 Network Extension。Apple Development 签名版已在真机验证扩展观察、收发统计和隔离测试流的拦截与恢复。

```bash
bash scripts/macos/test.sh
bash scripts/macos/build.sh
open macos/.build/local/Skynet.app
```

开发签名请参阅 [Apple Development 真机调试](docs/macos-mvp.md#apple-development-真机调试)。可通过 `bash scripts/macos/build.sh check` 检查主程序与系统扩展的 ARM64 构建和嵌入结构。

### macOS PR 版本管理

新 PR 在最近分配的版本上将末位版本号和构建号各加一。同一 PR 的后续修改沿用该版本，补充对应的更新日志。先用下列命令预览，将示例替换为实际内容，移除 `--dry-run` 后写入。未填写的类别记为「无」。

```bash
python3 scripts/macos/version.py bump --dry-run --added '新增功能说明' --changed '行为变化说明' --fixed '修复问题说明'
python3 scripts/macos/version.py check
```

本地测试会检查主程序、扩展、打包脚本、文档和更新日志。提交前用 `python3 scripts/macos/version.py check --base <基准引用>` 比对上一版本的 Git 引用，确保只递增一次。PR 标题包含版本号，正文写明新增、更新、修复和验证结果。

面向 `feature/macos-mvp` 或 `codex/macos-*` 分支的 PR 通过 GitHub Actions 执行版本检查。首次从 v0.1.1 集成历史版本时以已部署的 v0.1.4（构建 6）为起点。后续直接与目标分支比较。

## Windows

Windows 内核级应用防火墙，自用版本（测试签名驱动）。

- **看见并拦截**：所有程序的入站和出站连接，在连接建立之前挂起，由你选择允许或拒绝，并可以记成规则。
- **记录并检索**：每条连接的程序、签名、域名、流量都写进本地数据库，支持按时间、程序、域名检索和统计。
- **解密并分析**：安装本机根证书后，HTTPS 流量经本机代理解密，HTTP/1.1 和 HTTP/2 的请求、响应可以全文检索。

> **当前状态**：代码已全部写完。用户态部分在开发机上通过了自动化测试；驱动和整套功能在一台专用的 Hyper-V 虚拟机里
> 通过了脚本化的验收，包括开着 Driver Verifier 的压力测试（含随机低资源模拟）、卸载无泄漏、安装卸载和多次重启。
> **开发机上从未加载过驱动，也不建议现在装到主力机上**：VPN、第三方杀毒软件、休眠唤醒、长时间运行等项目还没有测。
> 实际结果和没有验证的项目见 [docs/vm-results.md](docs/vm-results.md)，验收清单见 [docs/acceptance.md](docs/acceptance.md)。

## 组成

| 目录 | 内容 |
| --- | --- |
| `driver/` | WFP callout 驱动（C，KMDF）。授权层挂起连接、流统计、连接重定向 |
| `crates/skynet-proto` | 驱动与服务之间的 IOCTL 协议（与 `driver/include/skynet_proto.h` 一一对应） |
| `crates/skynet-ipc` | 服务与界面之间的接口定义（命名管道上的 JSON 行） |
| `crates/skynet-store` | 存储：DuckDB 连接记录、Parquet 归档、Tantivy 全文索引、zstd 正文 |
| `crates/skynet-proxy` | 透明 TLS 解密代理、根证书管理、HTTP/1.1 与 HTTP/2 解析 |
| `crates/skynet-service` | 用户态服务：规则引擎、进程信息、域名关联、询问、安装卸载 |
| `app/` | 桌面界面（Tauri + React） |
| `scripts/` | 签名、虚拟机准备、安装卸载、Driver Verifier、压力测试；`vm-tests/` 是在虚拟机里跑的验收脚本 |
| `docs/` | 架构、环境搭建、调试手册、验收清单、虚拟机验收记录 |

## 先看哪里

1. [docs/architecture.md](docs/architecture.md)：各部分怎么配合，以及和最初计划不一样的地方。
2. [docs/development.md](docs/development.md)：怎么构建、怎么测试、不装驱动怎么把服务和界面跑起来。
3. [docs/vm-setup.md](docs/vm-setup.md)：虚拟机、内核调试、测试签名、安装和卸载。
4. [docs/acceptance.md](docs/acceptance.md)：在虚拟机里逐项验收，包括 Driver Verifier 压力测试、与 VPN 和杀毒软件的共存测试。
   [docs/vm-results.md](docs/vm-results.md)：实际做过的验收、数字、查出的问题和没有验证的项目。
5. [docs/debugging.md](docs/debugging.md)：出问题时怎么查。

## 最短路径：不装驱动先看一眼

不需要虚拟机，不改动系统。服务从系统的连接表读数据，只能查看、不能拦截和解密。

```powershell
# 终端一：服务（数据写到临时目录）
cargo run -p skynet-service -- run --no-driver --allow-users --data-dir "$env:TEMP\skynet-dev"

# 终端二：界面
cd app
pnpm install
pnpm tauri:dev
```

## 安全须知

- 驱动是测试签名的，只能在开启了测试签名的系统上加载。**先在虚拟机里用，稳定后再考虑装到主力机。**
- 解密功能会往系统的"受信任的根证书颁发机构"里装一张本机生成的根证书，私钥只留在本机并用 DPAPI 保护。
  不用时在界面里卸载；卸载程序也总会把它移除。
- 服务的接口能改防火墙规则、读解密后的明文，默认只允许管理员连接，所以正式安装后界面需要以管理员身份运行。
