# Skynet 仓库约定

## macOS 开发交接

- Codex CLI 与其他开发入口共用同一份 Git 工作区。接手时先用 `git status -sb`、`git remote` 和 `git log -1 --oneline` 核对当前分支、远端和本地改动。避免同时修改同一工作区，保留未提交的修改。
- macOS 集成分支为 `feature/macos-mvp`。继续已有 PR 时核对其来源分支、目标分支和最新提交，沿用该 PR 的来源分支和版本。新任务从更新后的集成分支开始。
- 查阅 [开发计划](docs/macos-roadmap.md) 中对应版本的交接记录，按 [开发版本](docs/macos-release.md) 和 [真机调试](docs/macos-mvp.md#apple-development-真机调试) 验证。交接时记录已验证的提交、尚未执行的检查和下一步，区分自动化通过、已签名、已安装和真机验收。
- 签名工程和构建输出留在本地。只记录必要的汇总结果，不提交个人签名配置、描述文件、连接明细或真实数据库。默认保持观察模式，关闭「规则与询问」。

## macOS 版本与 PR

- 每次发起新的 macOS PR，先在最近已分配的版本上递增一次末位版本号和构建号。相同 PR 的后续提交沿用本次版本，更新同一条记录。并行 PR 在提交前核对最近的版本和开放 PR，避免重号。
- 运行 `python3 scripts/macos/version.py bump` 并传入本次实际改动。版本号必须覆盖主程序、网络扩展、侧栏显示、打包脚本与更新日志。保留既有构建和历史条目。
- 在 `docs/macos-changelog.md` 按「新增」「更新」「修复」列出可验证的内容。没有变化的类别写「无」。PR 标题标明版本号，正文包含以上三类内容、验证情况和未完成事项。创建后在该版本条目补充 PR 链接。
- 提交前运行 `python3 scripts/macos/version.py check` 和 `bash scripts/macos/test.sh`。有目标分支的 Git 引用时，用 `python3 scripts/macos/version.py check --base <目标引用>` 核对版本递增。无 Git 元数据时，用 GitHub 的目标分支和开放 PR 核对。
