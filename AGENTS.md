# Skynet 仓库约定

## macOS 版本与 PR

- 每次发起新的 macOS PR，先在最近已分配的版本上递增一次末位版本号和构建号。相同 PR 的后续提交沿用本次版本，更新同一条记录。并行 PR 在提交前核对最近的版本和开放 PR，避免重号。
- 运行 `python3 scripts/macos/version.py bump` 并传入本次实际改动。版本号必须覆盖主程序、网络扩展、侧栏显示、打包脚本与更新日志。保留既有构建和历史条目。
- 在 `docs/macos-changelog.md` 按「新增」「更新」「修复」列出可验证的内容。没有变化的类别写「无」。PR 标题标明版本号，正文包含以上三类内容、验证情况和未完成事项。创建后在该版本条目补充 PR 链接。
- 提交前运行 `python3 scripts/macos/version.py check` 和 `bash scripts/macos/test.sh`。有目标分支的 Git 引用时，用 `python3 scripts/macos/version.py check --base <目标引用>` 核对版本递增。无 Git 元数据时，用 GitHub 的目标分支和开放 PR 核对。
