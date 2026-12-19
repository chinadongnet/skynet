"""Keep all macOS release labels, build numbers and per-PR notes in sync."""
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import plistlib
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "macos/Skynet.xcodeproj/project.pbxproj"
BUNDLE = "scripts/macos/bundle.py"
UI = "macos/App/Skynet.swift"
LOG = "docs/macos-changelog.md"
DOC = "docs/macos-release.md"
FILES = (PROJECT, BUNDLE, UI, LOG, DOC)
LABELS = (("added", "新增"), ("changed", "更新"), ("fixed", "修复"))
VERSION = r"(\d+\.\d+\.\d+)"
HEADER = re.compile(r"^## v" + VERSION + r" · 构建 (\d+)(?: · [^\n]+)?$", re.M)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def project_version(text):
    versions = re.findall(r"MARKETING_VERSION = " + VERSION + ";", text)
    builds = re.findall(r"CURRENT_PROJECT_VERSION = (\d+);", text)
    require(len(versions) >= 2 and len(versions) == len(builds)
            and len(set(versions)) == 1 and len(set(builds)) == 1, "Xcode 各配置版本号或构建号不一致")
    return versions[0], int(builds[0])


def next_version(version):
    prefix, patch = version.rsplit(".", 1)
    return f"{prefix}.{int(patch) + 1}"


# Only explicitly planned milestone transitions may reset the patch number.
MILESTONES = {"0.1.9": "0.2.0"}


def adjacent(old, new):
    return new == next_version(old) or new == MILESTONES.get(old)


def validate(files, base=None, bootstrap=False):
    version, build = project_version(files[PROJECT])
    require(files[DOC].count(f"当前开发版为 v{version}（构建 {build}）") == 1, "开发文档的版本或构建号不一致")
    require(re.findall(r'CFBundleShortVersionString="' + VERSION + '"', files[BUNDLE]) == [version],
            "打包脚本的版本号不一致")
    require(re.findall(r'^build_number = "(\d+)"', files[BUNDLE], re.M) == [str(build)],
            "打包脚本的构建号不一致")
    require(re.findall(r'Text\("Skynet ' + VERSION + ' ', files[UI]) == [version], "侧栏版本号不一致")
    for target in ("App", "Filter"):
        info = plistlib.loads((ROOT / "macos" / target / "Info.plist").read_bytes())
        require(info["CFBundleShortVersionString"] == "$(MARKETING_VERSION)"
                and info["CFBundleVersion"] == "$(CURRENT_PROJECT_VERSION)", target + " 未引用工程版本")
    log = files[LOG]
    headers = list(HEADER.finditer(log))
    require(headers and headers[0].groups() == (version, str(build)), "更新日志首条必须对应本次版本")
    require(len({h[1] for h in headers}) == len(headers), "更新日志版本号重复")
    for i, h in enumerate(headers):
        body = log[h.end():headers[i + 1].start() if i + 1 < len(headers) else None]
        notes = []
        for _, label in LABELS:
            values = re.findall(r"^- \*\*" + label + r"\*\* ([^\n]+)$", body, re.M)
            require(len(values) == 1 and values[0].strip(), f"v{h[1]} 的「{label}」应有一条记录")
            notes.append(values[0].strip())
        require(any(note != "无" for note in notes), "请填写实际改动")
        if i:
            require(int(headers[i - 1][2]) > int(h[2]), "构建号必须递增")
            require(adjacent(h[1], headers[i - 1][1]), "相邻 PR 应递增一个补丁版本或进入指定里程碑")
    if base is not None:
        old, old_build = project_version(base)
        if bootstrap:
            require((old, old_build) == ("0.1.1", 2)
                    and any(h.groups() == (old, str(old_build)) for h in headers),
                    "首次补录只适用于尚未包含更新日志的 v0.1.1（2）集成分支")
            # The last deployed version predates the per-PR rule.
            old, old_build = "0.1.4", 6
            if (version, build) == (old, old_build):
                return version, build
        require(adjacent(old, version) and build == old_build + 1,
                f"基准为 v{old}（{old_build}），新 PR 应递增一个补丁版本或进入指定里程碑（{old_build+1}）")
        require(len(headers) >= 2 and headers[1].groups() == (old, str(old_build)), "更新日志应保留基准版本")
    return version, build


def advance(files, notes, milestone=None):
    version, build = validate(files)
    if milestone is not None:
        require(MILESTONES.get(version) == milestone, "未声明的里程碑升级")
    new, number = milestone or next_version(version), build + 1
    require(any(note != "无" for note in notes), "至少填写一个类别的实际变化")
    require(all(note and '\n' not in note and '\r' not in note for note in notes), "各类内容请使用单行文字")
    result = files.copy()
    result[PROJECT] = files[PROJECT].replace(f"MARKETING_VERSION = {version};", f"MARKETING_VERSION = {new};").replace(
        f"CURRENT_PROJECT_VERSION = {build};", f"CURRENT_PROJECT_VERSION = {number};")
    result[BUNDLE] = files[BUNDLE].replace(f'build_number = "{build}"', f'build_number = "{number}"').replace(
        f'CFBundleShortVersionString="{version}"', f'CFBundleShortVersionString="{new}"')
    result[UI] = files[UI].replace(f'Text("Skynet {version} ', f'Text("Skynet {new} ')
    result[DOC] = files[DOC].replace(f"当前开发版为 v{version}（构建 {build}）", f"当前开发版为 v{new}（构建 {number}）", 1)
    date = datetime.now(timezone(timedelta(hours=8))).date()
    section = f"## v{new} · 构建 {number} · {date}\n\n"
    section += "".join(f"- **{label}** {note}\n" for (_, label), note in zip(LABELS, notes))
    pos = HEADER.search(files[LOG]).start()
    result[LOG] = files[LOG][:pos] + section + "\n" + files[LOG][pos:]
    validate(result, files[PROJECT])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check")
    refs = check.add_mutually_exclusive_group()
    refs.add_argument("--base", help="已有 Git 基准引用，如 origin/feature/macos-mvp")
    refs.add_argument("--bootstrap", help="仅在首次集成 v0.1.4 日志时指定原 v0.1.1 引用")
    bump = commands.add_parser("bump")
    for name, label in LABELS:
        bump.add_argument("--" + name, default="无", help=label)
    bump.add_argument("--milestone", help="显式切换到开发计划指定的版本")
    bump.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    files = {path: (ROOT / path).read_text(encoding="utf-8") for path in FILES}
    if args.command == "check":
        base = None
        ref = args.base or args.bootstrap
        if ref:
            require(not ref.startswith("-"), "基准引用无效")
            base = subprocess.check_output(["git", "show", f"{ref}:{PROJECT}"], cwd=ROOT, text=True)
        version, build = validate(files, base, bootstrap=bool(args.bootstrap))
        print(f"PASS macOS v{version} · 构建 {build} · 版本和更新日志一致")
    else:
        result = advance(files, [getattr(args, name).strip() for name, _ in LABELS], args.milestone)
        print(result[LOG].split("\n## ", 2)[1])
        if not args.dry_run:
            for path in FILES:
                if files[path] != result[path]:
                    (ROOT / path).write_text(result[path], encoding="utf-8")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
