"""Assemble two bundles using SDK tools only. Never install or enable the filter."""
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
build = root / "macos/.build"
signed = sys.argv[1:] == ["signed"]
if sys.argv[1:] not in ([], ["signed"]):
    sys.exit("usage: bundle.py [signed]")
team = os.environ["TEAM_ID"] if signed else ""
signer = os.environ["SIGN_ID"] if signed else "-"
if signed and (not re.fullmatch(r"[A-Z0-9]{10}", team) or signer in ("", "-")):
    sys.exit("Provide TEAM_ID and a Developer ID Application signing identity.")
app_id = "dev.skynet.firewall"
ext_id = app_id + ".filter"
group = team + "." + app_id + ".ipc"
build_number = "15"
service = group + ".b" + build_number

def run(*args):
    subprocess.run(args, check=True)

def write(path, value):
    with path.open("wb") as f:
        plistlib.dump(value, f)

def bundle(path, identifier, executable, extension=False):
    contents = path / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    shutil.copy2(build / executable, contents / "MacOS" / executable)
    info = dict(CFBundleIdentifier=identifier, CFBundleExecutable=executable,
                CFBundleName=executable, CFBundleVersion=build_number, CFBundleShortVersionString="0.2.3",
                CFBundleInfoDictionaryVersion="6.0", LSMinimumSystemVersion="15.0",
                CFBundlePackageType="SYSX" if extension else "APPL", SkynetTeam=team)
    if extension:
        info["NetworkExtension"] = dict(NEMachServiceName=service, NEProviderClasses={
            "com.apple.networkextension.filter-data": "SkynetFilter"})
        info["NSSystemExtensionUsageDescription"] = "Skynet 根据您设置的规则过滤应用连接并记录流量统计。"
    else:
        info["NSPrincipalClass"] = "NSApplication"
        info["NSSystemExtensionUsageDescription"] = "启用 Skynet 网络过滤以允许或拒绝应用连接。"
        # Embed the repository's original 512 px PNG as an ICNS ic09 entry.
        png = (root / "app/src-tauri/icons/icon.png").read_bytes()
        (contents / "Resources").mkdir()
        (contents / "Resources/Skynet.icns").write_bytes(
            b"icns" + (len(png)+16).to_bytes(4, "big") + b"ic09" + (len(png)+8).to_bytes(4, "big") + png)
        info["CFBundleIconFile"] = "Skynet.icns"
        if signed:
            bundle(contents / "Library/SystemExtensions" / (ext_id + ".systemextension"), ext_id, "Filter", True)
    write(contents / "Info.plist", info)
    args = ["/usr/bin/codesign", "--force", "--sign", signer]
    if signed:
        profile = Path(os.environ["FILTER_PROFILE" if extension else "APP_PROFILE"])
        decoded = plistlib.loads(subprocess.check_output(["/usr/bin/security", "cms", "-D", "-i", profile]))
        allowed = decoded["Entitlements"]
        ent = {"com.apple.application-identifier": team + "." + identifier,
               "com.apple.developer.team-identifier": team,
               "com.apple.developer.networking.networkextension": ["content-filter-provider-systemextension"],
               "com.apple.security.application-groups": [group]}
        if not extension:
            ent["com.apple.developer.system-extension.install"] = True
        for key, value in ent.items():
            if key == "com.apple.security.application-groups" and key not in allowed:
                continue  # Team-prefixed Mac groups can be validated by the OS.
            actual = allowed.get(key)
            if isinstance(value, list):
                if not isinstance(actual, list) or not (value[0] in actual or "*" in actual):
                    sys.exit(f"{identifier}: profile does not allow {key} = {value}")
            elif actual != value:
                sys.exit(f"{identifier}: incorrect profile for {key}")
        shutil.copyfile(profile, contents / "embedded.provisionprofile")
        entfile = build / (executable + ".entitlements")
        write(entfile, ent)
        args += ["--options", "runtime", "--timestamp", "--entitlements", entfile]
    run(*args, path)
    run("/usr/bin/codesign", "--verify", "--strict", "--deep", path)

dest = build / ("signed" if signed else "local")
dest.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=build) as staging:
    app = Path(staging) / "Skynet.app"
    bundle(app, app_id, "Skynet")
    if (dest / app.name).exists():
        shutil.rmtree(dest / app.name)
    shutil.move(str(app), dest)
print(dest / "Skynet.app")
