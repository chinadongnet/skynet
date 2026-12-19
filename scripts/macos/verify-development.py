"""Validate the actual embedded extension, plus team and entitlements for signed builds."""
from pathlib import Path
import os
import plistlib
import subprocess
import sys


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def verify(mode, app, base):
    signed = mode == "development"
    require(signed or mode == "check", "Unexpected verification mode")
    team = os.environ.get("TEAM_ID", "")
    group = f"{team}.{base}.ipc"
    build = plistlib.loads((app / "Contents/Info.plist").read_bytes())["CFBundleVersion"]
    ext_id = base + ".filter"
    ext = app / "Contents/Library/SystemExtensions" / (ext_id + ".systemextension")
    for path, identifier in ((app, base), (ext, ext_id)):
        contents = path / "Contents"
        info = plistlib.loads((contents / "Info.plist").read_bytes())
        require(info["CFBundleIdentifier"] == identifier and info["SkynetBaseID"] == base,
                f"{identifier}: inconsistent bundle identifiers")
        exe = contents / "MacOS" / info["CFBundleExecutable"]
        subprocess.run(["/usr/bin/lipo", exe, "-verify_arch", "arm64"], check=True)
        if path == ext:
            ne = info["NetworkExtension"]
            require(ne["NEProviderClasses"]["com.apple.networkextension.filter-data"] == "SkynetFilter",
                    "Missing filter provider")
            require(info["CFBundleVersion"] == build, "Extension build differs from host")
            suffix = f"{base}.ipc.b{build}"
            require(ne["NEMachServiceName"].endswith(suffix), "Incorrect versioned service")
            if signed:
                require(ne["NEMachServiceName"] == f"{team}.{suffix}", "Incorrect Mach service name")
        if not signed:
            continue
        require(team and info["SkynetTeam"] == team, "Unexpected signing team")
        require((contents / "embedded.provisionprofile").is_file(), f"{identifier}: missing profile")
        req = f'anchor apple generic and identifier "{identifier}" and certificate leaf[subject.OU] = "{team}"'
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + req, path], check=True)
        ent = plistlib.loads(subprocess.check_output(
            ["/usr/bin/codesign", "--display", "--entitlements", "-", "--xml", path]))
        require(ent.get("com.apple.developer.team-identifier") == team, "Incorrect entitlement team")
        require("content-filter-provider" in ent.get("com.apple.developer.networking.networkextension", []),
                f"{identifier}: missing development network entitlement")
        require(group in ent.get("com.apple.security.application-groups", []),
                f"{identifier}: incorrect app group")
        if path == app:
            require(ent.get("com.apple.developer.system-extension.install") is True,
                    "Host cannot install system extensions")
    print("PASS", "development signature and bundle" if signed else "unsigned structure only", app)


if __name__ == "__main__":
    verify(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
