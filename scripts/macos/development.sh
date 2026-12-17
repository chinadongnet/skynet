#!/bin/bash
# Signed builds use Xcode. Nothing here installs or enables a system extension.
set -euo pipefail
cd "$(dirname "$0")/../.."
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
root="$PWD/macos/.build"
args=(-scheme Skynet -configuration Debug
      -destination 'platform=macOS,arch=arm64')
base_id="${SKYNET_BASE_ID:-dev.skynet.firewall}"
if ! [[ "$base_id" =~ ^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$ ]]; then
    echo 'Invalid SKYNET_BASE_ID' >&2
    exit 2
fi
case "${1:-}" in
    check)
        derived="$root/Check"
        args+=(CODE_SIGNING_ALLOWED=NO)
        ;;
    development|project)
        if ! [[ "${TEAM_ID:-}" =~ ^[A-Z0-9]{10}$ ]]; then
            echo 'Set TEAM_ID to the 10-character team ID from Membership details.' >&2
            exit 2
        fi
        derived="$root/Development"
        args+=("DEVELOPMENT_TEAM=$TEAM_ID")
        ;;
    *) echo "Usage: $0 check | project | development [--provision]" >&2; exit 2 ;;
esac
if [[ $# -gt 1 ]]; then
    if [[ "$1" != development || $# != 2 || "$2" != --provision ]]; then
        echo 'Only development accepts --provision.' >&2
        exit 2
    fi
    args+=(-allowProvisioningUpdates)
fi
project=macos/Skynet.xcodeproj
if [[ "$base_id" != dev.skynet.firewall || "$1" == project ]]; then
    # The copy phase resolves its product path from project settings before CLI overrides.
    # Stage an isolated copy so Xcode can resolve the new filename at project load.
    staged="$root/Projects/$base_id"
    if [[ "$1" == project ]]; then staged="$staged-local"; fi
    mkdir -p "$staged"
    for folder in App Filter Shared; do
        if [[ ! -e "$staged/$folder" ]]; then
            ln -s "../../../$folder" "$staged/$folder"
        fi
    done
    /usr/bin/ditto "$project/xcshareddata" "$staged/Skynet.xcodeproj/xcshareddata"
    sed "s/dev[.]skynet[.]firewall/$base_id/g" "$project/project.pbxproj" > "$staged/Skynet.xcodeproj/project.pbxproj"
    project="$staged/Skynet.xcodeproj"
fi
if [[ "$1" == project ]]; then
    # Team selection stays in an ignored local project only.
    sed -i '' "s/CODE_SIGN_STYLE = Automatic;/CODE_SIGN_STYLE = Automatic; DEVELOPMENT_TEAM = $TEAM_ID;/" "$project/project.pbxproj"
    printf '%s\n' "$project"
    exit 0
fi
args+=(-project "$project")
/usr/bin/xcodebuild "${args[@]}" -derivedDataPath "$derived" build
app="$derived/Build/Products/Debug/Skynet.app"
/usr/bin/python3 scripts/macos/verify-development.py "$1" "$app" "$base_id"
