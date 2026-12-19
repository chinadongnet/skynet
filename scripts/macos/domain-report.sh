#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
out="$root/macos/.build"
mkdir -p "$out/cache"
swiftc -swift-version 5 -target arm64-apple-macos15.0 -module-cache-path "$out/cache" \
    "$root"/macos/Shared/*.swift "$root/macos/Tests/DomainReport/main.swift" -o "$out/domain-report"
exec "$out/domain-report" "$@"
