#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 scripts/macos/version.py check
python3 scripts/macos/test-version.py
out=macos/.build
mkdir -p "$out/cache"
swiftc -swift-version 5 -target arm64-apple-macos15.0 -module-cache-path "$out/cache" \
  macos/Shared/*.swift macos/App/{Observer,History}.swift macos/Tests/main.swift -o "$out/tests"
"$out/tests" "$@"
swiftc -swift-version 5 -target arm64-apple-macos15.0 -module-cache-path "$out/cache" \
  macos/Shared/*.swift macos/Tests/XPC/main.swift -o "$out/xpc-tests"
"$out/xpc-tests"
swiftc -swift-version 5 -target arm64-apple-macos15.0 -module-cache-path "$out/cache" \
  macos/Shared/*.swift macos/Tests/Rules/main.swift -o "$out/rule-tests"
"$out/rule-tests"
swiftc -swift-version 5 -target arm64-apple-macos15.0 -module-cache-path "$out/cache" \
  macos/Shared/*.swift macos/App/{History,Traffic}.swift macos/Tests/Traffic/main.swift -o "$out/traffic-tests"
"$out/traffic-tests"
swiftc -swift-version 5 -target arm64-apple-macos15.0 -module-cache-path "$out/cache" \
  macos/Shared/*.swift macos/App/{History,Traffic}.swift macos/Tests/Storage/main.swift -o "$out/storage-tests"
"$out/storage-tests"
swiftc -swift-version 5 -target arm64-apple-macos15.0 -module-cache-path "$out/cache" \
  macos/Shared/*.swift macos/App/{History,Traffic,Acceptance,Monitor,LiveGrid,SystemFilter}.swift \
  macos/Tests/Startup/main.swift -o "$out/startup-tests"
"$out/startup-tests"
swiftc -swift-version 5 -parse-as-library -target arm64-apple-macos15.0 -module-cache-path "$out/cache" \
  macos/App/HTTPDiagnostics.swift macos/Tests/Diagnostics/main.swift -o "$out/diagnostic-tests"
"$out/diagnostic-tests"
