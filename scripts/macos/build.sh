#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
case "${1:-}" in
    development|check|project) exec bash scripts/macos/development.sh "$@" ;;
esac
out=macos/.build
mkdir -p "$out/cache"
flags=(-swift-version 5 -target arm64-apple-macos15.0 -module-cache-path "$out/cache")
swiftc "${flags[@]}" macos/Shared/*.swift macos/App/*.swift -o "$out/Skynet"
swiftc "${flags[@]}" -import-objc-header macos/Filter/Audit.h -lbsm macos/Shared/*.swift macos/Filter/main.swift -o "$out/Filter"
/usr/bin/python3 scripts/macos/bundle.py "$@"
