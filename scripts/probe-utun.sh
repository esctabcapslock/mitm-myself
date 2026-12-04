#!/usr/bin/env bash
# Checks whether pf route-to can send one user's traffic into a utun, and what happens when the
# utun disappears while the rule is loaded. Phases 1 and 2 use 192.0.2.1 (TEST-NET-1). Phase 3
# connects to TCP port 80 of 1.1.1.1 as this user for a few seconds; pass --real-target <ipv4>
# to use another address.
# Usage: probe-utun.sh [selftest|stack|serve] [--real-target <ipv4>]. Default: stack.
# The stack and serve modes require sudo.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p build
cargo build --release --locked
swiftc -swift-version 6 -module-cache-path build/module-cache -import-objc-header native/Engine.h tests/utun-probe/*.swift \
    target/release/libegress_engine.a -L "$(pkg-config --variable=libdir openssl)" -lssl -lcrypto \
    -L "$(pkg-config --variable=libdir sqlcipher)" -lsqlcipher -o build/utun-probe
build/utun-probe selftest
# "stack" checks the user-space TCP stack; "serve" checks pf route-to and teardown behavior.
mode="${1:-stack}"
[ "$mode" != selftest ] || exit 0
[ "$#" -gt 0 ] && shift
sudo build/utun-probe "$mode" --user "$(id -u)" "$@"
