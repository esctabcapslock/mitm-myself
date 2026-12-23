#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p build/module-cache
cargo build --release --locked
build_condition=${MITM_BUILD_CONDITION:-STANDARD_BUILD}
build_id=$( { printf '%s\n' "$build_condition"; shasum -a 256 macos/Helper/*.swift macos/Shared/{FdTransfer,FileLimit,HelperProtocol,ServerName}.swift native/Engine.h target/release/libegress_engine.a; } | shasum -a 256 | awk '{ print $1 }')
printf 'let helperBuildIdentifier = "%s"\n' "$build_id" > build/HelperBuildIdentifier.swift
swiftc -O -swift-version 6 -target "$(uname -m)-apple-macos13.0" \
    -D "$build_condition" -D EMBED_HELPER_BUILD_IDENTIFIER build/HelperBuildIdentifier.swift \
    -module-cache-path build/module-cache -import-objc-header native/Engine.h \
    macos/Helper/*.swift macos/Shared/{FdTransfer,FileLimit,HelperProtocol,ServerName}.swift \
    target/release/libegress_engine.a \
    "$(pkg-config --variable=libdir sqlcipher)/libsqlcipher.a" \
    "$(pkg-config --variable=libdir openssl)/libssl.a" \
    "$(pkg-config --variable=libdir openssl)/libcrypto.a" -lz -lpcap \
    -o build/mitm-myself-helper
printf '%s\n' "$build_id" > build/helper-build-id
echo "Run: sudo build/mitm-myself-helper [--utun] --user \$(id -u) --client-requirement '<requirement for the dashboard>'"
