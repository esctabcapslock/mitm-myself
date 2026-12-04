#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p build/module-cache
cargo build --release --locked
swiftc -swift-version 6 -module-cache-path build/module-cache -import-objc-header native/Engine.h \
    macos/Vault/{Passphrase,TouchID,Protocol}.swift tests/passphrase/main.swift target/release/libegress_engine.a \
    -L "$(pkg-config --variable=libdir openssl)" -lssl -lcrypto \
    -L "$(pkg-config --variable=libdir sqlcipher)" -lsqlcipher -o build/passphrase-test
if [[ ${1:-} == --touch-id ]]; then
    codesign --force --sign - -i org.test.vault-passphrase build/passphrase-test
fi
build/passphrase-test "$@"
