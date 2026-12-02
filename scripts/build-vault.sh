#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

: "${VAULT_CLIENT_REQUIREMENT:?Set the code signing requirement for the authorized client}"
bundle=build/org.mitmmyself.Vault.xpc
mkdir -p "$bundle/Contents/MacOS" build/module-cache
cargo build --release --locked
sqlcipher_lib="$(pkg-config --variable=libdir sqlcipher)"
swiftc -swift-version 6 -target "$(uname -m)-apple-macos13.0" \
    -module-cache-path build/module-cache -import-objc-header native/Engine.h \
    macos/Vault/Protocol.swift macos/Vault/main.swift \
    -L "$sqlcipher_lib" -lsqlcipher target/release/libegress_engine.a \
    -o "$bundle/Contents/MacOS/Vault"
python3 - "$bundle/Contents/Info.plist" <<'PY'
import os
import plistlib
import sys

with open(sys.argv[1], "wb") as output:
    plistlib.dump({
        "CFBundleIdentifier": "org.mitmmyself.Vault",
        "CFBundlePackageType": "XPC!",
        "CFBundleExecutable": "Vault",
        "CFBundleVersion": "1",
        "VaultClientRequirement": os.environ["VAULT_CLIENT_REQUIREMENT"],
        "XPCService": {"ServiceType": "Application"},
    }, output)
PY
