#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

: "${VAULT_CLIENT_REQUIREMENT:?Set the code signing requirement for the authorized client}"
if ! pkg-config --atleast-version=3.2 openssl; then
    echo "OpenSSL 3.2 or later is required for Argon2id." >&2
    exit 1
fi
bundle=build/org.mitmmyself.Vault.xpc
mkdir -p "$bundle/Contents/MacOS" build/module-cache
cargo build --release --locked
sqlcipher_lib="$(pkg-config --variable=libdir sqlcipher)"
crypto_lib="$(pkg-config --variable=libdir openssl)"
swiftc -D "${MITM_BUILD_CONDITION:-STANDARD_BUILD}" -swift-version 6 -target "$(uname -m)-apple-macos13.0" \
    -module-cache-path build/module-cache -import-objc-header native/Engine.h \
    macos/Vault/{Protocol,Network,Passphrase,TouchID,main}.swift macos/Shared/FileLimit.swift \
    -L "$sqlcipher_lib" -lsqlcipher -L "$crypto_lib" -lssl -lcrypto target/release/libegress_engine.a \
    -o "$bundle/Contents/MacOS/Vault"
ditto macos/Vault/Resources "$bundle/Contents/Resources"
python3 - "$bundle/Contents/Info.plist" <<'PY'
import os
import plistlib
import sys

with open(sys.argv[1], "wb") as output:
    plistlib.dump({
        "CFBundleIdentifier": "org.mitmmyself.Vault",
        "CFBundleDevelopmentRegion": "en",
        "CFBundlePackageType": "XPC!",
        "CFBundleExecutable": "Vault",
        "CFBundleVersion": "1",
        "VaultClientRequirement": os.environ["VAULT_CLIENT_REQUIREMENT"],
        "XPCService": {"ServiceType": "Application"},
    }, output)
PY
