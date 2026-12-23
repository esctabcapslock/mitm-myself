#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ${1:-} == --staged ]]; then
    exec python3 scripts/guard.py --staged
fi
python3 scripts/guard.py
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo machete
swiftformat --lint macos --cache ignore
swiftlint lint --strict --no-cache
ast-grep scan engine/src macos
ast-grep test --skip-snapshot-tests
mkdir -p build/module-cache
flags=(-typecheck -swift-version 6 -strict-concurrency=complete -warnings-as-errors -module-cache-path build/module-cache)
swiftc "${flags[@]}" -import-objc-header native/Engine.h macos/Vault/{Protocol,Network,Passphrase,TouchID,main}.swift macos/Shared/FileLimit.swift
swiftc "${flags[@]}" -import-objc-header native/Engine.h macos/Helper/*.swift macos/Shared/{FdTransfer,FileLimit,HelperProtocol,ServerName}.swift
swiftc "${flags[@]}" -D CONNECTION_DIAGNOSTICS -import-objc-header native/Engine.h macos/Vault/{Protocol,Network,Passphrase,TouchID,main}.swift macos/Shared/FileLimit.swift
swiftc "${flags[@]}" -D CONNECTION_DIAGNOSTICS -import-objc-header native/Engine.h macos/Helper/*.swift macos/Shared/{FdTransfer,FileLimit,HelperProtocol,ServerName}.swift
swiftc "${flags[@]}" macos/Vault/{Protocol,Client}.swift macos/Shared/{FdTransfer,HelperProtocol}.swift macos/App/{VaultBridge,VaultExit,InspectionModel,CertifiLinks,NodeTrust,PythonTrust,UvTrust,ListsModel,HelperLink,MonitoringInstaller,MonitoringModel}.swift
