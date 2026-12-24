# Swift sources of each target. Source this from the repository root.
# The file lists live only here, so a new file is added in one place.
# shellcheck shell=bash disable=SC2034

vault_sources=(
    macos/Vault/{Protocol,Network,Passphrase,TouchID,Store,Session,Listener,main}.swift
    macos/Shared/FileLimit.swift
)

helper_sources=(
    macos/Helper/*.swift
    macos/Shared/{FdTransfer,FileLimit,HelperProtocol,ServerName}.swift
)

# The bridge library the dashboard loads.
bridge_sources=(
    macos/Vault/{Protocol,Client}.swift
    macos/Shared/{FdTransfer,HelperProtocol}.swift
    macos/App/*.swift
)
