#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p build
log_file=$(mktemp build/app-build.log.XXXXXX)
app_name=mitm-myself
staging=
finish_build() {
    local result=$?
    if [[ -n "$staging" ]]; then
        rm -rf -- "$staging"
    fi
    if (( result != 0 )); then
        cat "$log_file" >&3
        printf 'App build failed. Log: %s\n' "$log_file" >&3
    elif grep -qi 'warning:' "$log_file"; then
        printf 'Built build/%s.app with warnings. Log: %s\n' "$app_name" "$log_file" >&3
    else
        printf 'Built build/%s.app\n' "$app_name" >&3
    fi
    return "$result"
}
exec 3>&1 >"$log_file" 2>&1
trap finish_build EXIT

local_build=false
ui_only=false
export MITM_BUILD_CONDITION=STANDARD_BUILD
for arg in "$@"; do
    case "$arg" in
        --dev)
            local_build=true
            app_name=mitm-myself-dev
            export MITM_BUILD_CONDITION=CONNECTION_DIAGNOSTICS
            ;;
        --local) local_build=true ;;
        --ui-only) ui_only=true; local_build=true ;;
        *)
            echo "Usage: scripts/build-app.sh [--local | --dev] [--ui-only]" >&2
            exit 2
            ;;
    esac
done
if [[ "$local_build" == true ]]; then
    export VAULT_CLIENT_REQUIREMENT='@enclosing-app'
else
    : "${VAULT_SERVICE_REQUIREMENT:?Set the code signing requirement for the vault service}"
fi
existing="build/$app_name.app"
if [[ "$ui_only" == true ]]; then
    plist="$existing/Contents/Info.plist"
    service="$existing/Contents/XPCServices/org.mitmmyself.Vault.xpc"
    requirement=$(/usr/libexec/PlistBuddy -c 'Print :VaultServiceRequirement' "$plist" 2>/dev/null || true)
    hash=$(codesign --display --verbose=4 "$service" 2>&1 | awk -F= '$1 == "CDHash" { print $2 }' || true)
    if [[ ! "$hash" =~ ^[[:xdigit:]]{40}$ || "$requirement" != "cdhash H\"$hash\"" ]] ||
        ! codesign --verify --deep --strict "$existing"; then
        echo "Build the selected app variant without --ui-only first." >&2
        exit 1
    fi
else
    scripts/build-vault.sh
    scripts/build-helper.sh
fi
staging=$(mktemp -d build/.app-staging.XXXXXX)
bundle="$staging/$app_name.app"
if [[ "$ui_only" == true ]]; then
    ditto "$existing" "$bundle"
else
    mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/XPCServices" "$bundle/Contents/Resources"
    ditto build/mitm-myself-helper "$bundle/Contents/Resources/mitm-myself-helper"
    mkdir -p "$bundle/Contents/Frameworks"
    swiftc -O -swift-version 6 -target "$(uname -m)-apple-macos13.0" -emit-library \
        -module-cache-path build/module-cache macos/Vault/{Protocol,Client}.swift \
        macos/Shared/{FdTransfer,HelperProtocol}.swift macos/App/{VaultBridge,VaultExit,InspectionModel,CertifiLinks,NodeTrust,PythonTrust,UvTrust,ListsModel,HelperLink,MonitoringInstaller,MonitoringModel}.swift \
        -o "$bundle/Contents/Frameworks/libVaultBridge.dylib"
    ditto build/org.mitmmyself.Vault.xpc "$bundle/Contents/XPCServices/org.mitmmyself.Vault.xpc"
    if [[ "$local_build" == true ]]; then
        service="$bundle/Contents/XPCServices/org.mitmmyself.Vault.xpc"
        codesign --force --sign - "$service"
        hash=$(codesign --display --verbose=4 "$service" 2>&1 | awk -F= '$1 == "CDHash" { print $2 }')
        [[ "$hash" =~ ^[[:xdigit:]]{40}$ ]]
        export VAULT_SERVICE_REQUIREMENT="cdhash H\"$hash\""
    fi
    ditto macos/App/Resources "$bundle/Contents/Resources"
    python3 - "$bundle/Contents/Info.plist" build/helper-build-id <<'PY'
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys

build = Path(sys.argv[2])
metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"]))
version = next(package["version"] for package in metadata["packages"] if package["name"] == "egress-engine")

with open(sys.argv[1], "wb") as output:
    plistlib.dump({
        "CFBundleIdentifier": "org.mitmmyself.App",
        "CFBundleDevelopmentRegion": "en",
        "CFBundlePackageType": "APPL",
        "CFBundleExecutable": "mitm-myself",
        "CFBundleName": "mitm-myself",
        "CFBundleVersion": "1",
        "HelperBuildIdentifier": build.read_text().strip(),
        "HelperVersion": version,
        "HelperBuiltAt": datetime.fromtimestamp(build.stat().st_mtime, timezone.utc).replace(tzinfo=None),
        "VaultServiceRequirement": os.environ["VAULT_SERVICE_REQUIREMENT"],
    }, output)
PY
    if [[ "$local_build" == true ]]; then
        codesign --force --sign - "$bundle/Contents/Frameworks/libVaultBridge.dylib"
    fi
fi
cargo build --release --locked -p mitm-myself-dashboard
ditto target/release/mitm-myself-dashboard "$bundle/Contents/MacOS/mitm-myself"
if [[ "$local_build" == true ]]; then
    codesign --force --sign - "$bundle"
    codesign --verify --deep --strict "$bundle"
fi
python3 - "$bundle" "build/$app_name.app" <<'PY'
import ctypes
import os
from pathlib import Path
import sys

source, destination = map(Path, sys.argv[1:])
if not destination.exists():
    source.rename(destination)
else:
    libc = ctypes.CDLL(None, use_errno=True)
    swap = libc.renamex_np
    swap.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    swap.restype = ctypes.c_int
    rename_swap = 2
    if swap(os.fsencode(source), os.fsencode(destination), rename_swap) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)
PY
