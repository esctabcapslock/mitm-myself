#!/usr/bin/env bash
# End-to-end test of the network helper without root: pf is skipped and the original
# destination is overridden. Covers blocking, pass-through, socket hand-off, and settings.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
scripts/build-helper.sh >/dev/null
python3 - "$work" <<'PY'
import socket
import ssl
import sys
import threading


def hello(name, server_name):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    received = []

    def serve():
        client, _ = server.accept()
        client.settimeout(2)
        received.append(client.recv(16384))
        client.close()

    thread = threading.Thread(target=serve)
    thread.start()
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.wrap_socket(socket.create_connection(("127.0.0.1", server.getsockname()[1])), server_hostname=server_name)
    except OSError:
        pass
    thread.join()
    with open(f"{sys.argv[1]}/{name}.bin", "wb") as output:
        output.write(received[0])


hello("tracker", "tracker.example.org")
hello("allowed", "allowed.example.net")
hello("relay", "relay.example.net")
PY
swiftc -swift-version 5 macos/Shared/FdTransfer.swift tests/helper/main.swift -o "$work/client"
codesign -s - -i org.test.client --force "$work/client" >/dev/null 2>&1
"$work/client" "$work" build/mitm-myself-helper
