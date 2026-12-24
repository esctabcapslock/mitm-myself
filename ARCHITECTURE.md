# Architecture

- Rust core: domain matching, bounded regex inspection, IP and protocol stats, and one SQLCipher database behind a C interface.
- Rust owns the macOS vault, validation, and retention. The service uses Argon2id and AES-GCM to protect a random database key with a user-set password. Swift bridges XPC and user authentication. Stores up to 4,096 connection records for seven days. Request text is not kept for long: an inspected HTTP/1.1 or HTTP/2 request (up to 64 KiB shown, as received, including any credentials) is stored encrypted in the vault, only the newest 150 are kept, each for at most 10 minutes, and its row appears when the request arrives, before the response ends. Bodies up to 32 MiB, including chunked ones, are inspected whole. A larger body is streamed without being inspected. An HTTP/2 body of unknown length that pauses, as in two-way gRPC calls, is streamed from there on with only its start inspected. In both cases the request is only partly inspected, so it is refused if any rule is set. Rust generates the local root with OpenSSL and stores its key in the vault.
- The Rust HTTPS relay uses two TLS sessions. It accepts the app with OpenSSL, which also handles ECH, and issues the certificate for the name the handshake carries. Apps that negotiate h2 get HTTP/2 with hyper over that session, and each stream is inspected before it is sent to the origin over HTTP/2 or, if the origin only speaks it, HTTP/1.1. Other apps get one HTTP/1.1 request per connection. A WebSocket handshake is inspected like any request; after the server's reply, frames are relayed both ways uninspected until the app or server ends the connection. Origin sessions also use OpenSSL, with ECH when the origin publishes a key. A stream whose authority is not the inspected host gets 421, and a refused stream is reset while the rest of the connection goes on. Rust records the destination IP, match count summed over the connection, negotiated TLS session, and the short-lived text of the first request.
- Replacement rules (`pattern => replacement`) live in the vault. The relay applies them to the UTF-8 request body after inspection counts matches on the original, then rewrites `Content-Length`. Headers, non-text bodies, and bodies that would grow past 64 KiB are not rewritten.
- A root helper (`macos/Helper`) redirects TCP port 443 traffic with pf. It needs no entitlement, provisioning profile, or change to SIP or AMFI. It loads rules into one anchor under `com.apple/`, which the default ruleset already evaluates, and redirects only the chosen user's traffic to loopback listeners. Its own traffic runs as root and is not redirected. A watchdog process removes the anchor and releases the pf token even if the helper is killed.
- The helper finds the app and the original destination with libproc. The app's socket carries the destination it connected to, and its signing identifier names the app. If no socket matches, the helper resets the connection.
- In dashboard-managed mode and with `--utun`, pf routes the chosen user's public IPv4 TCP and IPv4/IPv6 UDP port 443 traffic into a tunnel interface. The Rust userspace TCP stack supplies both endpoints. The helper uses libproc for app attribution and connects the stack to the shared proxy through a Unix socket pair. Root-originated connections bypass the routing rule.
- The helper reads the TLS server name from the ClientHello without consuming it, then resets blocked domains, passes inspected flows to the dashboard, or copies other flows to the original destination. It reports every flow to the dashboard, which records app, host, and destination IP in the vault.
- Blocked domains live in the vault. The dashboard sends them to the helper, which keeps them in a root-only file (plain text, mode 0600) for reuse when monitoring starts again. Inspected apps are sent on each connect and are not saved.
- The dashboard talks to the helper over a unix socket owned by the chosen user (mode 0600). The helper checks the peer's user ID and its signing requirement from the audit token. For an inspected flow, the helper sends the client socket with `SCM_RIGHTS`. The dashboard calls the vault, which opens the origin socket and runs the Rust relay. The CA key never leaves the vault.
- Origin servers are verified against the trusted roots exported by the vault service, minus the inspection CA.
- For identifiable HTTP/3 flows, the helper applies app exceptions and domain rules, then passes a UDP socket to the vault. The vault terminates QUIC and opens a separate HTTP/3 connection to the original IP with hostname verification. Each HTTP/3 request is inspected and its body may be replaced before it is sent; a request that cannot be decoded is refused if any rule is set, and a refused stream is reset. Responses are checked for matches. Datagrams with no inspectable ClientHello are forwarded to the original destination.
- The egui dashboard uses wgpu and samples interface byte counters through `/proc/net/dev` on Linux and `netstat` on macOS. It excludes loopback traffic and keeps recent rates in memory.
- The macOS app is the egui dashboard. It uses a bundled Swift bridge for the signed XPC vault, helper lifecycle, and control socket. The vault owns password validation, Touch ID, and storage.
- Pending: Linux connection capture, app attribution, and inspection. macOS still needs signed-app relay verification.

## Code map

| Path | Contents | Start at |
| --- | --- | --- |
| `engine/` | Rust engine, linked into the helper and the vault through the C ABI in `native/Engine.h` | `src/lib.rs` |
| `dashboard/` | egui app | `src/app.rs`, `src/vault/mod.rs` |
| `macos/App/` | Swift bridge loaded by the dashboard: vault client, helper control, trust settings | `VaultBridge.swift` |
| `macos/Vault/` | XPC vault service | `Session.swift`, `Store.swift` |
| `macos/Helper/` | Root network helper | `main.swift`, `Proxy.swift` |
| `macos/Shared/` | Swift code used by more than one target | |
| `tests/`, `scripts/` | Integration tests and probes; build, lint, and test commands | |

Where to make common changes:

- **Vault command:** `engine/src/vault/commands.rs`, then `macos/Vault/Protocol.swift` and `Session.swift`.
- **Dashboard action:** the request code in `dashboard/src/vault/bridge.rs` and `macos/App/VaultBridge.swift`, and the reply in `wire.rs` and `replies.rs`.
- **App handshake or origin connection:** `engine/src/tls/app.rs` or `origin.rs`.
- **HTTP relay:** `engine/src/https.rs` for HTTP/1.1 and the shared entry point, `http2.rs`, or `http3.rs`.
- **C function:** the module's `ffi.rs` or its `extern "C"` items, and `native/Engine.h`.
- **Swift file:** `scripts/swift-sources.sh` lists the sources of each target.

Engine unit tests need the OpenSSL and SQLCipher libraries:

```sh
RUSTFLAGS="-L $(pkg-config --variable=libdir openssl) -L $(pkg-config --variable=libdir sqlcipher) -lsqlcipher" \
  cargo test --workspace --locked --target-dir target/unit-tests
```

## Component diagram

```mermaid
flowchart LR
    Apps[Apps] -->|TCP and UDP 443| PF[pf rules<br/>chosen user only]
    PF -->|manual loopback redirect| Helper[Root helper proxy<br/>Swift]
    PF -->|route-to| Stack[utun TCP and UDP handling]
    Stack -->|TCP socket pair or UDP socket| Helper
    Helper -->|flow events,<br/>handed-over sockets| Dash[Dashboard app]
    Dash -->|blocked domains,<br/>inspected apps| Helper
    Helper -->|other flows| Origin[Original destination]
    Dash -->|XPC, signing check,<br/>device-owner auth| Vault[Vault service<br/>Swift]
    Vault -->|C ABI| Engine[Rust engine]
    Engine --> Match[Tracker matching,<br/>inspection, replacement]
    Engine --> DB[(SQLCipher database)]
    Engine --> CA[Local CA]
    Vault --> Key[Password-encrypted database key]
    Dash -->|on demand| Feed[List-KR feed]
```

## Flow handling

pf redirects traffic, so apps send no `CONNECT` and apps that ignore proxy settings are still seen. The relay rejects any `CONNECT` it receives. Inspection is limited to port 443. Separately, the helper uses the macOS packet tap to count observed IPv4 and IPv6 packets and IP bytes across interfaces, with no port or IP protocol filter. The same traffic can appear on multiple interfaces. The helper does not store packet contents. QUIC contributes to UDP totals.

```mermaid
flowchart TD
    Flow[TCP 443 arrives from<br/>loopback or utun] --> Find{libproc finds the<br/>app socket?}
    Find -->|no| Reset[Reset the connection]
    Find -->|yes| User{Chosen user's flow?}
    User -->|no| Pass[Copy bytes to the<br/>original destination]
    User -->|yes| Peek[Read the server name<br/>without consuming bytes]
    Peek --> Block{Domain blocked?}
    Block -->|yes| Reset
    Block -->|no| Opt{App opted in, dashboard<br/>connected, DNS name known?}
    Opt -->|no| Pass
    Opt -->|yes| Hand[Pass the client socket<br/>to the dashboard]
    Hand --> Vault[Vault opens origin socket,<br/>runs HTTPS relay]
    Vault --> Alpn{Client offers<br/>h2 in ALPN?}
    Alpn -->|yes| H2[HTTP/2 relay,<br/>per-stream inspection]
    Alpn -->|no| H1[HTTP/1.1 relay]
    H2 --> Trust{Client trusts<br/>local CA?}
    H1 --> Trust
    Trust -->|no, pinned or own store| Fail
    Trust -->|yes| Inspect[Inspect, replace,<br/>forward, record]
```

```mermaid
sequenceDiagram
    participant App
    participant Helper as Root helper
    participant Dash as Dashboard
    participant Vault as Vault service
    participant Origin
    App->>Helper: TCP 443 via loopback or utun
    Helper->>Helper: Find app, read server name
    Helper->>Dash: Event and client socket
    Dash->>Vault: relayHttps with the socket
    App->>Vault: ClientHello offering h2 and http/1.1
    Vault->>Origin: Open socket, TLS offering h2 and http/1.1, verify chain and host
    Vault-->>App: Leaf cert from local CA, ALPN h2
    App->>Vault: HTTP/2 streams
    Vault->>Origin: Each request with replaced body, over HTTP/2 or HTTP/1.1
    Origin-->>App: Responses through the relay
    Vault->>Vault: Save IP, match count, TLS session, and a 10-minute request copy
```

Run `scripts/build-app.sh --local` with Rust, Swift 6, Python 3, SQLCipher, and OpenSSL 3.2 or later. The build locates libraries via pkg-config and ad-hoc signs the dashboard and embedded Vault. The dashboard pins the embedded Vault's code hash, and the Vault uses the enclosing app's designated requirement. To build for an external signing workflow, set `VAULT_CLIENT_REQUIREMENT` and `VAULT_SERVICE_REQUIREMENT`, run `scripts/build-app.sh`, then sign the embedded service and the app in that order.

The Vault opens SQLCipher after password unlock and closes it on lock or when the owning dashboard connection is invalidated. While locked, new records and HTTPS inspections are skipped. The helper can continue applying its saved blocklist while monitoring is active. The password-protected key file is versioned and stored beside the database. Optional Touch ID enrollment adds a separate envelope for the same database key, using Secure Enclave P-256 key agreement and AES-GCM. The private key requires the enrolled biometric set and stays tied to the Mac. Removing the Touch ID envelope leaves password unlock available. Run `scripts/test-passphrase.sh --touch-id` from a local graphical session to test enrollment, unlock, and password fallback on a temporary database. An existing Keychain-backed vault can set a password when the original Keychain item is accessible to the Vault process. If migration cannot read that key, the existing database is preserved.

Build the helper with `scripts/build-helper.sh`. Start it with `sudo build/mitm-myself-helper --user $(id -u) --client-requirement '<requirement>'`, where the requirement pins the dashboard's signing identity. Stop it with Ctrl-C. If pf rules remain after a crash, run `sudo pfctl -a com.apple/250.MitmMyself -F all`. Run `scripts/test-helper.sh` to test the helper without root. It skips pf and overrides the original destination.

Both helper modes use the same pf anchor and watchdog. The tunnel carries IPv4 and IPv6 traffic to port 443; other destination ports are outside its scope. Run `scripts/probe-utun.sh` (needs sudo) to check the Rust stack under pf `route-to` with a synthetic echo test.

### Live tunnel blocking test

Stop any running helper before starting. In the first terminal, build the helper and start it with a temporary blocklist and control socket.

```sh
scripts/build-helper.sh
work=$(mktemp -d /tmp/mitm-utun.XXXXXX)
printf '%s\n' '{"blocked":["example.com"]}' > "$work/settings.json"
sudo ./build/mitm-myself-helper --utun --user "$(id -u)" \
  --client-requirement 'identifier "org.test.utun-smoke"' \
  --config-dir "$work" --socket-path "$work/control.sock"
```

After the helper prints `pf active`, run this from the second terminal as the chosen user. A reset should produce a curl error and `HTTP 000`.

```sh
curl --noproxy '*' -4 --http1.1 --max-time 15 \
  -sS -o /dev/null -w 'HTTP %{http_code}\n' https://example.com/
```

In the first terminal, stop the helper with Ctrl-C, write an empty blocklist with `printf '%s\n' '{"blocked":[]}' > "$work/settings.json"`, and repeat the same sudo command. The same curl request should now return `HTTP 200`. Stop the helper with Ctrl-C, then remove the test settings with `rm "$work/settings.json" && rmdir "$work"`.

### Origin privacy settings

Pass-through connections keep the app's TLS handshake and original destination. Inspected connections create a separate TLS session to the original destination IP and verify the origin certificate against the TLS server name. The helper leaves the vault's upstream TLS out of inspection. The vault has no per-app DoH or DoT settings.

Scope future resolver settings to vault-created origin connections. Offer System, DoH, and DoT, with a configurable resolver endpoint for encrypted modes. Resolve origin addresses and HTTPS records through the same resolver. On encrypted DNS failure, report the error without falling back to an unencrypted resolver.

Allow a minimum TLS version to be set for vault-created origin sessions, including a TLS 1.3 requirement. Enforce it during the handshake and keep normal certificate verification. Pass-through traffic uses the original client handshake.

Origin ECH is used when available. The vault looks up the origin's HTTPS record through the macOS resolver and caches the answer for its TTL, between 30 seconds and 10 minutes. An origin that answers with a newer key is retried once with it. An origin that proves its public name and declines ECH is reached without it, as RFC 9849 allows. A connection that fails before the origin proves its name does not fall back. When the lookup fails or the origin publishes no key that OpenSSL supports, the name is sent in the clear, as it would be by the app. HTTP/3 origin sessions do not use ECH yet.

```mermaid
flowchart TD
    A[Inner name known] --> B{HTTPS record has usable ech?}
    B -- no --> P[Connect with the name in the clear]
    B -- yes --> C[Connect with ECH]
    C -- accepted --> E[ECH to server]
    C -- retry key --> R[Reconnect with the new key]
    C -- declined by a verified server --> P
    C -- other failure --> F[Fail]
```

Possible later settings: Disabled, When available, and Required for origin ECH, where Required fails when the origin has no usable ECH configuration. Show the effective resolver for inspected connections.

### Inbound ECH

Inbound ClientHellos with an ECH extension are inspected, not passed through. The helper routes them by their outer name, and the vault answers them with OpenSSL's ECH support and its own ECH key. The key is created on first use, stored with the inspection CA, and retired when the CA is removed or rotated. Its public name is `ech.mitm-myself.invalid`.

```mermaid
flowchart TD
    A[ClientHello with ECH] --> B{Decrypts with the proxy key?}
    B -- yes --> C[Issue a certificate for the inner name and inspect]
    B -- no --> D[Issue a certificate for the outer name and send retry configs]
    D --> E{App continues?}
    E -- yes, GREASE --> F[Inspect under the outer name]
    E -- no, ech_required --> G[Record the retry; the app reconnects with the proxy key]
```

Names revealed only by decryption are checked against the blocklist in the vault. ECH connections keep HTTP/2. The connection details show each outcome, on the app side and the server side.

### Dashboard and Vault smoke test

For the dashboard flow, stop any manually started helper, run `scripts/build-app.sh --local`, and open the built app. Select **Set Up Monitoring** and approve the administrator prompt. Setup installs one root-owned service under `org.mitmmyself.Helper`. The helper pins the installing user's ID and the dashboard's code hash. It stays idle until an authenticated dashboard starts monitoring and removes its routing rules when monitoring stops or the dashboard disconnects. **Update Helper** replaces the existing service and updates the pinned hash after a rebuild.

Build and open the dashboard. Use its designated requirement for the helper and keep the default control socket path.

```sh
requirement=$(codesign -d -r- build/mitm-myself.app 2>&1 | sed -n 's/^#\{0,1\} *designated => //p')
sudo ./build/mitm-myself-helper --utun --user "$(id -u)" --client-requirement "$requirement"
```

Create a password on first use, then verify that **Unlock Vault** opens the encrypted store.

1. Use **Blocked Domains** to add `example.com` temporarily. Confirm the curl command above resets, refresh the dashboard history to check for a blocked entry, and restore the previous list.
2. Use **Create Local CA** if a CA is missing, then **Export Public Certificate**. Enable **HTTPS Inspection** after setting up trust and ensure curl is absent from **Inspection Exceptions**. Pass the exported certificate path as `--cacert` to `/usr/bin/curl` with the options above. This scopes trust to the test request.
3. Confirm `HTTP 200` and refresh history to check for an inspected connection. With `--verbose`, confirm the client saw the local CA as the certificate issuer. Restore the previous inspection setting and stop the helper.
