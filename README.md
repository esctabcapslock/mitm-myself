# mitm-myself

mitm-myself is a macOS network privacy tool in development. It shows which apps connect to which hosts and IPs, identifies known trackers, and checks outbound HTTPS requests for user-defined patterns.

## Preview the cross-platform dashboard

```sh
cargo run --release --locked -p mitm-myself-dashboard
```

The egui dashboard samples system interface throughput without administrator access. It requires Rust 1.95 or later. On Linux, use a Wayland or X11 session with a compatible GPU driver. The totals exclude loopback and can count the same traffic on multiple interfaces. Korean labels use an installed Korean font. On macOS, the same app provides monitoring, connection history, blocking, and HTTPS inspection through the build below.

## Build and run on macOS

From the repository root:

```sh
scripts/build-app.sh --local && open build/mitm-myself.app
```

Quit the app before rebuilding. To open the last build:

```sh
open build/mitm-myself.app
```

After a local build, run `scripts/build-app.sh --ui-only` for dashboard-only changes. It reuses the bundled Helper, Vault, and Swift bridge. Use a full local build after changing those components or app resources.

Run `scripts/build-app.sh --dev` to build `build/mitm-myself-dev.app` with connection diagnostics in the macOS unified log. The regular app omits these diagnostics. Use `--dev --ui-only` to reuse the development bundle's Helper and Vault.

Requires Rust, Swift 6, Python 3, pkg-config, SQLCipher, and OpenSSL 3.2 or later. Local ad-hoc signing works without an Apple developer account.

On first launch, select **Create Vault Password**. Touch ID is optional. Your vault persists across rebuilds. If you forget your password, resetting the vault deletes its contents.

For the first session, select **Set Up Monitoring** and approve the macOS administrator prompt. For later sessions, select **Start Monitoring**. If a rebuild shows **Update Helper**, select it and confirm with **Install Update**.

## Features

- **History and charts.** Browse recent connections by app, host, IP, and protocol. Packet charts count observed IPv4 and IPv6 traffic across system interfaces, including UDP and ports other than 443.
- **Tracker matching and blocking.** Import the [List-KR DNS feed](https://github.com/List-KR/List-KR/blob/master/README.en.md#usage) or use your own rules. The helper blocks matching domains when it can read the server name, and any listed IP address by destination. For inspected apps, the vault also blocks names that ECH hides, after decrypting them.
- **HTTPS inspection.** Configure trust for the local certificate, then turn on **Enable HTTPS Inspection** in the **HTTPS Inspection** tab. Keep the dashboard open and the vault unlocked. Eligible apps are inspected unless added to **Inspection Exceptions**. Inspection covers public port 443 for the installing user. The TCP relay speaks HTTP/2 to apps that offer it and HTTP/1.1 otherwise, over IPv4 and IPv6. WebSocket handshakes over HTTP/1.1 are inspected; the frames after them are relayed as they are. HTTP/3 over UDP supports IPv4 and IPv6 when the app and hostname can be identified. Live HTTP/3 verification is pending. Node.js tools such as Claude Code keep their own certificate list. Turn on **Node.js · Trust local CA** in that tab to add a marked `NODE_EXTRA_CA_CERTS` block to your login shell's profile (`~/.zshenv` for zsh, `~/.bash_profile` for bash, a `conf.d` file for fish); it follows certificate replacement and is removed when turned off. **uv · Use macOS certificates** sets `UV_SYSTEM_CERTS=true` for new terminal sessions (uv 0.11 or later). **Python · Trust local CA** writes the macOS roots and the local certificate to one bundle and sets `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` for new terminal sessions, unless they are already set, so `urllib`, `requests`, and `httpx` verify inspected connections. Other OpenSSL-based tools that read `SSL_CERT_FILE`, such as curl, trust the same bundle. It follows certificate replacement and is removed when turned off. Some tools, such as yt-dlp, read only the `certifi` package's bundle. Under **Python environments using certifi**, paste the path that `python -m certifi`, `uv run python -m certifi`, or `uv tool dir` prints, or choose the folder; the app renames each environment's `certifi/cacert.pem` and links it to the same bundle, and puts the original back when the environment is removed or the setting is turned off.
- **Request rules and private storage.** Regex rules check outbound HTTP/1.1, HTTP/2, and HTTP/3 requests before they are sent, and HTTP/3 responses. Replacement rules rewrite eligible request bodies over all three. The SQLCipher vault stores history, rules, and match counts. It keeps up to 4,096 connections and prunes records older than seven days during use.

See [ARCHITECTURE.md](ARCHITECTURE.md) for implementation details and build options. Run `scripts/test-helper.sh` to test the helper without root. Signed-app relay verification and a Linux capture adapter are pending.

## Known limitations

**iCloud Private Relay.** Monitoring uses PF rules that can [disable Private Relay](https://support.apple.com/en-au/102022). Select **Stop Monitoring** to remove them.
