# mitm-myself

mitm-myself is a macOS network privacy tool in development. It shows which apps connect to which hosts and IPs, identifies known trackers, and checks outbound HTTPS requests for user-defined patterns.

## Build and run on macOS

From the repository root:

```sh
scripts/build-app.sh --local && open build/mitm-myself.app
```

Quit the app before rebuilding. To open the last build:

```sh
open build/mitm-myself.app
```

Requires Rust, Swift 6, Python 3, pkg-config, SQLCipher, and OpenSSL 3.2 or later. Local ad-hoc signing works without an Apple developer account.

On first launch, select **Create Vault Password**. Touch ID is optional. Your vault persists across rebuilds. If you forget your password, resetting the vault deletes its contents.

For the first session, select **Set Up Monitoring** and approve the macOS administrator prompt. For later sessions, select **Start Monitoring**. If a rebuild shows **Update Helper**, select it and confirm with **Install Update**.

## Features

- **History and charts.** Browse recent connections by app, host, IP, and protocol. Packet charts count observed IPv4 and IPv6 traffic across system interfaces, including UDP and ports other than 443.
- **Tracker matching and blocking.** Import the [List-KR DNS feed](https://github.com/List-KR/List-KR/blob/master/README.en.md#usage) or use your own rules. The helper blocks matching domains when it can read the server name. ECH can hide that name.
- **HTTPS inspection.** Configure trust for the local certificate, then turn on **Enable HTTPS Inspection** in the **HTTPS Inspection** tab. Keep the dashboard open and the vault unlocked. Eligible apps are inspected unless added to **Inspection Exceptions**. Inspection covers public port 443 for the installing user. The TCP relay uses HTTP/1.1 over IPv4. HTTP/3 over UDP supports IPv4 and IPv6 when the app and hostname can be identified. Live HTTP/3 verification is pending.
- **Request rules and private storage.** Regex rules check outbound HTTP/1.1 requests and HTTP/3 request and response bodies. Replacement rules rewrite eligible HTTP/1.1 request bodies. The SQLCipher vault stores history, rules, and match counts. It keeps up to 4,096 connections and prunes records older than seven days during use.

See [ARCHITECTURE.md](ARCHITECTURE.md) for implementation details and build options. Run `scripts/test-helper.sh` to test the helper without root. Signed-app relay verification and a Linux adapter are deferred.
