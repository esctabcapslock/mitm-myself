# Egress monitor architecture

The project uses a portable Rust engine and a macOS adapter written in Swift. The Linux adapter is outside the initial implementation.

## Current implementation

- The Rust engine matches domain rules and exceptions, compiles user regex rules with size limits, and counts matches in bounded UTF-8 input.
- A C interface exposes the engine to platform adapters. The SQLCipher store accepts a key from the adapter and provides bounded connection snapshots and IP/protocol counts.
- The macOS adapter, user interface, and HTTPS inspection integration are pending.

## macOS adapter design

- Use SwiftUI for the interface and Network Extension's transparent proxy for outbound TCP and UDP flows delivered by macOS. Record the source app, observed hostname, remote IP, and protocol. Mark unavailable values explicitly and measure bytes for relayed flows.
- Use the List-KR DNS feed for supported domain rules and exceptions. Display its matches separately from tracker list matches, and preserve the last valid list after a failed update.
- Enable local CA-based HTTPS inspection only for apps and hosts selected by the user. Validate upstream certificates. Inspect supported HTTP/1.1 and HTTP/2 traffic within body size limits. Report certificate pinning and HTTP/3 as inspection limitations.
- Apply masking to displayed values and reserve outbound replacement for a future version. Cap connection buffers and queues, and paginate record views.

## Data protection

- Store rules, connection records, and optional body snapshots in an encrypted database outside the repository. Keep body retention off by default and enforce expiry and size limits when enabled.
- Keep the encryption key in Keychain. Use a signed service and validate XPC peer signatures before granting access. Require user authentication to view sensitive records and rules. Keep real data and keys out of developer logs and agent interfaces.
- The access boundary covers ordinary processes. Administrator access and automation that can read an unlocked screen fall outside that boundary.

## Validation

Use synthetic traffic to check app attribution for two apps connecting to the same IP, IPv4 and IPv6, UDP, unknown hostnames, and unmeasured byte counts. Verify CA trust removal and rejection of unauthorized IPC clients. Measure total memory across the app, extension, and storage service under idle and inspection loads.

## References

- [Apple's guidance on packet tunnel providers](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers)
- [Apple's transparent proxy API](https://developer.apple.com/documentation/networkextension/netransparentproxyprovider)
- [List-KR subscriptions and license](https://github.com/List-KR/List-KR/blob/master/README.md)
