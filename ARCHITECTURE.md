# Architecture

- Rust core: domain matching, bounded regex inspection, IP and protocol stats, and one SQLCipher database behind a C interface.
- Rust owns the macOS vault, Keychain key, validation, and retention. Swift bridges XPC and user authentication. Stores up to 4,096 connection records for seven days. Request body retention is off.
- Pending: SwiftUI, Network Extension flow capture and vault integration, List-KR updates, and opt-in HTTPS inspection. Linux adapter and outbound replacement are deferred.

Build the unsigned vault with `scripts/build-vault.sh` using Rust, Swift 6, Python 3, and SQLCipher via pkg-config. Set `VAULT_CLIENT_REQUIREMENT` to pin the host's signing team and bundle ID. Embed the service in the signed host, pin the service identity in the client, and reserve the Keychain access group for the service.
