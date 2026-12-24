//! Network inspection engine shared by the macOS helper and the vault service.
//!
//! - Rules: [`rules`] matches domains and request text; [`lists`] normalizes user-edited lists.
//! - Relays: [`https`] accepts an app connection and speaks HTTP/1.1, or hands it to `http2`.
//!   [`http3`] relays QUIC. `request` parses HTTP/1.1 and [`preview`] renders requests to view.
//! - TLS: [`tls`] wraps OpenSSL sessions, [`certificate`] issues identities, and `https_record`
//!   looks up origin ECH keys.
//! - Storage: `vault` keeps history, rules, and the CA in SQLCipher and runs the relays.
//!   `passphrase` and `macos_keychain` protect its key.
//! - Tunnel: [`netstack`] is the userspace TCP stack behind the utun interface.
//!
//! Functions exported to Swift are declared in `native/Engine.h`.
pub mod certificate;
mod ffi;
mod http2;
pub mod http3;
pub mod https;
mod https_record;
pub mod lists;
#[cfg(target_os = "macos")]
mod macos_keychain;
pub mod netstack;
mod passphrase;
pub mod preview;
mod request;
pub mod rules;
#[cfg(test)]
mod test_support;
pub mod tls;
mod vault;

pub use rules::Engine;
