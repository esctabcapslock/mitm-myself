//! Encrypted ClientHello: the proxy's own key, and what each side of a relay did with ECH.
use super::{openssl::*, origin::origin_name};
use std::{ffi::c_int, io, ptr};

pub(super) unsafe extern "C" fn free_store(store: Handle) {
    unsafe { OSSL_ECHSTORE_free(store) }
}

/// The proxy's own ECH key. Its config is published in rewritten DNS answers and sent as
/// retry configs to apps that hold a key the proxy cannot read.
pub struct EchKeys(pub(super) Owned);

impl EchKeys {
    /// A new key pair as an ECH PEM file. It holds the private key.
    pub fn generate(public_name: &str) -> io::Result<String> {
        let name = origin_name(public_name)?;
        unsafe {
            let store = Owned(OSSL_ECHSTORE_new(ptr::null_mut(), ptr::null()), free_store);
            let output = Owned(BIO_new(BIO_s_mem()), free_bio);
            if store.0.is_null()
                || output.0.is_null()
                || OSSL_ECHSTORE_new_config(store.0, ECH_VERSION, 0, name.as_ptr(), ECH_SUITE) != 1
                || OSSL_ECHSTORE_write_pem(store.0, 0, output.0) != 1
            {
                return Err(io::Error::other("Could not create an ECH key"));
            }
            const GET_MEMORY: c_int = 3;
            let mut data: *const u8 = ptr::null();
            let length = BIO_ctrl(output.0, GET_MEMORY, 0, (&raw mut data).cast());
            let length = usize::try_from(length).map_err(io::Error::other)?;
            String::from_utf8(std::slice::from_raw_parts(data, length).to_vec())
                .map_err(io::Error::other)
        }
    }

    /// Loads a key written by [`EchKeys::generate`], offered as retry configs as well.
    pub fn from_pem(pem: &str) -> io::Result<Self> {
        const FOR_RETRY: c_int = 1;
        let store = Owned(
            unsafe { OSSL_ECHSTORE_new(ptr::null_mut(), ptr::null()) },
            free_store,
        );
        if store.0.is_null()
            || unsafe { OSSL_ECHSTORE_read_pem(store.0, reading_bio(pem.as_bytes())?.0, FOR_RETRY) }
                != 1
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid ECH key",
            ));
        }
        Ok(Self(store))
    }

    /// The base64 ECHConfigList for the `ech` parameter of a DNS HTTPS record.
    pub fn config_list(pem: &str) -> Option<String> {
        let start = pem.find("-----BEGIN ECHCONFIG-----")?;
        let list: String = pem[start..]
            .lines()
            .skip(1)
            .take_while(|line| !line.starts_with("-----END"))
            .collect();
        (!list.is_empty()).then_some(list)
    }
}

/// What happened to an ECH extension in the app's ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ech {
    NotOffered,
    /// Decrypted with the proxy's key; `outer` is the public name the app showed.
    Accepted {
        outer: String,
    },
    /// Not decryptable and the app went on without it: GREASE.
    Grease,
}

/// How the connection to the server used ECH.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OriginEch {
    /// The server publishes no ECH config, or it could not be looked up.
    #[default]
    Unavailable,
    /// The name traveled encrypted under the server's published key.
    Accepted,
    /// The published key was outdated; the server's newer one was accepted.
    AcceptedOnRetry,
    /// The server proved its public name and declined ECH, so the name was sent in the clear.
    Declined,
}

/// Prefix of the error for an app whose ECH key the proxy cannot read.
pub const ECH_RETRY_SENT: &str = "ECH retry sent";

/// Reason for the `ech_required` alert, for which OpenSSL has no text of its own.
pub const ECH_REQUIRED: &str = "the app ended the session to retry ECH (ech_required alert)";

/// The outcome for an app that used an ECH key the proxy cannot read and was sent the proxy's.
pub fn ech_retry_sent(outer: &str) -> io::Error {
    io::Error::other(format!(
        "{ECH_RETRY_SENT}: the app used an ECH key the proxy cannot read (outer name {outer}); it was sent the proxy's key to reconnect"
    ))
}
