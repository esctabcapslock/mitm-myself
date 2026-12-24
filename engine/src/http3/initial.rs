//! Reads the ClientHello carried by QUIC Initial packets.
use rustls::{
    crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
    quic::{DirectionalKeys, Version},
    Side,
};

const MAX_CLIENT_HELLO: usize = 16 * 1024;

/// A slice of TLS handshake data from an authenticated QUIC Initial.
#[derive(Debug)]
struct CryptoFragment {
    offset: usize,
    bytes: Vec<u8>,
}

/// Extracts CRYPTO data from the first packet of a client Initial datagram.
fn client_crypto(datagram: &[u8]) -> Option<(&[u8], Vec<CryptoFragment>)> {
    if !(1200..=usize::from(u16::MAX)).contains(&datagram.len()) || datagram[0] & 0xc0 != 0xc0 {
        return None;
    }
    let packet_type = (datagram[0] >> 4) & 3;
    let version = match (&datagram[1..5], packet_type) {
        ([0, 0, 0, 1], 0) => Version::V1,
        ([0x6b, 0x33, 0x43, 0xcf], 1) => Version::V2,
        _ => return None,
    };
    let mut fields = &datagram[5..];
    let destination = connection_id(&mut fields)?;
    connection_id(&mut fields)?;
    let token_length = variable(&mut fields)?;
    take(&mut fields, token_length)?;
    let length = variable(&mut fields)?;
    let number_offset = datagram.len() - fields.len();
    let end = number_offset.checked_add(length)?;
    let suite = TLS13_AES_128_GCM_SHA256.tls13()?.quic_suite()?;
    let keys = suite.keys(destination, Side::Server, version).remote;
    let mut packet = datagram.get(..end)?.to_vec();
    let plaintext = unprotect(&keys, &mut packet, number_offset)?;
    Some((destination, crypto_frames(plaintext)?))
}

pub(crate) fn take<'a>(bytes: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (prefix, suffix) = bytes.split_at_checked(length)?;
    *bytes = suffix;
    Some(prefix)
}

fn connection_id<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::from(take(bytes, 1)?[0]);
    (length <= 20).then_some(())?;
    take(bytes, length)
}

fn variable(bytes: &mut &[u8]) -> Option<usize> {
    let length = 1 << (bytes.first()? >> 6);
    let raw = take(bytes, length)?;
    let value = raw[1..].iter().fold(u64::from(raw[0] & 63), |value, byte| {
        value << 8 | u64::from(*byte)
    });
    value.try_into().ok()
}

fn unprotect<'a>(
    keys: &DirectionalKeys,
    packet: &'a mut [u8],
    number_offset: usize,
) -> Option<&'a [u8]> {
    let (initial, sample) = packet.split_at_mut_checked(number_offset + 4)?;
    let (first, rest) = initial.split_first_mut()?;
    let number = &mut rest[number_offset - 1..];
    keys.header
        .decrypt_in_place(sample.get(..keys.header.sample_len())?, first, number)
        .ok()?;
    if *first & 0x0c != 0 {
        return None;
    }
    let width = usize::from(*first & 3) + 1;
    let number = number[..width]
        .iter()
        .fold(0, |value, byte| value << 8 | u64::from(*byte));
    let (header, payload) = packet.split_at_mut(number_offset + width);
    keys.packet.decrypt_in_place(number, header, payload).ok()
}

fn crypto_frames(mut plaintext: &[u8]) -> Option<Vec<CryptoFragment>> {
    let mut fragments = Vec::new();
    while !plaintext.is_empty() {
        match variable(&mut plaintext)? {
            0 | 1 => {}
            2 => skip_ack(&mut plaintext, false)?,
            3 => skip_ack(&mut plaintext, true)?,
            6 => {
                let offset = variable(&mut plaintext)?;
                let length = variable(&mut plaintext)?;
                if offset.checked_add(length)? > MAX_CLIENT_HELLO {
                    return None;
                }
                fragments.push(CryptoFragment {
                    offset,
                    bytes: take(&mut plaintext, length)?.to_vec(),
                });
            }
            0x1c => break,
            _ => return None,
        }
    }
    Some(fragments)
}

fn skip_ack(bytes: &mut &[u8], ecn: bool) -> Option<()> {
    variable(bytes)?;
    variable(bytes)?;
    let ranges = variable(bytes)?;
    variable(bytes)?;
    if ranges > bytes.len() / 2 {
        return None;
    }
    for _ in 0..ranges {
        variable(bytes)?;
        variable(bytes)?;
    }
    if ecn {
        for _ in 0..3 {
            variable(bytes)?;
        }
    }
    Some(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Classification {
    Pending,
    Bypass,
    Http3(String),
}

/// Collects one QUIC ClientHello by CRYPTO stream offset.
#[derive(Default)]
pub struct ClientHello {
    destination: Option<Vec<u8>>,
    bytes: Vec<Option<u8>>,
}

impl ClientHello {
    pub fn push(&mut self, datagram: &[u8]) -> Classification {
        let Some((destination, fragments)) = client_crypto(datagram) else {
            return Classification::Bypass;
        };
        if self.destination.get_or_insert_with(|| destination.to_vec()) != destination {
            return Classification::Bypass;
        }
        self.collect(fragments)
    }

    fn collect(&mut self, fragments: Vec<CryptoFragment>) -> Classification {
        for fragment in fragments {
            let end = fragment.offset + fragment.bytes.len();
            if self.bytes.len() < end {
                self.bytes.resize(end, None);
            }
            for (existing, byte) in self.bytes[fragment.offset..end]
                .iter_mut()
                .zip(fragment.bytes)
            {
                if existing
                    .replace(byte)
                    .is_some_and(|previous| previous != byte)
                {
                    return Classification::Bypass;
                }
            }
        }

        let Some(prefix) = self
            .bytes
            .get(..4)
            .and_then(|bytes| Some([bytes[0]?, bytes[1]?, bytes[2]?, bytes[3]?]))
        else {
            return Classification::Pending;
        };
        let length = u32::from_be_bytes([0, prefix[1], prefix[2], prefix[3]]) as usize;
        if prefix[0] != 1 || length + 4 > MAX_CLIENT_HELLO {
            return Classification::Bypass;
        }
        let Some(hello) = self
            .bytes
            .get(4..length + 4)
            .and_then(|bytes| bytes.iter().copied().collect::<Option<Vec<_>>>())
        else {
            return Classification::Pending;
        };
        http3_name(&hello).map_or(Classification::Bypass, Classification::Http3)
    }
}

pub(crate) fn length_prefixed<'a>(bytes: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
    let length = take(bytes, width)?
        .iter()
        .fold(0usize, |value, byte| value << 8 | usize::from(*byte));
    take(bytes, length)
}

fn http3_name(mut hello: &[u8]) -> Option<String> {
    take(&mut hello, 34)?;
    length_prefixed(&mut hello, 1)?;
    length_prefixed(&mut hello, 2)?;
    length_prefixed(&mut hello, 1)?;
    let mut extensions = length_prefixed(&mut hello, 2)?;
    if !hello.is_empty() {
        return None;
    }
    let mut name = None;
    let mut http3 = false;
    while !extensions.is_empty() {
        let extension: [u8; 2] = take(&mut extensions, 2)?.try_into().ok()?;
        let mut payload = length_prefixed(&mut extensions, 2)?;
        match u16::from_be_bytes(extension) {
            0 if name.is_none() => {
                let mut names = length_prefixed(&mut payload, 2)?;
                if !payload.is_empty() || take(&mut names, 1)?[0] != 0 {
                    return None;
                }
                let host = std::str::from_utf8(length_prefixed(&mut names, 2)?).ok()?;
                if !names.is_empty()
                    || !crate::lists::valid_host(host)
                    || host.parse::<std::net::IpAddr>().is_ok()
                {
                    return None;
                }
                name = Some(host.to_ascii_lowercase());
            }
            16 => {
                let mut protocols = length_prefixed(&mut payload, 2)?;
                if !payload.is_empty() {
                    return None;
                }
                while !protocols.is_empty() {
                    http3 |= length_prefixed(&mut protocols, 1)? == b"h3";
                }
            }
            // Encrypted ClientHello also covers GREASE. Leave the flow untouched.
            0 | 0xfe0d => return None,
            _ => {}
        }
    }
    name.filter(|_| http3)
}

#[no_mangle]
pub extern "C" fn quic_initial_new() -> *mut ClientHello {
    Box::into_raw(Box::new(ClientHello::default()))
}

/// # Safety
/// `hello` must be valid and exclusively borrowed. The input and output must
/// be disjoint, valid for their indicated lengths, and must not overlap the state.
#[no_mangle]
pub unsafe extern "C" fn quic_initial_push(
    hello: &mut ClientHello,
    datagram: *const u8,
    length: usize,
    output: *mut u8,
    capacity: usize,
) -> isize {
    if datagram.is_null() || output.is_null() || length > usize::from(u16::MAX) {
        return -1;
    }
    match hello.push(std::slice::from_raw_parts(datagram, length)) {
        Classification::Pending => 0,
        Classification::Http3(host) if capacity >= host.len() => {
            std::ptr::copy_nonoverlapping(host.as_ptr(), output, host.len());
            host.len() as isize
        }
        _ => -1,
    }
}

/// # Safety
/// Pass an owned handle once, or null.
#[no_mangle]
pub unsafe extern "C" fn quic_initial_free(hello: *mut ClientHello) {
    if !hello.is_null() {
        drop(Box::from_raw(hello));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bypasses_ech_and_non_http3_alpn() {
        let hello = |alpn: &[u8; 2], ech| {
            let mut bytes = vec![0; 34];
            bytes.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
            let mut extensions = vec![0, 0, 0, 9, 0, 7, 0, 0, 4];
            extensions.extend_from_slice(b"test");
            extensions.extend_from_slice(&[0, 16, 0, 5, 0, 3, 2]);
            extensions.extend_from_slice(alpn);
            if ech {
                extensions.extend_from_slice(&[0xfe, 0x0d, 0, 1, 0]);
            }
            bytes.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&extensions);
            bytes
        };
        assert_eq!(http3_name(&hello(b"h3", false)).as_deref(), Some("test"));
        assert_eq!(http3_name(&hello(b"h3", true)), None);
        assert_eq!(http3_name(&hello(b"h2", false)), None);
    }

    #[test]
    fn extracts_real_quinn_client_initial_and_rejects_tampering(
    ) -> Result<(), Box<dyn std::error::Error>> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
                let client = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
                let mut tls = rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth();
                tls.alpn_protocols = vec![b"h3".to_vec()];
                let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
                let _connecting = client.connect_with(
                    quinn::ClientConfig::new(std::sync::Arc::new(crypto)),
                    sink.local_addr()?,
                    "example.test",
                )?;
                let mut datagram = [0; 4096];
                let length = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    sink.recv(&mut datagram),
                )
                .await??;
                let (_, fragments) = client_crypto(&datagram[..length]).unwrap();
                assert!(fragments
                    .iter()
                    .any(|fragment| fragment.offset == 0 && fragment.bytes[0] == 1));
                assert!(fragments.iter().any(|fragment| fragment
                    .bytes
                    .windows(12)
                    .any(|name| name == b"example.test")));
                assert_eq!(
                    ClientHello::default().push(&datagram[..length]),
                    Classification::Http3("example.test".into())
                );
                let hello = fragments
                    .into_iter()
                    .find(|fragment| fragment.offset == 0)
                    .unwrap()
                    .bytes;
                let midpoint = hello.len() / 2;
                let mut collector = ClientHello::default();
                let suffix = CryptoFragment {
                    offset: midpoint,
                    bytes: hello[midpoint..].to_vec(),
                };
                assert_eq!(collector.collect(vec![suffix]), Classification::Pending);
                let prefix = CryptoFragment {
                    offset: 0,
                    bytes: hello[..midpoint].to_vec(),
                };
                assert_eq!(
                    collector.collect(vec![prefix]),
                    Classification::Http3("example.test".into())
                );
                datagram[length / 2] ^= 1;
                assert!(client_crypto(&datagram[..length]).is_none());
                Ok(())
            })
    }
}
