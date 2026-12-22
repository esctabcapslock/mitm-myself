//! Checks that OpenSSL accepts ECH under the proxy's own key, recovers the inner name, and
//! hands a client holding a stale key fresh retry configs instead of failing open.
use super::{
    configure_origin_name, configure_origin_trust, install_identity, origin_name, Handle, Owned,
    TlsStream, HTTP_1_1,
};
use crate::certificate::{generate_root, issue_server, Identity};
use std::{
    ffi::{c_char, c_int, c_long, CStr, CString},
    net::{SocketAddr, TcpListener, TcpStream},
    os::fd::AsRawFd,
    ptr, thread,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct HpkeSuite {
    kem: u16,
    kdf: u16,
    aead: u16,
}

/// X25519, HKDF-SHA256, AES-128-GCM: OpenSSL's default suite.
const SUITE: HpkeSuite = HpkeSuite {
    kem: 0x20,
    kdf: 1,
    aead: 1,
};
const ECH_VERSION: u16 = 0xfe0d;
const FOR_RETRY: c_int = 1;
const SUCCESS: c_int = 1;
/// GREASE sent, and the server answered with retry configs it could not have used.
const GREASE_ANSWERED: c_int = 3;
/// Server side: an ECH extension it could not decrypt, treated as GREASE.
const GREASE: c_int = 2;
const FAILED_WITH_RETRY: c_int = -105;
const OPTION_GREASE: u64 = 1 << 37;
const PUBLIC_NAME: &CStr = c"public.example";

type NameCallback = extern "C" fn(Handle, *mut c_int, Handle) -> c_int;

#[link(name = "ssl")]
extern "C" {
    fn TLS_client_method() -> Handle;
    fn TLS_server_method() -> Handle;
    fn OSSL_ECHSTORE_new(library: Handle, properties: *const c_char) -> Handle;
    fn OSSL_ECHSTORE_free(store: Handle);
    fn OSSL_ECHSTORE_new_config(
        store: Handle,
        version: u16,
        max_name_length: u8,
        public_name: *const c_char,
        suite: HpkeSuite,
    ) -> c_int;
    fn OSSL_ECHSTORE_write_pem(store: Handle, index: c_int, output: Handle) -> c_int;
    fn OSSL_ECHSTORE_read_pem(store: Handle, input: Handle, for_retry: c_int) -> c_int;
    fn OSSL_ECHSTORE_read_echconfiglist(store: Handle, input: Handle) -> c_int;
    fn SSL_CTX_set1_echstore(context: Handle, store: Handle) -> c_int;
    fn SSL_CTX_callback_ctrl(context: Handle, command: c_int, callback: NameCallback) -> c_long;
    fn SSL_CTX_ctrl(context: Handle, command: c_int, value: c_long, pointer: Handle) -> c_long;
    fn SSL_set1_echstore(tls: Handle, store: Handle) -> c_int;
    fn SSL_set1_ech_config_list(tls: Handle, list: *const u8, length: usize) -> c_int;
    fn SSL_set_options(tls: Handle, options: u64) -> u64;
    fn SSL_ech_get1_status(tls: Handle, inner: *mut *mut c_char, outer: *mut *mut c_char) -> c_int;
    fn SSL_ech_get1_retry_config(tls: Handle, list: *mut *mut u8, length: *mut usize) -> c_int;
    fn SSL_get_servername(tls: Handle, kind: c_int) -> *const c_char;
    fn SSL_new(context: Handle) -> Handle;
    fn SSL_free(tls: Handle);
    fn SSL_set_fd(tls: Handle, fd: c_int) -> c_int;
    fn SSL_accept(tls: Handle) -> c_int;
    fn SSL_connect(tls: Handle) -> c_int;
}

#[link(name = "crypto")]
extern "C" {
    fn BIO_s_mem() -> Handle;
    fn BIO_new(method: Handle) -> Handle;
    fn BIO_new_mem_buf(data: *const u8, length: c_int) -> Handle;
    fn BIO_free(bio: Handle) -> c_int;
    fn BIO_ctrl(bio: Handle, command: c_int, value: c_long, pointer: Handle) -> c_long;
    fn CRYPTO_free(pointer: Handle, file: *const c_char, line: c_int);
}

unsafe extern "C" fn free_store(store: Handle) {
    unsafe { OSSL_ECHSTORE_free(store) }
}

unsafe extern "C" fn free_bio(bio: Handle) {
    unsafe { BIO_free(bio) };
}

fn reading(data: &[u8]) -> Owned {
    let bio = unsafe { BIO_new_mem_buf(data.as_ptr(), c_int::try_from(data.len()).unwrap()) };
    assert!(!bio.is_null());
    Owned(bio, free_bio)
}

fn taken(pointer: *mut c_char) -> Option<String> {
    (!pointer.is_null()).then(|| {
        let text = unsafe { CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned();
        unsafe { CRYPTO_free(pointer.cast(), ptr::null(), 0) };
        text
    })
}

/// A fresh key pair as an ECH PEM file: private key plus a singleton ECHConfigList.
fn generate() -> Vec<u8> {
    unsafe {
        let store = Owned(OSSL_ECHSTORE_new(ptr::null_mut(), ptr::null()), free_store);
        assert!(!store.0.is_null());
        assert_eq!(
            OSSL_ECHSTORE_new_config(store.0, ECH_VERSION, 0, PUBLIC_NAME.as_ptr(), SUITE),
            1
        );
        let output = Owned(BIO_new(BIO_s_mem()), free_bio);
        assert_eq!(OSSL_ECHSTORE_write_pem(store.0, 0, output.0), 1);
        let mut data: *const u8 = ptr::null();
        const GET_MEMORY: c_int = 3;
        let length = BIO_ctrl(output.0, GET_MEMORY, 0, (&raw mut data).cast());
        std::slice::from_raw_parts(data, usize::try_from(length).unwrap()).to_vec()
    }
}

/// The base64 ECHConfigList a DNS HTTPS record would carry in its `ech` parameter.
fn config_list(pem: &[u8]) -> String {
    let text = std::str::from_utf8(pem).unwrap();
    let start = text
        .find("-----BEGIN ECHCONFIG-----")
        .expect("ECHCONFIG block");
    let body = &text[start..];
    body.lines()
        .skip(1)
        .take_while(|line| !line.starts_with("-----END"))
        .collect()
}

fn server_store(pem: &[u8]) -> Owned {
    unsafe {
        let store = Owned(OSSL_ECHSTORE_new(ptr::null_mut(), ptr::null()), free_store);
        assert_eq!(
            OSSL_ECHSTORE_read_pem(store.0, reading(pem).0, FOR_RETRY),
            1
        );
        store
    }
}

struct Root {
    certificate: Vec<u8>,
    key: Vec<u8>,
}

/// Issues the leaf for whatever name the handshake ends up with: the inner name when ECH
/// decrypts, the outer public name when it does not.
extern "C" fn issue_for_name(tls: Handle, _alert: *mut c_int, argument: Handle) -> c_int {
    const OK: c_int = 0;
    const FATAL: c_int = 2;
    let root = unsafe { &*argument.cast::<Root>() };
    let name = unsafe { SSL_get_servername(tls, 0) };
    if name.is_null() {
        return FATAL;
    }
    let name = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    match issue_server(&name, &root.certificate, &root.key) {
        Ok(identity) if install_identity(tls, &identity).is_ok() => OK,
        _ => FATAL,
    }
}

#[derive(Debug)]
struct Seen {
    accepted: bool,
    status: c_int,
    /// The name the leaf certificate was issued for.
    name: Option<String>,
    inner: Option<String>,
    outer: Option<String>,
}

fn serve(listener: TcpListener, pem: Vec<u8>, root: Root) -> thread::JoinHandle<Seen> {
    thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        unsafe {
            let context = TlsStream::context(TLS_server_method()).unwrap();
            let store = server_store(&pem);
            assert_eq!(SSL_CTX_set1_echstore(context.0, store.0), 1);
            const SET_NAME_CALLBACK: c_int = 53;
            const SET_NAME_ARGUMENT: c_int = 54;
            let root = Box::new(root);
            SSL_CTX_callback_ctrl(context.0, SET_NAME_CALLBACK, issue_for_name);
            SSL_CTX_ctrl(
                context.0,
                SET_NAME_ARGUMENT,
                0,
                (&raw const *root).cast_mut().cast(),
            );
            let tls = Owned(SSL_new(context.0), SSL_free);
            assert_eq!(SSL_set_fd(tls.0, socket.as_raw_fd()), 1);
            let accepted = SSL_accept(tls.0) == 1;
            let (mut inner, mut outer) = (ptr::null_mut(), ptr::null_mut());
            let status = SSL_ech_get1_status(tls.0, &mut inner, &mut outer);
            let name = SSL_get_servername(tls.0, 0);
            let name =
                (!name.is_null()).then(|| CStr::from_ptr(name).to_string_lossy().into_owned());
            drop(socket);
            Seen {
                accepted,
                status,
                name,
                inner: taken(inner),
                outer: taken(outer),
            }
        }
    })
}

enum Offer<'a> {
    /// A base64 ECHConfigList, as fetched from DNS.
    Dns(&'a str),
    /// Binary retry configs from a rejected attempt.
    Retry(&'a [u8]),
    Grease,
}

#[derive(Debug)]
struct Outcome {
    connected: bool,
    status: c_int,
    retry: Option<Vec<u8>>,
}

fn connect(address: SocketAddr, host: &str, bundle: &CStr, offer: &Offer) -> Outcome {
    let socket = TcpStream::connect(address).unwrap();
    unsafe {
        let context = TlsStream::context(TLS_client_method()).unwrap();
        configure_origin_trust(&context, Some(bundle), HTTP_1_1).unwrap();
        let tls = Owned(SSL_new(context.0), SSL_free);
        assert_eq!(SSL_set_fd(tls.0, socket.as_raw_fd()), 1);
        configure_origin_name(tls.0, &origin_name(host).unwrap()).unwrap();
        let _store = match offer {
            Offer::Dns(list) => {
                let store = Owned(OSSL_ECHSTORE_new(ptr::null_mut(), ptr::null()), free_store);
                assert_eq!(
                    OSSL_ECHSTORE_read_echconfiglist(store.0, reading(list.as_bytes()).0),
                    1
                );
                assert_eq!(SSL_set1_echstore(tls.0, store.0), 1);
                Some(store)
            }
            Offer::Retry(list) => {
                assert_eq!(
                    SSL_set1_ech_config_list(tls.0, list.as_ptr(), list.len()),
                    1
                );
                None
            }
            Offer::Grease => {
                SSL_set_options(tls.0, OPTION_GREASE);
                None
            }
        };
        let connected = SSL_connect(tls.0) == 1;
        let (mut inner, mut outer) = (ptr::null_mut(), ptr::null_mut());
        let status = SSL_ech_get1_status(tls.0, &mut inner, &mut outer);
        taken(inner);
        taken(outer);
        let (mut list, mut length) = (ptr::null_mut(), 0);
        let retry = (SSL_ech_get1_retry_config(tls.0, &mut list, &mut length) == 1
            && !list.is_null())
        .then(|| {
            let bytes = std::slice::from_raw_parts(list, length).to_vec();
            CRYPTO_free(list.cast(), ptr::null(), 0);
            bytes
        });
        Outcome {
            connected,
            status,
            retry,
        }
    }
}

struct Fixture {
    root: Identity,
    bundle: CString,
    _file: TempFile,
}

struct TempFile(std::path::PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root = generate_root().unwrap();
        let path = std::env::temp_dir().join(format!("ech-{label}-{}.pem", std::process::id()));
        std::fs::write(
            &path,
            crate::https::tests::pem(&root.certificate_der().unwrap()),
        )
        .unwrap();
        let bundle = CString::new(path.to_str().unwrap()).unwrap();
        Self {
            root,
            bundle,
            _file: TempFile(path),
        }
    }

    /// One handshake against a server that holds `server_pem`.
    fn round(&self, server_pem: &[u8], host: &str, offer: &Offer) -> (Seen, Outcome) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let root = Root {
            certificate: self.root.certificate_der().unwrap(),
            key: self.root.key_der().unwrap().0.clone(),
        };
        let server = serve(listener, server_pem.to_vec(), root);
        let outcome = connect(address, host, &self.bundle, offer);
        (server.join().unwrap(), outcome)
    }
}

#[test]
fn ech_under_the_proxy_key_reveals_the_inner_name() {
    let fixture = Fixture::new("accept");
    let pem = generate();
    let list = config_list(&pem);
    let (seen, outcome) = fixture.round(&pem, "inner.example", &Offer::Dns(&list));
    assert!(outcome.connected, "{outcome:?} {seen:?}");
    assert_eq!(outcome.status, SUCCESS);
    assert!(seen.accepted);
    assert_eq!(seen.status, SUCCESS);
    assert_eq!(seen.inner.as_deref(), Some("inner.example"));
    assert_eq!(seen.outer.as_deref(), Some("public.example"));
    assert_eq!(seen.name.as_deref(), Some("inner.example"));
}

#[test]
fn stale_key_gets_retry_configs_and_reconnects_with_ech() {
    let fixture = Fixture::new("retry");
    let proxy = generate();
    // The client cached the real site's key, which the proxy cannot decrypt.
    let cached = config_list(&generate());
    let (seen, first) = fixture.round(&proxy, "inner.example", &Offer::Dns(&cached));
    assert!(!first.connected, "{first:?} {seen:?}");
    assert_eq!(first.status, FAILED_WITH_RETRY, "{first:?} {seen:?}");
    // The server cannot tell a stale key from GREASE; only the outer name differs.
    assert_eq!(seen.status, GREASE, "{seen:?}");
    assert_eq!(seen.name.as_deref(), Some("public.example"));
    let retry = first.retry.expect("retry configs");
    let (seen, second) = fixture.round(&proxy, "inner.example", &Offer::Retry(&retry));
    assert!(second.connected, "{second:?} {seen:?}");
    assert_eq!(second.status, SUCCESS);
    assert_eq!(seen.inner.as_deref(), Some("inner.example"));
}

#[test]
fn grease_is_inspected_under_its_real_name() {
    let fixture = Fixture::new("grease");
    let (seen, outcome) = fixture.round(&generate(), "inner.example", &Offer::Grease);
    assert!(outcome.connected, "{outcome:?} {seen:?}");
    assert_eq!(outcome.status, GREASE_ANSWERED);
    assert!(seen.accepted);
    assert_eq!(seen.status, GREASE);
    assert_eq!(seen.name.as_deref(), Some("inner.example"), "{seen:?}");
}
