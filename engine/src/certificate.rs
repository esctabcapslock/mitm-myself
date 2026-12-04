use std::{
    ffi::{c_char, c_int, c_long, c_void, CStr, CString},
    ptr,
};

type Handle = *mut c_void;

#[link(name = "crypto")]
extern "C" {
    fn EVP_PKEY_Q_keygen(
        ctx: Handle,
        properties: *const c_char,
        kind: *const c_char,
        ...
    ) -> Handle;
    fn EVP_PKEY_free(key: Handle);
    fn EVP_sha256() -> Handle;
    fn X509_new() -> Handle;
    fn d2i_X509(target: *mut Handle, input: *mut *const u8, length: c_long) -> Handle;
    fn d2i_AutoPrivateKey(target: *mut Handle, input: *mut *const u8, length: c_long) -> Handle;
    fn X509_check_ca(cert: Handle) -> c_int;
    fn X509_check_private_key(cert: Handle, key: Handle) -> c_int;
    fn X509_cmp_current_time(time: Handle) -> c_int;
    fn ASN1_TIME_compare(left: Handle, right: Handle) -> c_int;
    fn X509_set1_notAfter(cert: Handle, time: Handle) -> c_int;
    fn X509_free(cert: Handle);
    fn X509_set_version(cert: Handle, version: c_long) -> c_int;
    fn X509_get_serialNumber(cert: Handle) -> Handle;
    fn ASN1_INTEGER_set_uint64(serial: Handle, value: u64) -> c_int;
    fn RAND_bytes(output: *mut u8, length: c_int) -> c_int;
    fn X509_getm_notBefore(cert: Handle) -> Handle;
    fn X509_getm_notAfter(cert: Handle) -> Handle;
    fn X509_gmtime_adj(time: Handle, offset: c_long) -> Handle;
    fn X509_get_subject_name(cert: Handle) -> Handle;
    fn X509_NAME_add_entry_by_txt(
        name: Handle,
        field: *const c_char,
        kind: c_int,
        text: *const u8,
        length: c_int,
        location: c_int,
        set: c_int,
    ) -> c_int;
    fn X509_set_issuer_name(cert: Handle, name: Handle) -> c_int;
    fn X509_set_pubkey(cert: Handle, key: Handle) -> c_int;
    fn OBJ_txt2nid(name: *const c_char) -> c_int;
    fn X509V3_EXT_conf_nid(conf: Handle, ctx: Handle, nid: c_int, value: *const c_char) -> Handle;
    fn X509_add_ext(cert: Handle, extension: Handle, location: c_int) -> c_int;
    fn X509_EXTENSION_free(extension: Handle);
    fn X509_sign(cert: Handle, key: Handle, digest: Handle) -> c_int;
    fn i2d_X509(cert: Handle, output: *mut *mut u8) -> c_int;
    fn i2d_PrivateKey(key: Handle, output: *mut *mut u8) -> c_int;
    fn OPENSSL_cleanse(output: Handle, length: usize);
}

struct Owned(Handle, unsafe extern "C" fn(Handle));

impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { self.1(self.0) }
    }
}

pub(crate) struct PrivateBytes(pub(crate) Vec<u8>);

impl Drop for PrivateBytes {
    fn drop(&mut self) {
        unsafe { OPENSSL_cleanse(self.0.as_mut_ptr().cast(), self.0.len()) }
    }
}

fn encode(
    object: Handle,
    writer: unsafe extern "C" fn(Handle, *mut *mut u8) -> c_int,
) -> Result<PrivateBytes, CertificateError> {
    let length = unsafe { writer(object, ptr::null_mut()) };
    if length <= 0 {
        return Err(CertificateError);
    }
    let mut bytes = PrivateBytes(vec![0; length as usize]);
    let mut output = bytes.0.as_mut_ptr();
    if unsafe { writer(object, &mut output) } != length {
        return Err(CertificateError);
    }
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0xF)]));
    }
    output
}

#[derive(Debug)]
pub struct CertificateError;

pub struct Identity {
    pub certificate: String,
    pub key: String,
}

impl Identity {
    pub(crate) fn certificate_der(&self) -> Result<Vec<u8>, CertificateError> {
        decode_hex(&self.certificate)
    }

    pub(crate) fn key_der(&self) -> Result<PrivateBytes, CertificateError> {
        let mut key = PrivateBytes(Vec::with_capacity(self.key.len() / 2));
        decode_hex_into(&self.key, &mut key.0)?;
        Ok(key)
    }
}

fn decode_hex(input: &str) -> Result<Vec<u8>, CertificateError> {
    let mut bytes = Vec::with_capacity(input.len() / 2);
    decode_hex_into(input, &mut bytes)?;
    Ok(bytes)
}

fn decode_hex_into(input: &str, bytes: &mut Vec<u8>) -> Result<(), CertificateError> {
    if !input.len().is_multiple_of(2) || !input.is_ascii() {
        return Err(CertificateError);
    }
    for offset in (0..input.len()).step_by(2) {
        bytes.push(
            u8::from_str_radix(&input[offset..offset + 2], 16).map_err(|_| CertificateError)?,
        );
    }
    Ok(())
}

impl Drop for Identity {
    fn drop(&mut self) {
        unsafe { OPENSSL_cleanse(self.key.as_mut_ptr().cast(), self.key.len()) }
    }
}

pub fn generate_root() -> Result<Identity, CertificateError> {
    generate(c"mitm-myself Local CA", None, None)
}

/// Issues a short-lived server identity for a single DNS name.
pub fn issue_server(
    host: &str,
    root_certificate: &[u8],
    root_key: &[u8],
) -> Result<Identity, CertificateError> {
    if !crate::valid_host(host) || host.parse::<std::net::IpAddr>().is_ok() {
        return Err(CertificateError);
    }
    let san = CString::new(format!("DNS:{host}")).map_err(|_| CertificateError)?;
    let mut certificate_bytes = root_certificate.as_ptr();
    let mut key_bytes = root_key.as_ptr();
    unsafe {
        let root = Owned(
            d2i_X509(
                ptr::null_mut(),
                &mut certificate_bytes,
                root_certificate
                    .len()
                    .try_into()
                    .map_err(|_| CertificateError)?,
            ),
            X509_free,
        );
        let key = Owned(
            d2i_AutoPrivateKey(
                ptr::null_mut(),
                &mut key_bytes,
                root_key.len().try_into().map_err(|_| CertificateError)?,
            ),
            EVP_PKEY_free,
        );
        if root.0.is_null()
            || key.0.is_null()
            || certificate_bytes
                != root_certificate
                    .as_ptr()
                    .wrapping_add(root_certificate.len())
            || key_bytes != root_key.as_ptr().wrapping_add(root_key.len())
            || X509_check_ca(root.0) != 1
            || X509_check_private_key(root.0, key.0) != 1
            || X509_cmp_current_time(X509_getm_notBefore(root.0)) != -1
            || X509_cmp_current_time(X509_getm_notAfter(root.0)) != 1
        {
            return Err(CertificateError);
        }
        generate(c"mitm-myself TLS", Some((&root, &key)), Some(&san))
    }
}

fn generate(
    name: &CStr,
    issuer: Option<(&Owned, &Owned)>,
    san: Option<&CStr>,
) -> Result<Identity, CertificateError> {
    const MBSTRING_ASC: c_int = 0x1001;
    unsafe {
        let key = Owned(
            EVP_PKEY_Q_keygen(
                ptr::null_mut(),
                ptr::null(),
                c"EC".as_ptr(),
                c"prime256v1".as_ptr(),
            ),
            EVP_PKEY_free,
        );
        let cert = Owned(X509_new(), X509_free);
        if key.0.is_null() || cert.0.is_null() {
            return Err(CertificateError);
        }
        let subject = X509_get_subject_name(cert.0);
        let (issuer_name, signing_key, validity) = issuer
            .map_or((subject, key.0, 365 * 24 * 3600), |(root, root_key)| {
                (X509_get_subject_name(root.0), root_key.0, 24 * 3600)
            });
        let mut serial = [0; 8];
        if RAND_bytes(serial.as_mut_ptr(), 8) != 1
            || X509_set_version(cert.0, 2) != 1
            || ASN1_INTEGER_set_uint64(
                X509_get_serialNumber(cert.0),
                u64::from_be_bytes(serial) | 1,
            ) != 1
            || X509_gmtime_adj(X509_getm_notBefore(cert.0), -300).is_null()
            || X509_gmtime_adj(X509_getm_notAfter(cert.0), validity).is_null()
            || subject.is_null()
            || X509_NAME_add_entry_by_txt(
                subject,
                c"CN".as_ptr(),
                MBSTRING_ASC,
                name.as_ptr().cast(),
                -1,
                -1,
                0,
            ) != 1
            || X509_set_issuer_name(cert.0, issuer_name) != 1
            || X509_set_pubkey(cert.0, key.0) != 1
        {
            return Err(CertificateError);
        }
        if let Some((root, _)) = issuer {
            let root_end = X509_getm_notAfter(root.0);
            if ASN1_TIME_compare(X509_getm_notAfter(cert.0), root_end) > 0
                && X509_set1_notAfter(cert.0, root_end) != 1
            {
                return Err(CertificateError);
            }
        }
        let root_extensions = [
            (c"basicConstraints", c"critical,CA:TRUE,pathlen:0"),
            (c"keyUsage", c"critical,keyCertSign,cRLSign"),
        ];
        let server_extensions;
        let extensions: &[_] = if let Some(san) = san {
            server_extensions = [
                (c"basicConstraints", c"critical,CA:FALSE"),
                (c"keyUsage", c"critical,digitalSignature"),
                (c"extendedKeyUsage", c"serverAuth"),
                (c"subjectAltName", san),
            ];
            &server_extensions
        } else {
            &root_extensions
        };
        for (name, value) in extensions {
            let nid = OBJ_txt2nid(name.as_ptr());
            let extension = Owned(
                X509V3_EXT_conf_nid(ptr::null_mut(), ptr::null_mut(), nid, value.as_ptr()),
                X509_EXTENSION_free,
            );
            if extension.0.is_null() || X509_add_ext(cert.0, extension.0, -1) != 1 {
                return Err(CertificateError);
            }
        }
        if X509_sign(cert.0, signing_key, EVP_sha256()) <= 0 {
            return Err(CertificateError);
        }
        Ok(Identity {
            certificate: hex(&encode(cert.0, i2d_X509)?.0),
            key: hex(&encode(key.0, i2d_PrivateKey)?.0),
        })
    }
}
