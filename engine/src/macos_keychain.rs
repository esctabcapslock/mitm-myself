//! Device-local Keychain access for the vault service.
use crate::vault::{vault_open, Vault};
use std::{
    ffi::{c_char, c_void, CStr, CString},
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, PermissionsExt},
    },
    path::Path,
    ptr,
    sync::atomic::{compiler_fence, Ordering},
};

type Ref = *const c_void;
#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFBooleanTrue: Ref;
    static kCFBooleanFalse: Ref;
    static kCFTypeDictionaryKeyCallBacks: u8;
    static kCFTypeDictionaryValueCallBacks: u8;
    fn CFDictionaryCreateMutable(allocator: Ref, capacity: isize, keys: Ref, values: Ref) -> Ref;
    fn CFDictionarySetValue(dict: Ref, key: Ref, value: Ref);
    fn CFStringCreateWithCString(allocator: Ref, text: *const c_char, encoding: u32) -> Ref;
    fn CFDataCreate(allocator: Ref, bytes: *const u8, length: isize) -> Ref;
    fn CFDataGetLength(data: Ref) -> isize;
    fn CFDataGetBytePtr(data: Ref) -> *const u8;
    fn CFRelease(value: Ref);
}
#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecClass: Ref;
    static kSecClassGenericPassword: Ref;
    static kSecAttrService: Ref;
    static kSecAttrAccount: Ref;
    static kSecAttrAccessible: Ref;
    static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: Ref;
    static kSecAttrSynchronizable: Ref;
    static kSecUseDataProtectionKeychain: Ref;
    static kSecValueData: Ref;
    static kSecReturnData: Ref;
    fn SecItemCopyMatching(query: Ref, result: *mut Ref) -> i32;
    fn SecItemAdd(query: Ref, result: *mut Ref) -> i32;
    fn SecRandomCopyBytes(random: Ref, length: usize, output: *mut u8) -> i32;
}

struct Owned(Ref);
impl Owned {
    fn new(value: Ref) -> Option<Self> {
        if value.is_null() {
            None
        } else {
            Some(Self(value))
        }
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) }
        }
    }
}
struct Key([u8; 32]);
impl Drop for Key {
    fn drop(&mut self) {
        for b in &mut self.0 {
            unsafe { ptr::write_volatile(b, 0) }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

unsafe fn query(service: &CStr) -> Option<Owned> {
    let dict = Owned::new(CFDictionaryCreateMutable(
        ptr::null(),
        0,
        ptr::addr_of!(kCFTypeDictionaryKeyCallBacks).cast(),
        ptr::addr_of!(kCFTypeDictionaryValueCallBacks).cast(),
    ))?;
    let text = |s: &CStr| {
        Owned::new(CFStringCreateWithCString(
            ptr::null(),
            s.as_ptr(),
            0x08000100,
        ))
    };
    let service = text(service)?;
    let account = text(c"database-key-v1")?;
    for (key, value) in [
        (kSecClass, kSecClassGenericPassword),
        (kSecAttrService, service.0),
        (kSecAttrAccount, account.0),
        (kSecUseDataProtectionKeychain, kCFBooleanTrue),
        (kSecAttrSynchronizable, kCFBooleanFalse),
    ] {
        CFDictionarySetValue(dict.0, key, value);
    }
    Some(dict)
}

unsafe fn load_key(service: &CStr, allow_create: bool) -> Option<Key> {
    let lookup = query(service)?;
    CFDictionarySetValue(lookup.0, kSecReturnData, kCFBooleanTrue);
    let mut result = ptr::null();
    let status = SecItemCopyMatching(lookup.0, &mut result);
    let mut key = Key([0; 32]);
    match status {
        0 => {
            let data = Owned::new(result)?;
            if CFDataGetLength(data.0) != 32 {
                return None;
            }
            ptr::copy_nonoverlapping(CFDataGetBytePtr(data.0), key.0.as_mut_ptr(), 32);
            Some(key)
        }
        -25300 if allow_create => {
            if SecRandomCopyBytes(ptr::null(), 32, key.0.as_mut_ptr()) != 0 {
                return None;
            }
            let add = query(service)?;
            let data = Owned::new(CFDataCreate(ptr::null(), key.0.as_ptr(), 32))?;
            CFDictionarySetValue(add.0, kSecValueData, data.0);
            CFDictionarySetValue(
                add.0,
                kSecAttrAccessible,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            );
            match SecItemAdd(add.0, ptr::null_mut()) {
                0 => Some(key),
                -25299 => load_key(service, false),
                _ => None,
            }
        }
        _ => None,
    }
}

#[no_mangle]
pub unsafe extern "C" fn macos_vault_open(
    base: *const c_char,
    service: *const c_char,
) -> *mut Vault {
    let open = || {
        if base.is_null() || service.is_null() {
            return None;
        }
        let service = CStr::from_ptr(service);
        let id = service.to_str().ok()?;
        if id.is_empty() || id == "." || id == ".." || id.contains('/') {
            return None;
        }
        let dir = Path::new(std::ffi::OsStr::from_bytes(CStr::from_ptr(base).to_bytes())).join(id);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .ok()?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).ok()?;
        let file = dir.join("vault.db");
        let key = load_key(service, !file.try_exists().ok()?)?;
        let path = CString::new(file.as_os_str().as_bytes()).ok()?;
        Some(vault_open(path.as_ptr(), key.0.as_ptr()))
    };
    open().unwrap_or(ptr::null_mut())
}
