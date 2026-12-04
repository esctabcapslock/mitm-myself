//! Reads existing device-local Vault keys for migration.
use std::{
    ffi::{c_char, c_void, CStr},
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
    static kSecAttrSynchronizable: Ref;
    static kSecUseDataProtectionKeychain: Ref;
    static kSecReturnData: Ref;
    fn SecItemCopyMatching(query: Ref, result: *mut Ref) -> i32;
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

unsafe fn load_key(service: &CStr) -> Option<Key> {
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
        _ => None,
    }
}

#[no_mangle]
pub unsafe extern "C" fn macos_vault_legacy_key(service: *const c_char, output: *mut u8) -> bool {
    if service.is_null() || output.is_null() {
        return false;
    }
    let Some(key) = load_key(CStr::from_ptr(service)) else {
        return false;
    };
    ptr::copy_nonoverlapping(key.0.as_ptr(), output, key.0.len());
    true
}
