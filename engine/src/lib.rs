//! Portable domain classification and inspection of a bounded HTTP request.
use regex::{Regex, RegexBuilder};
use std::{
    collections::HashSet,
    ffi::{c_char, CStr},
    slice,
};

/// A replacement would make the request body exceed 64 KiB.
#[derive(Debug)]
pub struct TooLarge;

#[derive(Default)]
pub struct Engine {
    include: HashSet<String>,
    exclude: HashSet<String>,
    patterns: Vec<Regex>,
    replacements: Vec<(Regex, String)>,
}

fn valid_host(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Normalizes a user blocklist: one domain or IP address per line, `#` comments, at most 1,024 entries.
/// Returns `None` if any line is neither a DNS name with a dot nor an IP address.
pub fn normalize_blocklist(source: &str) -> Option<String> {
    if source.len() > 65_536 {
        return None;
    }
    let mut names = std::collections::BTreeSet::new();
    for line in source.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(address) = line.parse::<std::net::IpAddr>() {
            names.insert(address.to_string());
            continue;
        }
        let name = line.trim_end_matches('.').to_ascii_lowercase();
        // Digits and dots that are not a valid address are a typo, not a domain.
        let numeric = name.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        if !name.contains('.') || !valid_host(&name) || numeric {
            return None;
        }
        names.insert(name);
    }
    (names.len() <= 1024).then(|| names.into_iter().collect::<Vec<_>>().join("\n"))
}

/// Whether `host` or a parent domain is listed in a normalized blocklist, as the helper
/// matches it.
pub(crate) fn blocklist_matches(list: &str, host: &str) -> bool {
    let host = host.trim_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || list.is_empty() {
        return false;
    }
    (0..=labels.len() - 2).any(|start| {
        let suffix = labels[start..].join(".");
        list.lines().any(|line| line == suffix)
    })
}

/// Normalizes the apps whose HTTPS traffic may be inspected: one signing identifier per line,
/// at most 64 entries. Returns `None` if any line is not a plain identifier.
pub fn normalize_apps(source: &str) -> Option<String> {
    if source.len() > 65_536 {
        return None;
    }
    let mut apps = std::collections::BTreeSet::new();
    for line in source.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() > 255
            || !line
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return None;
        }
        apps.insert(line.to_owned());
    }
    (apps.len() <= 64).then(|| apps.into_iter().collect::<Vec<_>>().join("\n"))
}

impl Engine {
    /// Accept bare hosts and unconditional Adblock DNS suffixes with exceptions.
    pub fn load_domains(&mut self, source: &str) -> bool {
        if source.len() > 2_097_152 {
            return false;
        }
        let (mut include, mut exclude) = (HashSet::new(), HashSet::new());
        for line in source.lines().map(str::trim) {
            let (target, rule) = match line.strip_prefix("@@||").and_then(|s| s.strip_suffix('^')) {
                Some(host) => (&mut exclude, host),
                None => (
                    &mut include,
                    line.strip_prefix("||")
                        .and_then(|s| s.strip_suffix('^'))
                        .unwrap_or(line),
                ),
            };
            if valid_host(rule) && rule.contains('.') {
                target.insert(rule.to_ascii_lowercase());
            }
            if include.len() + exclude.len() > 60000 {
                return false;
            }
        }
        if include.is_empty() {
            return false;
        }
        self.include = include;
        self.exclude = exclude;
        true
    }

    pub fn listed(&self, host: &str) -> bool {
        let name = host.trim_end_matches('.').to_ascii_lowercase();
        if !valid_host(&name) {
            return false;
        }
        let mut suffix = name.as_str();
        let mut found = false;
        loop {
            if self.exclude.contains(suffix) {
                return false;
            }
            found |= self.include.contains(suffix);
            match suffix.split_once('.') {
                Some((_, tail)) => suffix = tail,
                None => return found,
            }
        }
    }

    /// Whether any rule could change or flag a request.
    pub fn has_rules(&self) -> bool {
        !self.patterns.is_empty() || !self.replacements.is_empty()
    }

    pub fn set_rules(&mut self, source: &str) -> bool {
        if source.len() > 8192 {
            return false;
        }
        let mut next = Vec::new();
        for p in source.lines().filter(|p| !p.is_empty()) {
            if next.len() == 32 || p.len() > 512 {
                return false;
            }
            let Ok(r) = RegexBuilder::new(p)
                .size_limit(128 * 1024)
                .dfa_size_limit(64 * 1024)
                .build()
            else {
                return false;
            };
            if r.is_match("") {
                return false;
            }
            next.push(r);
        }
        self.patterns = next;
        true
    }

    /// Loads `pattern => replacement` lines. Replacements are literal text.
    pub fn set_replacements(&mut self, source: &str) -> bool {
        if source.len() > 8192 {
            return false;
        }
        let mut next = Vec::new();
        for line in source.lines().filter(|line| !line.is_empty()) {
            let Some((pattern, replacement)) = line.split_once(" => ") else {
                return false;
            };
            if next.len() == 32 || pattern.len() > 512 || replacement.len() > 1024 {
                return false;
            }
            let Ok(regex) = RegexBuilder::new(pattern)
                .size_limit(128 * 1024)
                .dfa_size_limit(64 * 1024)
                .build()
            else {
                return false;
            };
            if regex.is_match("") {
                return false;
            }
            next.push((regex, replacement.to_owned()));
        }
        self.replacements = next;
        true
    }

    /// Applies the replacements to a UTF-8 body. `Ok(None)` means nothing changed or the body is
    /// not text.
    pub fn replace(&self, body: &[u8]) -> Result<Option<Vec<u8>>, TooLarge> {
        let Ok(text) = std::str::from_utf8(body) else {
            return Ok(None);
        };
        let mut current = std::borrow::Cow::Borrowed(text);
        for (regex, replacement) in &self.replacements {
            if let std::borrow::Cow::Owned(next) =
                regex.replace_all(&current, regex::NoExpand(replacement))
            {
                if next.len() > https::MAX_BODY {
                    return Err(TooLarge);
                }
                current = std::borrow::Cow::Owned(next);
            }
        }
        Ok(match current {
            std::borrow::Cow::Owned(next) => Some(next.into_bytes()),
            std::borrow::Cow::Borrowed(_) => None,
        })
    }

    pub fn hits(&self, bytes: &[u8]) -> Option<u32> {
        if bytes.len() > https::MAX_INSPECTED {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        Some(self.patterns.iter().filter(|r| r.is_match(text)).count() as u32)
    }
}

// C callers serialize access and supply valid pointers for the duration of a call.
#[no_mangle]
pub extern "C" fn engine_new() -> *mut Engine {
    Box::into_raw(Box::default())
}
/// # Safety
/// Pass null or a live handle from `engine_new` exactly once, with no active users.
#[no_mangle]
pub unsafe extern "C" fn engine_free(p: *mut Engine) {
    if !p.is_null() {
        drop(Box::from_raw(p));
    }
}
/// # Safety
/// Provide exclusive engine access and a buffer readable for `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn engine_config(
    p: &mut Engine,
    b: *const u8,
    n: usize,
    domains: bool,
) -> bool {
    if n == 0 {
        return !domains && p.set_rules("");
    }
    if b.is_null() || n > 2097152 {
        return false;
    }
    let Ok(s) = std::str::from_utf8(slice::from_raw_parts(b, n)) else {
        return false;
    };
    if domains {
        p.load_domains(s)
    } else {
        p.set_rules(s)
    }
}
/// # Safety
/// Keep the engine readable and the host null or a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn engine_listed(p: &Engine, host: *const c_char) -> bool {
    !host.is_null() && CStr::from_ptr(host).to_str().is_ok_and(|s| p.listed(s))
}
/// # Safety
/// Keep the engine readable and provide a buffer readable for `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn engine_hits(p: &Engine, b: *const u8, n: usize) -> i32 {
    if n == 0 {
        return 0;
    }
    if b.is_null() || n > 65536 {
        return -1;
    }
    p.hits(slice::from_raw_parts(b, n)).map_or(-1, |v| v as i32)
}
pub mod certificate;
mod http2;
pub mod http3;
pub mod https;
mod https_record;

pub mod netstack;
pub mod preview;
mod request;
pub mod tls;
mod vault;

#[cfg(target_os = "macos")]
mod macos_keychain;
mod passphrase;
