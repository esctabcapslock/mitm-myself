//! Host names and the user-edited lists of domains and apps.

pub(crate) fn valid_host(s: &str) -> bool {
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
