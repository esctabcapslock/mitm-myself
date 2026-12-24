//! Tracker domains, inspection patterns, and body replacements.
use crate::{
    lists::valid_host,
    request::{MAX_BODY, MAX_INSPECTED},
};
use regex::{Regex, RegexBuilder};
use std::collections::HashSet;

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

    /// A copy of the request rules, without the tracker domains.
    pub(crate) fn request_rules(&self) -> Self {
        Self {
            patterns: self.patterns.clone(),
            replacements: self.replacements.clone(),
            ..Self::default()
        }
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
                if next.len() > MAX_BODY {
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
        if bytes.len() > MAX_INSPECTED {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        Some(self.patterns.iter().filter(|r| r.is_match(text)).count() as u32)
    }
}
