//! ECH configs published in DNS HTTPS records (RFC 9460), for the connection to the server.
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

/// SvcParamKey for the ECHConfigList (RFC 9849).
const ECH_KEY: u16 = 5;
/// Bounds on how long an answer is reused, whatever its TTL.
const MIN_CACHE: Duration = Duration::from_secs(30);
const MAX_CACHE: Duration = Duration::from_secs(600);
/// Servers without a record are asked again after this long.
const NEGATIVE_CACHE: Duration = Duration::from_secs(300);
const MAX_ENTRIES: usize = 1024;

type Cache = HashMap<(String, u16), (Instant, Option<Vec<u8>>)>;

static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

/// The ECHConfigList the server publishes, if any. Answers are cached for their TTL.
pub fn ech_config(host: &str, port: u16) -> Option<Vec<u8>> {
    let key = (host.to_ascii_lowercase(), port);
    let now = Instant::now();
    if let Some((expiry, config)) = CACHE
        .lock()
        .ok()
        .and_then(|cache| cache.as_ref()?.get(&key).cloned())
    {
        if expiry > now {
            return config;
        }
    }
    let (config, ttl) = match lookup(&key.0, port) {
        Some((config, ttl)) => {
            let ttl = Duration::from_secs(ttl.into()).clamp(MIN_CACHE, MAX_CACHE);
            let ttl = if config_present(&config) {
                ttl
            } else {
                NEGATIVE_CACHE
            };
            (config, ttl)
        }
        None => (None, MIN_CACHE),
    };
    if let Ok(mut cache) = CACHE.lock() {
        let cache = cache.get_or_insert_with(HashMap::new);
        if cache.len() >= MAX_ENTRIES {
            cache.retain(|_, (expiry, _)| *expiry > now);
            if cache.len() >= MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (now + ttl, config.clone()));
    }
    config
}

fn config_present(config: &Option<Vec<u8>>) -> bool {
    config.as_ref().is_some_and(|config| !config.is_empty())
}

/// Queries the name for `port` and follows one alias. Returns the config and the shortest TTL,
/// or `None` when the lookup itself failed.
fn lookup(host: &str, port: u16) -> Option<(Option<Vec<u8>>, u32)> {
    let name = if port == 443 {
        host.to_owned()
    } else {
        format!("_{port}._https.{host}")
    };
    let records = query(&name)?;
    let ttl = records.iter().map(|(_, ttl)| *ttl).min().unwrap_or(0);
    let parsed: Vec<Record> = records
        .iter()
        .filter_map(|(rdata, _)| Record::parse(rdata))
        .collect();
    if let Some(alias) = parsed.iter().find(|record| record.priority == 0) {
        if alias.target.is_empty() {
            return Some((None, ttl));
        }
        let records = query(&alias.target)?;
        let ttl = records
            .iter()
            .map(|(_, ttl)| *ttl)
            .min()
            .unwrap_or(0)
            .min(ttl);
        let parsed: Vec<Record> = records
            .iter()
            .filter_map(|(rdata, _)| Record::parse(rdata))
            .collect();
        return Some((choose(&parsed), ttl));
    }
    Some((choose(&parsed), ttl))
}

/// The config of the most preferred service record that has one.
fn choose(records: &[Record]) -> Option<Vec<u8>> {
    records
        .iter()
        .filter(|record| record.priority > 0)
        .filter(|record| record.ech.is_some())
        .min_by_key(|record| record.priority)
        .and_then(|record| record.ech.clone())
}

#[derive(Debug, PartialEq, Eq)]
struct Record {
    priority: u16,
    /// Dotted name without the final dot; empty for the root, which means the owner name.
    target: String,
    ech: Option<Vec<u8>>,
}

impl Record {
    fn parse(rdata: &[u8]) -> Option<Self> {
        let priority = u16::from_be_bytes(rdata.get(..2)?.try_into().ok()?);
        let mut at = 2;
        let mut labels = Vec::new();
        loop {
            let length = usize::from(*rdata.get(at)?);
            at += 1;
            if length == 0 {
                break;
            }
            // Compression is not allowed in this field.
            if length > 63 {
                return None;
            }
            labels.push(String::from_utf8_lossy(rdata.get(at..at + length)?).into_owned());
            at += length;
        }
        let mut ech = None;
        while at < rdata.len() {
            let key = u16::from_be_bytes(rdata.get(at..at + 2)?.try_into().ok()?);
            let length = usize::from(u16::from_be_bytes(
                rdata.get(at + 2..at + 4)?.try_into().ok()?,
            ));
            let value = rdata.get(at + 4..at + 4 + length)?;
            if key == ECH_KEY {
                ech = Some(value.to_vec());
            }
            at += 4 + length;
        }
        Some(Self {
            priority,
            target: labels.join("."),
            ech,
        })
    }
}

/// HTTPS records for `name` with their TTLs, from the system resolver, so encrypted DNS and
/// other settings apply. `None` when the lookup failed; empty when the name has none.
#[cfg(target_os = "macos")]
fn query(name: &str) -> Option<Vec<(Vec<u8>, u32)>> {
    use std::ffi::{c_char, c_int, c_void, CString};
    type ServiceRef = *mut c_void;
    type Reply = unsafe extern "C" fn(
        ServiceRef,
        u32,
        u32,
        i32,
        *const c_char,
        u16,
        u16,
        u16,
        *const c_void,
        u32,
        *mut c_void,
    );
    extern "C" {
        fn DNSServiceQueryRecord(
            service: *mut ServiceRef,
            flags: u32,
            interface: u32,
            name: *const c_char,
            kind: u16,
            class: u16,
            reply: Reply,
            context: *mut c_void,
        ) -> i32;
        fn DNSServiceRefSockFD(service: ServiceRef) -> c_int;
        fn DNSServiceProcessResult(service: ServiceRef) -> i32;
        fn DNSServiceRefDeallocate(service: ServiceRef);
    }
    const MORE_COMING: u32 = 0x1;
    const ADD: u32 = 0x2;
    /// Delivers negative answers instead of waiting for a positive one.
    const RETURN_INTERMEDIATES: u32 = 0x1000;
    const NO_SUCH_RECORD: i32 = -65554;
    const HTTPS: u16 = 65;
    const INTERNET: u16 = 1;
    const TIMEOUT: Duration = Duration::from_millis(1500);
    /// How long to wait for the record itself once its CNAMEs have arrived.
    const ALIAS_TIMEOUT: Duration = Duration::from_millis(300);

    #[derive(Default)]
    struct Answers {
        records: Vec<(Vec<u8>, u32)>,
        done: bool,
        failed: bool,
        /// A CNAME on the way to the record arrived.
        aliased: bool,
    }

    unsafe extern "C" fn reply(
        _: ServiceRef,
        flags: u32,
        _: u32,
        error: i32,
        _: *const c_char,
        kind: u16,
        _: u16,
        length: u16,
        data: *const c_void,
        ttl: u32,
        context: *mut c_void,
    ) {
        let answers = &mut *context.cast::<Answers>();
        if error == NO_SUCH_RECORD {
            answers.done = true;
            return;
        }
        if error != 0 {
            answers.failed = true;
            answers.done = true;
            return;
        }
        if kind != HTTPS {
            // Intermediate CNAMEs are delivered too; the record they lead to comes later.
            answers.aliased = true;
            return;
        }
        if flags & ADD != 0 && !data.is_null() {
            let rdata = std::slice::from_raw_parts(data.cast::<u8>(), usize::from(length));
            answers.records.push((rdata.to_vec(), ttl));
        }
        if flags & MORE_COMING == 0 {
            answers.done = true;
        }
    }

    struct Service(ServiceRef);
    impl Drop for Service {
        fn drop(&mut self) {
            unsafe { DNSServiceRefDeallocate(self.0) };
        }
    }

    let name = CString::new(name).ok()?;
    let mut answers = Answers::default();
    // The reply callback writes through this pointer, so reads go through it too.
    let answers: *mut Answers = &raw mut answers;
    let mut service = std::ptr::null_mut();
    let status = unsafe {
        DNSServiceQueryRecord(
            &mut service,
            RETURN_INTERMEDIATES,
            0,
            name.as_ptr(),
            HTTPS,
            INTERNET,
            reply,
            answers.cast(),
        )
    };
    if status != 0 || service.is_null() {
        return None;
    }
    let service = Service(service);
    let mut deadline = Instant::now() + TIMEOUT;
    let mut aliased = false;
    let fd = unsafe { DNSServiceRefSockFD(service.0) };
    // The callback sets `done`; the loop reads it after each processed result.
    loop {
        if unsafe { (*answers).done } {
            break;
        }
        if unsafe { (*answers).aliased } && !aliased {
            aliased = true;
            deadline = deadline.min(Instant::now() + ALIAS_TIMEOUT);
        }
        let left = deadline.checked_duration_since(Instant::now())?;
        let mut poller = libc_poll::Poll {
            fd,
            events: libc_poll::IN,
            revents: 0,
        };
        let millis = c_int::try_from(left.as_millis()).unwrap_or(c_int::MAX);
        if unsafe { libc_poll::poll(&mut poller, 1, millis) } != 1 {
            return None;
        }
        if unsafe { DNSServiceProcessResult(service.0) } != 0 {
            return None;
        }
    }
    let answers = unsafe { &mut *answers };
    (!answers.failed).then(|| std::mem::take(&mut answers.records))
}

#[cfg(target_os = "macos")]
mod libc_poll {
    #[repr(C)]
    pub struct Poll {
        pub fd: std::ffi::c_int,
        pub events: i16,
        pub revents: i16,
    }
    pub const IN: i16 = 0x1;
    extern "C" {
        pub fn poll(fds: *mut Poll, count: u32, timeout: std::ffi::c_int) -> std::ffi::c_int;
    }
}

#[cfg(not(target_os = "macos"))]
fn query(_: &str) -> Option<Vec<(Vec<u8>, u32)>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rdata(priority: u16, target: &[&str], params: &[(u16, &[u8])]) -> Vec<u8> {
        let mut data = priority.to_be_bytes().to_vec();
        for label in target {
            data.push(u8::try_from(label.len()).unwrap());
            data.extend_from_slice(label.as_bytes());
        }
        data.push(0);
        for (key, value) in params {
            data.extend_from_slice(&key.to_be_bytes());
            data.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
            data.extend_from_slice(value);
        }
        data
    }

    #[test]
    fn service_records_yield_their_ech_config() {
        // alpn=h2, then ech.
        let data = rdata(1, &[], &[(1, b"\x02h2"), (ECH_KEY, b"\x00\x04abcd")]);
        let record = Record::parse(&data).unwrap();
        assert_eq!(record.priority, 1);
        assert_eq!(record.target, "");
        assert_eq!(record.ech.as_deref(), Some(&b"\x00\x04abcd"[..]));
    }

    #[test]
    fn aliases_and_malformed_records_are_understood() {
        let alias = Record::parse(&rdata(0, &["cdn", "example", "net"], &[])).unwrap();
        assert_eq!(alias.priority, 0);
        assert_eq!(alias.target, "cdn.example.net");
        assert!(alias.ech.is_none());
        // A parameter longer than the record.
        let mut truncated = rdata(1, &[], &[(ECH_KEY, b"abcd")]);
        truncated.truncate(truncated.len() - 1);
        assert!(Record::parse(&truncated).is_none());
        // A compression pointer in the target.
        assert!(Record::parse(&[0, 1, 0xC0, 0x0C]).is_none());
    }

    #[test]
    fn the_most_preferred_record_with_a_config_wins() {
        let records = [
            Record::parse(&rdata(2, &[], &[(ECH_KEY, b"second")])).unwrap(),
            Record::parse(&rdata(1, &[], &[(1, b"\x02h2")])).unwrap(),
            Record::parse(&rdata(3, &[], &[(ECH_KEY, b"third")])).unwrap(),
        ];
        assert_eq!(choose(&records).as_deref(), Some(&b"second"[..]));
        assert!(choose(&records[1..2]).is_none());
    }
}
