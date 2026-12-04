use std::collections::BTreeMap;
use std::io;
use std::time::Instant;

#[derive(Clone, Copy, Debug)]
struct Counters {
    received: u64,
    sent: u64,
}

type Interfaces = BTreeMap<String, Counters>;

#[derive(Clone, Copy, Default)]
pub struct Rate {
    pub received: f64,
    pub sent: f64,
}

pub struct Sample {
    time: Instant,
    counters: Interfaces,
}

impl Sample {
    pub fn read() -> io::Result<Self> {
        Ok(Self {
            counters: read_interfaces()?,
            time: Instant::now(),
        })
    }

    pub fn rate_since(&self, previous: &Self) -> Rate {
        let elapsed = self.time.duration_since(previous.time).as_secs_f64();
        if elapsed == 0.0 {
            return Rate::default();
        }
        let mut rate = Rate::default();
        for (name, current) in &self.counters {
            if let Some(old) = previous.counters.get(name) {
                rate.received += current.received.saturating_sub(old.received) as f64 / elapsed;
                rate.sent += current.sent.saturating_sub(old.sent) as f64 / elapsed;
            }
        }
        rate
    }
}

#[cfg(target_os = "linux")]
fn read_interfaces() -> io::Result<Interfaces> {
    parse_linux(&std::fs::read_to_string("/proc/net/dev")?)
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux(input: &str) -> io::Result<Interfaces> {
    let mut interfaces = Interfaces::new();
    for line in input.lines().filter_map(|line| line.rsplit_once(':')) {
        let (name, values) = line;
        let name = name.trim();
        if name == "lo" {
            continue;
        }
        let mut fields = values.split_whitespace();
        let received = parse_counter(fields.next())?;
        let sent = parse_counter(fields.nth(7))?;
        interfaces.insert(name.to_owned(), Counters { received, sent });
    }
    Ok(interfaces)
}

#[cfg(target_os = "macos")]
fn read_interfaces() -> io::Result<Interfaces> {
    let output = std::process::Command::new("/usr/sbin/netstat")
        .args(["-ibn"])
        .env("LC_ALL", "C")
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("netstat failed"));
    }
    parse_macos(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos(report: &str) -> io::Result<Interfaces> {
    let mut interfaces = Interfaces::new();
    for line in report.lines().skip(1) {
        let columns: Vec<_> = line.split_whitespace().collect();
        let [name, _, network, rest @ ..] = columns.as_slice() else {
            continue;
        };
        if !network.starts_with("<Link#") || *name == "lo0" {
            continue;
        }
        // Link rows without a hardware address omit that column.
        let address_columns = usize::from(rest.first().is_some_and(|value| value.contains(':')));
        let mut fields = rest.iter().skip(address_columns + 2).copied();
        let received = parse_counter(fields.next())?;
        let sent = parse_counter(fields.nth(2))?;
        interfaces.insert(
            name.trim_end_matches('*').to_owned(),
            Counters { received, sent },
        );
    }
    Ok(interfaces)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_interfaces() -> io::Result<Interfaces> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "unsupported platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn parse_counter(field: Option<&str>) -> io::Result<u64> {
    field
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid interface byte counter"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_counts_bytes_without_loopback() -> io::Result<()> {
        let report = "Inter-| Receive | Transmit\n face |bytes packets\n  lo: 1 0 0 0 0 0 0 0 2 0 0 0 0 0 0 0\n  eth0: 30 0 0 0 0 0 0 0 42 0 0 0 0 0 0 0";
        let counters = parse_linux(report)?;
        assert_eq!(counters.len(), 1);
        assert_eq!((counters["eth0"].received, counters["eth0"].sent), (30, 42));
        Ok(())
    }

    #[test]
    fn macos_counts_link_rows_with_or_without_hardware_addresses() -> io::Result<()> {
        let report = "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
lo0 16384 <Link#1> 0 0 1 0 0 2 0
en0 1500 <Link#2> 02:00:00:00:00:01 2 0 300 4 0 400 0
en0 1500 192.0.2 192.0.2.1 2 - 300 4 - 400 -
utun0 1500 <Link#3> 2 0 50 3 0 60 0";
        let counters = parse_macos(report)?;
        assert_eq!(counters.len(), 2);
        assert_eq!((counters["en0"].received, counters["en0"].sent), (300, 400));
        assert_eq!(
            (counters["utun0"].received, counters["utun0"].sent),
            (50, 60)
        );
        Ok(())
    }

    #[test]
    fn interface_changes_do_not_create_rate_spikes() {
        let time = Instant::now();
        let previous = Sample {
            time,
            counters: BTreeMap::from([(
                "eth0".into(),
                Counters {
                    received: 100,
                    sent: 400,
                },
            )]),
        };
        let current = Sample {
            time: time + std::time::Duration::from_secs(2),
            counters: BTreeMap::from([
                (
                    "eth0".into(),
                    Counters {
                        received: 40,
                        sent: 600,
                    },
                ),
                (
                    "eth1".into(),
                    Counters {
                        received: 900,
                        sent: 1000,
                    },
                ),
            ]),
        };
        let rate = current.rate_since(&previous);
        assert_eq!(rate.received, 0.0);
        assert_eq!(rate.sent, 100.0);
    }
}
