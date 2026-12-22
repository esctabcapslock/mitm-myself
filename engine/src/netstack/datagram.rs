//! UDP datagrams crossing the IP tunnel.
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        IpAddress, IpProtocol, IpRepr, Ipv4Packet, Ipv6Packet, UdpPacket, UdpRepr, UDP_HEADER_LEN,
    },
};
use std::net::SocketAddr;

#[derive(Debug, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: &'a [u8],
}

impl<'a> Datagram<'a> {
    /// Reads one complete, unfragmented IP datagram.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let checksums = ChecksumCapabilities::default();
        let (source, destination, payload) = match bytes.first()? >> 4 {
            4 => {
                let packet = Ipv4Packet::new_checked(bytes).ok()?;
                if packet.next_header() != IpProtocol::Udp
                    || packet.more_frags()
                    || packet.frag_offset() != 0
                    || !packet.verify_checksum()
                {
                    return None;
                }
                (
                    packet.src_addr().into(),
                    packet.dst_addr().into(),
                    packet.payload(),
                )
            }
            6 => {
                let packet = Ipv6Packet::new_checked(bytes).ok()?;
                let payload =
                    ipv6_payload(packet.next_header(), packet.payload(), IpProtocol::Udp)?;
                (packet.src_addr().into(), packet.dst_addr().into(), payload)
            }
            _ => return None,
        };
        let udp = UdpPacket::new_checked(payload).ok()?;
        if usize::from(udp.len()) != payload.len() {
            return None;
        }
        let repr = UdpRepr::parse(&udp, &source, &destination, &checksums).ok()?;
        Some(Self {
            source: SocketAddr::new(source.into(), repr.src_port),
            destination: SocketAddr::new(destination.into(), repr.dst_port),
            payload: udp.payload(),
        })
    }

    /// Writes an IP packet with a UDP checksum into the provided tunnel buffer.
    pub fn emit(&self, output: &mut [u8]) -> Option<usize> {
        if self.source.is_ipv4() != self.destination.is_ipv4() || self.destination.port() == 0 {
            return None;
        }
        let source = IpAddress::from(self.source.ip());
        let destination = IpAddress::from(self.destination.ip());
        let udp_len = self.payload.len().checked_add(UDP_HEADER_LEN)?;
        if udp_len > usize::from(u16::MAX) {
            return None;
        }
        let ip = IpRepr::new(source, destination, IpProtocol::Udp, udp_len, 64);
        let length = ip.buffer_len();
        if self.source.is_ipv4() && length > usize::from(u16::MAX) {
            return None;
        }
        let packet = output.get_mut(..length)?;
        packet.fill(0);
        let checksums = ChecksumCapabilities::default();
        ip.emit(&mut *packet, &checksums);
        UdpRepr {
            src_port: self.source.port(),
            dst_port: self.destination.port(),
        }
        .emit(
            &mut UdpPacket::new_unchecked(&mut packet[ip.header_len()..]),
            &source,
            &destination,
            self.payload.len(),
            |payload| payload.copy_from_slice(self.payload),
            &checksums,
        );
        Some(length)
    }
}

/// Skips hop-by-hop, routing, and destination-options headers to reach `wanted`.
pub(super) fn ipv6_payload(
    mut protocol: IpProtocol,
    mut payload: &[u8],
    wanted: IpProtocol,
) -> Option<&[u8]> {
    loop {
        if protocol == wanted {
            return Some(payload);
        }
        let length = match u8::from(protocol) {
            0 | 43 | 60 => (usize::from(*payload.get(1)?) + 1) * 8,
            _ => return None,
        };
        protocol = IpProtocol::from(*payload.first()?);
        payload = payload.get(length..)?;
    }
}

#[repr(C)]
pub struct NetDatagram {
    pub version: u8,
    pub source_ip: [u8; 16],
    pub destination_ip: [u8; 16],
    pub source_port: u16,
    pub destination_port: u16,
    pub payload_offset: usize,
    pub payload_length: usize,
}

pub(super) fn address_bytes(ip: std::net::IpAddr) -> [u8; 16] {
    match ip {
        std::net::IpAddr::V4(ip) => {
            let mut bytes = [0; 16];
            bytes[..4].copy_from_slice(&ip.octets());
            bytes
        }
        std::net::IpAddr::V6(ip) => ip.octets(),
    }
}

fn socket_address(version: u8, bytes: [u8; 16], port: u16) -> Option<SocketAddr> {
    match version {
        4 => Some(SocketAddr::from((
            [bytes[0], bytes[1], bytes[2], bytes[3]],
            port,
        ))),
        6 => Some(SocketAddr::from((bytes, port))),
        _ => None,
    }
}

/// # Safety
/// The input must contain `length` readable bytes and the output must be writable.
#[no_mangle]
pub unsafe extern "C" fn netdatagram_parse(
    packet: *const u8,
    length: usize,
    output: *mut NetDatagram,
) -> bool {
    if packet.is_null() || output.is_null() || length > isize::MAX as usize {
        return false;
    }
    let bytes = std::slice::from_raw_parts(packet, length);
    let Some(datagram) = Datagram::parse(bytes) else {
        return false;
    };
    output.write(NetDatagram {
        version: bytes[0] >> 4,
        source_ip: address_bytes(datagram.source.ip()),
        destination_ip: address_bytes(datagram.destination.ip()),
        source_port: datagram.source.port(),
        destination_port: datagram.destination.port(),
        payload_offset: datagram.payload.as_ptr().offset_from(packet) as usize,
        payload_length: datagram.payload.len(),
    });
    true
}

/// # Safety
/// The endpoints and payload must be readable, and the output buffer must be writable
/// and disjoint from the input. A null payload is accepted for zero-length data.
#[no_mangle]
pub unsafe extern "C" fn netdatagram_emit(
    endpoints: *const NetDatagram,
    payload: *const u8,
    length: usize,
    output: *mut u8,
    capacity: usize,
) -> usize {
    let Some(endpoints) = endpoints.as_ref() else {
        return 0;
    };
    if output.is_null() || capacity > isize::MAX as usize || length > usize::from(u16::MAX) {
        return 0;
    }
    let payload = if length == 0 {
        &[]
    } else if payload.is_null() {
        return 0;
    } else {
        std::slice::from_raw_parts(payload, length)
    };
    let Some(source) = socket_address(
        endpoints.version,
        endpoints.source_ip,
        endpoints.source_port,
    ) else {
        return 0;
    };
    let Some(destination) = socket_address(
        endpoints.version,
        endpoints.destination_ip,
        endpoints.destination_port,
    ) else {
        return 0;
    };
    Datagram {
        source,
        destination,
        payload,
    }
    .emit(std::slice::from_raw_parts_mut(output, capacity))
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_udp_addresses_and_detects_corruption() {
        for (source, destination) in [
            ("192.0.2.1:49152", "198.51.100.2:443"),
            ("[2001:db8::1]:49152", "[2001:db8:1::2]:443"),
        ] {
            let datagram = Datagram {
                source: source.parse().unwrap(),
                destination: destination.parse().unwrap(),
                payload: b"synthetic",
            };
            let mut packet = [0; 128];
            let size = datagram.emit(&mut packet).unwrap();
            assert_eq!(Datagram::parse(&packet[..size]), Some(datagram));
            assert_eq!(Datagram::parse(&packet[..size - 1]), None);
            packet[size - 1] ^= 1;
            assert_eq!(Datagram::parse(&packet[..size]), None);
        }
    }
}
