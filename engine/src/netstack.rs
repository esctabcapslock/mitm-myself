//! User-space TCP/IP stack over raw IPv4 and IPv6 packets (utun). It accepts connections to any
//! destination and exposes each as a flow with the original destination.
pub mod datagram;
pub mod ffi;
#[cfg(test)]
mod tests;

use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::{Duration, Instant},
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address, Ipv4Packet,
        Ipv6Address, Ipv6Packet, TcpPacket,
    },
};
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
};

const MTU: usize = 1400;
const BUFFER: usize = 64 * 1024;

#[derive(Default)]
struct Wire {
    inbound: VecDeque<Vec<u8>>,
    outbound: VecDeque<Vec<u8>>,
}

struct In(Vec<u8>);
struct Out<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for In {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Out<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Wire {
    type RxToken<'a> = In;
    type TxToken<'a> = Out<'a>;

    fn receive(&mut self, _: Instant) -> Option<(In, Out<'_>)> {
        let packet = self.inbound.pop_front()?;
        Some((In(packet), Out(&mut self.outbound)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Out<'_>> {
        Some(Out(&mut self.outbound))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

/// A connection accepted from the captured side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    pub id: SocketHandle,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

pub struct Stack {
    wire: Wire,
    iface: Interface,
    sockets: SocketSet<'static>,
    pending: Vec<SocketHandle>,
    ipv6: bool,
}

impl Stack {
    /// `gateway` and `gateway6` are the addresses the captured side sends to; they only need
    /// to be unused. An unspecified `gateway6` leaves IPv6 off.
    pub fn new(gateway: [u8; 4], gateway6: [u8; 16], now_ms: i64) -> Self {
        let mut wire = Wire::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = u64::from_ne_bytes(*b"mitmself");
        let mut iface = Interface::new(config, &mut wire, Instant::from_millis(now_ms));
        let address = Ipv4Address::from(gateway);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(address), 24));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(address);
        let address6 = Ipv6Address::from(gateway6);
        let ipv6 = !address6.is_unspecified();
        if ipv6 {
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(address6), 64));
            });
            let _ = iface.routes_mut().add_default_ipv6_route(address6);
        }
        iface.set_any_ip(true);
        Self {
            wire,
            iface,
            sockets: SocketSet::new(Vec::new()),
            pending: Vec::new(),
            ipv6,
        }
    }

    /// Queues one inbound IP packet.
    pub fn push(&mut self, packet: Vec<u8>) {
        if !self.ipv6 && packet.first().is_some_and(|byte| byte >> 4 == 6) {
            return;
        }
        self.wire.inbound.push_back(packet);
    }

    fn listen(&mut self, source: IpEndpoint, destination: IpEndpoint) {
        // A retransmitted SYN belongs to the existing socket.
        if self.sockets.iter().any(|(id, _)| {
            let socket = self.sockets.get::<tcp::Socket>(id);
            socket.remote_endpoint() == Some(source) && socket.local_endpoint() == Some(destination)
        }) {
            return;
        }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; BUFFER]),
            tcp::SocketBuffer::new(vec![0; BUFFER]),
        );
        socket.set_timeout(Some(Duration::from_secs(30)));
        if socket.listen(destination).is_ok() {
            self.pending.push(self.sockets.add(socket));
        }
    }

    pub fn poll(&mut self, now_ms: i64) {
        let now = Instant::from_millis(now_ms);
        // Each smoltcp listener accepts one SYN, even within a single utun batch.
        while let Some(packet) = self.wire.inbound.front() {
            if let Some((source, destination)) = syn_endpoints(packet) {
                self.listen(source, destination);
            }
            self.iface
                .poll_ingress_single(now, &mut self.wire, &mut self.sockets);
        }
        while self.iface.poll(now, &mut self.wire, &mut self.sockets) != PollResult::None {}
        self.pending.retain(|&id| {
            let state = self.sockets.get::<tcp::Socket>(id).state();
            if matches!(state, tcp::State::Listen | tcp::State::Closed) {
                self.sockets.remove(id);
                return false;
            }
            true
        });
    }

    /// Next packet to write back to the captured side.
    pub fn take_outbound(&mut self) -> Option<Vec<u8>> {
        self.wire.outbound.pop_front()
    }

    /// Next connection whose handshake completed.
    pub fn accept(&mut self) -> Option<Flow> {
        let index = self.pending.iter().position(|handle| {
            matches!(
                self.sockets.get::<tcp::Socket>(*handle).state(),
                tcp::State::Established | tcp::State::CloseWait
            )
        })?;
        let id = self.pending.remove(index);
        let socket = self.sockets.get_mut::<tcp::Socket>(id);
        socket.set_timeout(None);
        let (local, remote) = (socket.local_endpoint()?, socket.remote_endpoint()?);
        let to_std = |address: IpAddress, port: u16| match address {
            IpAddress::Ipv4(v4) => SocketAddr::new(IpAddr::V4(v4), port),
            IpAddress::Ipv6(v6) => SocketAddr::new(IpAddr::V6(v6), port),
        };
        Some(Flow {
            id,
            source: to_std(remote.addr, remote.port),
            destination: to_std(local.addr, local.port),
        })
    }

    pub fn recv(&mut self, id: SocketHandle, buffer: &mut [u8]) -> usize {
        self.sockets
            .get_mut::<tcp::Socket>(id)
            .recv_slice(buffer)
            .unwrap_or(0)
    }

    pub fn send(&mut self, id: SocketHandle, data: &[u8]) -> usize {
        self.sockets
            .get_mut::<tcp::Socket>(id)
            .send_slice(data)
            .unwrap_or(0)
    }

    pub fn close(&mut self, id: SocketHandle) {
        self.sockets.get_mut::<tcp::Socket>(id).close();
    }

    /// True once the connection is gone and its socket can be released.
    pub fn finished(&mut self, id: SocketHandle) -> bool {
        let socket = self.sockets.get::<tcp::Socket>(id);
        matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait)
    }

    /// Sends a reset and drops the connection.
    pub fn abort(&mut self, id: SocketHandle) {
        self.sockets.get_mut::<tcp::Socket>(id).abort();
    }

    /// Bit 1: the peer may still send data (or data is buffered). Bit 2: we may still send.
    pub fn status(&mut self, id: SocketHandle) -> u32 {
        let socket = self.sockets.get::<tcp::Socket>(id);
        u32::from(socket.may_recv()) | u32::from(socket.may_send()) << 1
    }

    pub fn release(&mut self, id: SocketHandle) {
        self.sockets.remove(id);
    }
}

fn syn_endpoints(packet: &[u8]) -> Option<(IpEndpoint, IpEndpoint)> {
    let (source, destination, payload) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            (
                IpAddress::Ipv4(ip.src_addr()),
                IpAddress::Ipv4(ip.dst_addr()),
                ip.payload(),
            )
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            let payload = datagram::ipv6_payload(ip.next_header(), ip.payload(), IpProtocol::Tcp)?;
            (
                IpAddress::Ipv6(ip.src_addr()),
                IpAddress::Ipv6(ip.dst_addr()),
                payload,
            )
        }
        _ => return None,
    };
    let tcp = TcpPacket::new_checked(payload).ok()?;
    (tcp.syn() && !tcp.ack()).then(|| {
        (
            IpEndpoint::new(source, tcp.src_port()),
            IpEndpoint::new(destination, tcp.dst_port()),
        )
    })
}
