//! User-space TCP/IP stack over raw IPv4 and IPv6 packets (utun). It accepts connections to any
//! destination and exposes each as a flow with the original destination.
pub mod datagram;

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

/// C ABI. Flow ids are small integers; the stack owns the sockets.
pub mod ffi {
    use super::{datagram::address_bytes, Flow, SocketHandle, Stack};
    use std::{collections::HashMap, slice};

    pub struct Netstack {
        stack: Stack,
        flows: HashMap<u64, SocketHandle>,
        next: u64,
    }

    /// Addresses are IPv4 in the first 4 bytes when `version` is 4.
    #[repr(C)]
    pub struct NetFlow {
        pub id: u64,
        pub version: u8,
        pub source_ip: [u8; 16],
        pub source_port: u16,
        pub destination_ip: [u8; 16],
        pub destination_port: u16,
    }

    /// # Safety
    /// `gateway` must point to 4 readable bytes and `gateway6` to 16, or be null.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_new(
        gateway: *const u8,
        gateway6: *const u8,
        now_ms: i64,
    ) -> *mut Netstack {
        let gateway: [u8; 4] = slice::from_raw_parts(gateway, 4)
            .try_into()
            .unwrap_or([0; 4]);
        let gateway6: [u8; 16] = if gateway6.is_null() {
            [0; 16]
        } else {
            slice::from_raw_parts(gateway6, 16)
                .try_into()
                .unwrap_or([0; 16])
        };
        Box::into_raw(Box::new(Netstack {
            stack: Stack::new(gateway, gateway6, now_ms),
            flows: HashMap::new(),
            next: 1,
        }))
    }

    /// # Safety
    /// `stack` must come from `netstack_new` and not be used afterwards.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_free(stack: *mut Netstack) {
        if !stack.is_null() {
            drop(Box::from_raw(stack));
        }
    }

    /// # Safety
    /// `stack` is valid and `packet` has `length` readable bytes.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_push(stack: *mut Netstack, packet: *const u8, length: usize) {
        (*stack)
            .stack
            .push(slice::from_raw_parts(packet, length).to_vec());
    }

    /// # Safety
    /// `stack` is valid.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_poll(stack: *mut Netstack, now_ms: i64) {
        (*stack).stack.poll(now_ms);
    }

    /// Copies the next outbound packet; returns its length, 0 if none, -1 if `capacity` is too small.
    ///
    /// # Safety
    /// `stack` is valid and `out` has `capacity` writable bytes.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_outbound(
        stack: *mut Netstack,
        out: *mut u8,
        capacity: usize,
    ) -> isize {
        let Some(packet) = (*stack).stack.take_outbound() else {
            return 0;
        };
        if packet.len() > capacity {
            return -1;
        }
        slice::from_raw_parts_mut(out, packet.len()).copy_from_slice(&packet);
        packet.len() as isize
    }

    /// # Safety
    /// `stack` and `out` are valid.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_accept(stack: *mut Netstack, out: *mut NetFlow) -> bool {
        let this = &mut *stack;
        let Some(Flow {
            id,
            source,
            destination,
        }) = this.stack.accept()
        else {
            return false;
        };
        let key = this.next;
        this.next += 1;
        this.flows.insert(key, id);
        *out = NetFlow {
            id: key,
            version: if destination.is_ipv4() { 4 } else { 6 },
            source_ip: address_bytes(source.ip()),
            source_port: source.port(),
            destination_ip: address_bytes(destination.ip()),
            destination_port: destination.port(),
        };
        true
    }

    /// Returns bytes read, or -1 for an unknown flow.
    ///
    /// # Safety
    /// `stack` is valid and `buffer` has `length` writable bytes.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_recv(
        stack: *mut Netstack,
        flow: u64,
        buffer: *mut u8,
        length: usize,
    ) -> isize {
        let this = &mut *stack;
        let Some(id) = this.flows.get(&flow).copied() else {
            return -1;
        };
        this.stack
            .recv(id, slice::from_raw_parts_mut(buffer, length)) as isize
    }

    /// Returns bytes queued, or -1 for an unknown flow.
    ///
    /// # Safety
    /// `stack` is valid and `data` has `length` readable bytes.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_send(
        stack: *mut Netstack,
        flow: u64,
        data: *const u8,
        length: usize,
    ) -> isize {
        let this = &mut *stack;
        let Some(id) = this.flows.get(&flow).copied() else {
            return -1;
        };
        this.stack.send(id, slice::from_raw_parts(data, length)) as isize
    }

    /// # Safety
    /// `stack` is valid.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_close(stack: *mut Netstack, flow: u64) {
        let this = &mut *stack;
        if let Some(id) = this.flows.get(&flow).copied() {
            this.stack.close(id);
        }
    }

    /// Sends a reset to the peer and closes the flow.
    ///
    /// # Safety
    /// `stack` is valid.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_abort(stack: *mut Netstack, flow: u64) {
        let this = &mut *stack;
        if let Some(id) = this.flows.get(&flow).copied() {
            this.stack.abort(id);
        }
    }

    /// Bit 1: peer may still send or data is buffered. Bit 2: we may still send. 0 if unknown.
    ///
    /// # Safety
    /// `stack` is valid.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_status(stack: *mut Netstack, flow: u64) -> u32 {
        let this = &mut *stack;
        this.flows
            .get(&flow)
            .copied()
            .map_or(0, |id| this.stack.status(id))
    }

    /// Releases a flow once it is finished; returns true if it was released.
    ///
    /// # Safety
    /// `stack` is valid.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_release(stack: *mut Netstack, flow: u64) -> bool {
        let this = &mut *stack;
        let Some(id) = this.flows.get(&flow).copied() else {
            return false;
        };
        if !this.stack.finished(id) {
            return false;
        }
        this.flows.remove(&flow);
        this.stack.release(id);
        true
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

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::Ipv4Address;

    const GATEWAY6: [u8; 16] = [
        0xfd, 0x5a, 0x6d, 0x69, 0x74, 0x6d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    ];

    /// A client stack with a normal address, wired to the server under test.
    struct Client {
        wire: Wire,
        iface: Interface,
        sockets: SocketSet<'static>,
        socket: SocketHandle,
    }

    impl Client {
        fn new(destination: (impl Into<IpAddress>, u16), source_port: u16) -> Self {
            let mut wire = Wire::default();
            let mut iface = Interface::new(
                Config::new(HardwareAddress::Ip),
                &mut wire,
                Instant::from_millis(0),
            );
            let mut local6 = GATEWAY6;
            local6[15] = 1;
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 77, 0, 1), 24));
                let _ = addrs.push(IpCidr::new(Ipv6Address::from(local6).into(), 64));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::new(10, 77, 0, 2));
            let _ = iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::from(GATEWAY6));
            let mut sockets = SocketSet::new(Vec::new());
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; BUFFER]),
                tcp::SocketBuffer::new(vec![0; BUFFER]),
            );
            socket
                .connect(
                    iface.context(),
                    (destination.0.into(), destination.1),
                    source_port,
                )
                .unwrap();
            let socket = sockets.add(socket);
            Self {
                wire,
                iface,
                sockets,
                socket,
            }
        }

        fn socket(&mut self) -> &mut tcp::Socket<'static> {
            self.sockets.get_mut(self.socket)
        }
    }

    /// Runs both stacks, moving packets between them, and returns the accepted flow.
    fn pump(client: &mut Client, server: &mut Stack, clock: &mut i64) -> Option<Flow> {
        let mut accepted = None;
        for _ in 0..50 {
            *clock += 10;
            let now = Instant::from_millis(*clock);
            client
                .iface
                .poll(now, &mut client.wire, &mut client.sockets);
            while let Some(packet) = client.wire.outbound.pop_front() {
                server.push(packet);
            }
            server.poll(*clock);
            while let Some(packet) = server.take_outbound() {
                client.wire.inbound.push_back(packet);
            }
            accepted = accepted.or_else(|| server.accept());
        }
        accepted
    }

    #[test]
    fn accepts_a_connection_to_an_arbitrary_destination() {
        let mut server = Stack::new([10, 77, 0, 2], GATEWAY6, 0);
        let mut client = Client::new((Ipv4Address::new(192, 0, 2, 1), 443), 40000);
        let mut clock = 0;
        let flow = pump(&mut client, &mut server, &mut clock).expect("flow accepted");
        assert_eq!(flow.destination, "192.0.2.1:443".parse().unwrap());
        assert_eq!(flow.source, "10.77.0.1:40000".parse().unwrap());
        assert!(client.socket().may_send());
    }

    #[test]
    fn accepts_an_ipv6_connection_and_moves_data() {
        let mut server = Stack::new([10, 77, 0, 2], GATEWAY6, 0);
        let destination: Ipv6Address = "2001:db8::7".parse().unwrap();
        let mut client = Client::new((destination, 443), 40000);
        let mut clock = 0;
        let flow = pump(&mut client, &mut server, &mut clock).expect("flow accepted");
        assert_eq!(flow.destination, "[2001:db8::7]:443".parse().unwrap());
        assert_eq!(flow.source, "[fd5a:6d69:746d::1]:40000".parse().unwrap());

        client.socket().send_slice(b"ping").unwrap();
        pump(&mut client, &mut server, &mut clock);
        let mut buffer = [0; 16];
        let count = server.recv(flow.id, &mut buffer);
        assert_eq!(&buffer[..count], b"ping");
        assert_eq!(server.send(flow.id, b"pong"), 4);
        pump(&mut client, &mut server, &mut clock);
        let count = client.socket().recv_slice(&mut buffer).unwrap();
        assert_eq!(&buffer[..count], b"pong");
    }

    #[test]
    fn ignores_ipv6_when_no_gateway_is_set() {
        let mut server = Stack::new([10, 77, 0, 2], [0; 16], 0);
        let destination: Ipv6Address = "2001:db8::7".parse().unwrap();
        let mut client = Client::new((destination, 443), 40000);
        let mut clock = 0;
        assert!(pump(&mut client, &mut server, &mut clock).is_none());
    }

    #[test]
    fn moves_data_both_ways_and_closes() {
        let mut server = Stack::new([10, 77, 0, 2], GATEWAY6, 0);
        let mut client = Client::new((Ipv4Address::new(198, 51, 100, 7), 8443), 40000);
        let mut clock = 0;
        let flow = pump(&mut client, &mut server, &mut clock).unwrap();

        client.socket().send_slice(b"ping").unwrap();
        pump(&mut client, &mut server, &mut clock);
        let mut buffer = [0; 16];
        let count = server.recv(flow.id, &mut buffer);
        assert_eq!(&buffer[..count], b"ping");

        assert_eq!(server.send(flow.id, b"pong"), 4);
        pump(&mut client, &mut server, &mut clock);
        let count = client.socket().recv_slice(&mut buffer).unwrap();
        assert_eq!(&buffer[..count], b"pong");

        server.close(flow.id);
        pump(&mut client, &mut server, &mut clock);
        assert!(!client.socket().may_recv(), "client sees the close");
    }

    #[test]
    fn keeps_two_connections_to_one_destination_apart() {
        let mut server = Stack::new([10, 77, 0, 2], GATEWAY6, 0);
        let mut first = Client::new((Ipv4Address::new(192, 0, 2, 1), 443), 40000);
        let mut clock = 0;
        let flow = pump(&mut first, &mut server, &mut clock).unwrap();
        let mut second = Client::new((Ipv4Address::new(192, 0, 2, 1), 443), 40001);
        let other = pump(&mut second, &mut server, &mut clock);
        assert!(other.is_some());
        assert_ne!(other.unwrap().id, flow.id);
    }

    fn initial_syn(client: &mut Client) -> Vec<u8> {
        client.iface.poll(
            Instant::from_millis(1),
            &mut client.wire,
            &mut client.sockets,
        );
        client.wire.outbound.pop_front().unwrap()
    }

    #[test]
    fn accepts_parallel_connections_in_one_batch() {
        let mut server = Stack::new([10, 77, 0, 2], GATEWAY6, 0);
        let mut clients: Vec<_> = (40000..40006)
            .map(|port| Client::new((Ipv4Address::new(192, 0, 2, 1), 443), port))
            .collect();
        for client in &mut clients {
            server.push(initial_syn(client));
        }
        server.poll(1);
        while let Some(packet) = server.take_outbound() {
            let tcp = TcpPacket::new_checked(&packet[20..]).unwrap();
            assert!(!tcp.rst());
            clients[usize::from(tcp.dst_port() - 40000)]
                .wire
                .inbound
                .push_back(packet);
        }
        for client in &mut clients {
            client.iface.poll(
                Instant::from_millis(2),
                &mut client.wire,
                &mut client.sockets,
            );
            while let Some(packet) = client.wire.outbound.pop_front() {
                server.push(packet);
            }
        }
        server.poll(3);
        let mut ports: Vec<_> = std::iter::from_fn(|| server.accept())
            .map(|flow| flow.source.port())
            .collect();
        ports.sort_unstable();
        assert_eq!(ports, (40000..40006).collect::<Vec<_>>());
    }

    #[test]
    fn expires_incomplete_handshakes_without_closing_idle_flows() {
        let mut server = Stack::new([10, 77, 0, 2], GATEWAY6, 0);
        let destination = (Ipv4Address::new(192, 0, 2, 1), 443);
        let mut client = Client::new(destination, 40000);
        let flow = pump(&mut client, &mut server, &mut 0).unwrap();
        let syn = initial_syn(&mut Client::new(destination, 40001));
        server.push(syn.clone());
        server.push(syn);
        server.poll(501);
        assert_eq!(server.pending.len(), 1);
        server.poll(31_000);
        assert!(server.pending.is_empty());
        assert_eq!(server.sockets.iter().count(), 1);
        assert_eq!(server.status(flow.id), 3);
    }

    #[test]
    fn discards_unused_listeners_and_flushes_resets_before_release() {
        let mut server = Stack::new([10, 77, 0, 2], GATEWAY6, 0);
        let destination = (Ipv4Address::new(192, 0, 2, 1), 443);
        let mut invalid = initial_syn(&mut Client::new(destination, 40000));
        invalid[10] ^= 1; // Corrupt the IPv4 checksum.
        server.push(invalid);
        server.poll(1);
        assert_eq!(server.sockets.iter().count(), 0);

        let mut client = Client::new(destination, 40001);
        let mut clock = 1;
        let flow = pump(&mut client, &mut server, &mut clock).unwrap();
        server.abort(flow.id);
        server.poll(clock + 1);
        assert!(server.finished(flow.id));
        server.release(flow.id);
        let packet = server.take_outbound().unwrap();
        assert!(TcpPacket::new_checked(&packet[20..]).unwrap().rst());
        assert_eq!(server.sockets.iter().count(), 0);
    }

    #[test]
    fn ignores_malformed_packets() {
        let mut server = Stack::new([10, 77, 0, 2], GATEWAY6, 0);
        server.push(vec![0x45, 0, 0]);
        server.push(vec![0; 40]);
        server.poll(10);
        assert!(server.accept().is_none());
    }
}
