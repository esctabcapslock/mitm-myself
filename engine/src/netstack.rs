//! User-space TCP/IP stack over raw IPv4 packets (utun). It accepts connections to any
//! destination and exposes each as a flow with the original destination.
pub mod datagram;

use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::Instant,
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, IpProtocol, Ipv4Address, Ipv4Packet,
        TcpPacket,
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
}

impl Stack {
    /// `gateway` is the address the captured side sends to; it only needs to be unused.
    pub fn new(gateway: [u8; 4], now_ms: i64) -> Self {
        let mut wire = Wire::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = u64::from_ne_bytes(*b"mitmself");
        let mut iface = Interface::new(config, &mut wire, Instant::from_millis(now_ms));
        let address = Ipv4Address::from(gateway);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(address), 24));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(address);
        iface.set_any_ip(true);
        Self {
            wire,
            iface,
            sockets: SocketSet::new(Vec::new()),
            pending: Vec::new(),
        }
    }

    /// Queues one inbound IPv4 packet. A SYN to a new destination gets a listener first.
    pub fn push(&mut self, packet: Vec<u8>) {
        if let Some((address, port)) = syn_target(&packet) {
            let listening = self.pending.iter().any(|handle| {
                let socket = self.sockets.get::<tcp::Socket>(*handle);
                socket.state() == tcp::State::Listen
                    && socket.listen_endpoint()
                        == IpListenEndpoint {
                            addr: Some(IpAddress::Ipv4(address)),
                            port,
                        }
            });
            if !listening {
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; BUFFER]),
                    tcp::SocketBuffer::new(vec![0; BUFFER]),
                );
                let endpoint = IpListenEndpoint {
                    addr: Some(IpAddress::Ipv4(address)),
                    port,
                };
                if socket.listen(endpoint).is_ok() {
                    self.pending.push(self.sockets.add(socket));
                }
            }
        }
        self.wire.inbound.push_back(packet);
    }

    pub fn poll(&mut self, now_ms: i64) {
        let now = Instant::from_millis(now_ms);
        while self.iface.poll(now, &mut self.wire, &mut self.sockets) != PollResult::None {}
    }

    /// Next packet to write back to the captured side.
    pub fn take_outbound(&mut self) -> Option<Vec<u8>> {
        self.wire.outbound.pop_front()
    }

    /// Next connection whose handshake completed.
    pub fn accept(&mut self) -> Option<Flow> {
        let index = self.pending.iter().position(|handle| {
            self.sockets.get::<tcp::Socket>(*handle).state() == tcp::State::Established
        })?;
        let id = self.pending.remove(index);
        let socket = self.sockets.get::<tcp::Socket>(id);
        let (local, remote) = (socket.local_endpoint()?, socket.remote_endpoint()?);
        let to_std = |address: IpAddress, port: u16| match address {
            IpAddress::Ipv4(v4) => Some(SocketAddr::new(IpAddr::V4(v4), port)),
            IpAddress::Ipv6(_) => None,
        };
        Some(Flow {
            id,
            source: to_std(remote.addr, remote.port)?,
            destination: to_std(local.addr, local.port)?,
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
    use super::{Flow, SocketHandle, Stack};
    use std::{collections::HashMap, net::SocketAddr, slice};

    pub struct Netstack {
        stack: Stack,
        flows: HashMap<u64, SocketHandle>,
        next: u64,
    }

    #[repr(C)]
    pub struct NetFlow {
        pub id: u64,
        pub source_ip: [u8; 4],
        pub source_port: u16,
        pub destination_ip: [u8; 4],
        pub destination_port: u16,
    }

    fn octets(address: SocketAddr) -> [u8; 4] {
        match address {
            SocketAddr::V4(v4) => v4.ip().octets(),
            SocketAddr::V6(_) => [0; 4],
        }
    }

    /// # Safety
    /// `gateway` must point to 4 readable bytes.
    #[no_mangle]
    pub unsafe extern "C" fn netstack_new(gateway: *const u8, now_ms: i64) -> *mut Netstack {
        let gateway: [u8; 4] = slice::from_raw_parts(gateway, 4)
            .try_into()
            .unwrap_or([0; 4]);
        Box::into_raw(Box::new(Netstack {
            stack: Stack::new(gateway, now_ms),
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
            source_ip: octets(source),
            source_port: source.port(),
            destination_ip: octets(destination),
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

fn syn_target(packet: &[u8]) -> Option<(Ipv4Address, u16)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    (tcp.syn() && !tcp.ack()).then(|| (ip.dst_addr(), tcp.dst_port()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::Ipv4Address;

    /// A client stack with a normal address, wired to the server under test.
    struct Client {
        wire: Wire,
        iface: Interface,
        sockets: SocketSet<'static>,
        socket: SocketHandle,
    }

    impl Client {
        fn new(destination: ([u8; 4], u16), source_port: u16) -> Self {
            let mut wire = Wire::default();
            let mut iface = Interface::new(
                Config::new(HardwareAddress::Ip),
                &mut wire,
                Instant::from_millis(0),
            );
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 77, 0, 1), 24));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::new(10, 77, 0, 2));
            let mut sockets = SocketSet::new(Vec::new());
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; BUFFER]),
                tcp::SocketBuffer::new(vec![0; BUFFER]),
            );
            socket
                .connect(
                    iface.context(),
                    (Ipv4Address::from(destination.0), destination.1),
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
        let mut server = Stack::new([10, 77, 0, 2], 0);
        let mut client = Client::new(([192, 0, 2, 1], 443), 40000);
        let mut clock = 0;
        let flow = pump(&mut client, &mut server, &mut clock).expect("flow accepted");
        assert_eq!(flow.destination, "192.0.2.1:443".parse().unwrap());
        assert_eq!(flow.source, "10.77.0.1:40000".parse().unwrap());
        assert!(client.socket().may_send());
    }

    #[test]
    fn moves_data_both_ways_and_closes() {
        let mut server = Stack::new([10, 77, 0, 2], 0);
        let mut client = Client::new(([198, 51, 100, 7], 8443), 40000);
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
        let mut server = Stack::new([10, 77, 0, 2], 0);
        let mut first = Client::new(([192, 0, 2, 1], 443), 40000);
        let mut clock = 0;
        let flow = pump(&mut first, &mut server, &mut clock).unwrap();
        let mut second = Client::new(([192, 0, 2, 1], 443), 40001);
        let other = pump(&mut second, &mut server, &mut clock);
        assert!(other.is_some());
        assert_ne!(other.unwrap().id, flow.id);
    }

    #[test]
    fn ignores_malformed_packets() {
        let mut server = Stack::new([10, 77, 0, 2], 0);
        server.push(vec![0x45, 0, 0]);
        server.push(vec![0; 40]);
        server.poll(10);
        assert!(server.accept().is_none());
    }
}
