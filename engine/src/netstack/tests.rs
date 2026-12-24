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
