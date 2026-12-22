import Darwin
import Foundation

/// Routes intercepted UDP datagrams on the tunnel thread.
final class TunnelUDP {
    private struct Key: Hashable {
        let source: Endpoint
        let destination: Endpoint
    }

    private struct Pending {
        let first: TunnelDatagram
        let hello: QUICClientHello
        let started: UInt64
        var datagrams: [[UInt8]]
    }

    private struct Flow {
        let first: TunnelDatagram
        let descriptor: Int32
        var lastActivity: UInt64
        /// Set for flows that belong to a known app; its bytes are reported as usage.
        var report: FlowEvent?
        var up: UInt64 = 0
        var down: UInt64 = 0
        var lastReport: UInt64
    }

    private let proxy: Proxy
    private var pending: [Key: Pending] = [:]
    private var flows: [Key: Flow] = [:]
    private var blocked: [Key: UInt64] = [:]

    init(proxy: Proxy) {
        self.proxy = proxy
    }

    deinit {
        for flow in flows.values {
            close(flow.descriptor)
        }
    }

    var isIdle: Bool {
        pending.isEmpty && flows.isEmpty
    }

    func receive(_ packet: TunnelDatagram) {
        let key = Key(source: packet.source, destination: packet.destination)
        let now = DispatchTime.now().uptimeNanoseconds
        if let time = blocked[key], now - time < 30_000_000_000 {
            return
        }
        if var flow = flows[key] {
            _ = send(flow.descriptor, packet.payload, packet.payload.count, 0)
            flow.up += UInt64(packet.payload.count)
            flow.lastActivity = now
            flows[key] = flow
            return
        }
        guard pending.count + flows.count < 256 || pending[key] != nil, let hello = pending[key]?.hello ?? QUICClientHello() else { return }
        var entry = pending.removeValue(forKey: key) ?? Pending(first: packet, hello: hello, started: now, datagrams: [])
        entry.datagrams.append(packet.payload)
        switch hello.push(packet.payload) {
        case .pending where entry.datagrams.count < 16:
            pending[key] = entry
        case let .http3(host):
            switch proxy.datagramAction(packet, host: host) {
            case let .forward(report):
                forward(entry, key: key, now: now, report: report)
            case .block:
                if blocked.count < 256 {
                    blocked[key] = now
                }
            case let .inspect(event):
                if let descriptor = inspectionSocket(event) {
                    start(entry, key: key, now: now, descriptor: descriptor, report: event)
                } else {
                    proxy.reportUninspectedDatagram(event)
                    forward(entry, key: key, now: now, report: event)
                }
            }
        default:
            forward(entry, key: key, now: now)
        }
    }

    func service(mtu: Int, writePacket: ([UInt8]) -> Void) {
        let now = DispatchTime.now().uptimeNanoseconds
        blocked = blocked.filter { now - $0.value < 30_000_000_000 }
        for (key, entry) in pending where now - entry.started >= 750_000_000 {
            pending.removeValue(forKey: key)
            forward(entry, key: key, now: now)
        }
        var bytes = [UInt8](repeating: 0, count: mtu)
        for (key, var flow) in flows {
            if now - flow.lastActivity >= 60_000_000_000 {
                proxy.reportUsage(flow.report, (flow.up, flow.down))
                close(flow.descriptor)
                flows.removeValue(forKey: key)
                continue
            }
            for _ in 0 ..< 16 {
                let count = recv(flow.descriptor, &bytes, bytes.count, MSG_DONTWAIT)
                guard count >= 0 else { break }
                flow.lastActivity = now
                flow.down += UInt64(count)
                if let packet = flow.first.reply(Array(bytes.prefix(count)), mtu: mtu) {
                    writePacket(packet)
                }
            }
            // Long flows report every 30 seconds.
            if now - flow.lastReport >= 30_000_000_000 {
                proxy.reportUsage(flow.report, (flow.up, flow.down))
                flow.up = 0
                flow.down = 0
                flow.lastReport = now
            }
            flows[key] = flow
        }
    }

    private func forward(_ entry: Pending, key: Key, now: UInt64, report: FlowEvent? = nil) {
        let address = storage(key.destination, v6: entry.first.isIPv6)
        guard let descriptor = Self.connectDatagram(address) else { return }
        start(entry, key: key, now: now, descriptor: descriptor, report: report)
    }

    private func start(_ entry: Pending, key: Key, now: UInt64, descriptor: Int32, report: FlowEvent? = nil) {
        var sent: UInt64 = 0
        for datagram in entry.datagrams {
            _ = send(descriptor, datagram, datagram.count, 0)
            sent += UInt64(datagram.count)
        }
        flows[key] = Flow(first: entry.first, descriptor: descriptor, lastActivity: now,
                          report: report, up: sent, lastReport: now)
    }

    private func inspectionSocket(_ event: FlowEvent) -> Int32? {
        let server = socket(AF_INET, SOCK_DGRAM, 0)
        guard server >= 0 else { return nil }
        defer { close(server) }
        var address = storage(Endpoint(bytes: [127, 0, 0, 1], port: 0), v6: false)
        var length = socklen_t(address.ss_len)
        let bound = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(server, $0, length) == 0 && getsockname(server, $0, &length) == 0
            }
        }
        guard bound, let bridge = Self.connectDatagram(address) else { return nil }
        var peer = sockaddr_storage()
        var peerLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let named = withUnsafeMutablePointer(to: &peer) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(bridge, $0, &peerLength) == 0 }
        }
        var event = event
        event.bridgePort = named ? endpoint(of: peer)?.port : nil
        guard event.bridgePort != nil, proxy.publishDatagram(event, descriptor: server) else {
            close(bridge)
            return nil
        }
        return bridge
    }

    private static func connectDatagram(_ address: sockaddr_storage) -> Int32? {
        let fd = socket(Int32(address.ss_family), SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        var copy = address
        let connected = withUnsafePointer(to: &copy) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(address.ss_len)) == 0
            }
        }
        guard connected, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
            close(fd)
            return nil
        }
        return fd
    }
}
