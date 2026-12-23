import Darwin
import Foundation

/// Reads packets that pf routes into a utun, terminates their TCP connections in the Rust
/// stack, and bridges each connection to the proxy through a socket pair.
final class Tunnel: @unchecked Sendable {
    static let local = "10.77.0.1"
    static let gateway = "10.77.0.2"
    private static let local6 = "fd5a:6d69:746d::1"
    private static let peer6 = "fd5a:6d69:746d::2"
    private static let mtu = 1400

    private struct Bridge {
        var fd: Int32
        var toProxy: [UInt8] = []
        var toApp: [UInt8] = []
        var sentToApp = false
        var shutdownDone = false
        var proxyClosed = false
        var closing: Date?
    }

    private let proxy: Proxy
    private var utun: Int32 = -1
    private var stack: OpaquePointer?
    private var bridges: [UInt64: Bridge] = [:]
    private var aborted: [UInt64] = []
    private let stopped = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var stopping = false
    private(set) var interface = ""
    private(set) var gateway6: String?

    init(proxy: Proxy) {
        self.proxy = proxy
    }

    /// Creates the utun and starts the loop. Returns false if the interface is unavailable.
    func start() -> Bool {
        guard let (fd, name) = Self.openUtun() else { return false }
        utun = fd
        interface = name
        _ = fcntl(utun, F_SETFL, fcntl(utun, F_GETFL) | O_NONBLOCK)
        guard PacketFilter.run("/sbin/ifconfig", [name, "inet", Self.local, Self.gateway, "mtu", String(Self.mtu), "up"]).status == 0
        else {
            close(utun)
            return false
        }
        if PacketFilter.run("/sbin/ifconfig", [name, "inet6", Self.local6, Self.peer6, "prefixlen", "128"]).status == 0 {
            gateway6 = Self.peer6
        }
        let gateway: [UInt8] = Self.gateway.split(separator: ".").compactMap { UInt8($0) }
        // IPv6 stays off in the stack unless the utun got its IPv6 peer.
        var peer6 = in6_addr()
        if gateway6 == nil || inet_pton(AF_INET6, Self.peer6, &peer6) != 1 {
            peer6 = in6_addr()
        }
        let gatewayBytes6 = withUnsafeBytes(of: peer6) { Array($0) }
        guard let created = netstack_new(gateway, gatewayBytes6, Self.now()) else {
            close(utun)
            return false
        }
        stack = created
        Thread.detachNewThread { self.run() }
        return true
    }

    func stop() {
        lock.withLock { stopping = true }
        _ = stopped.wait(timeout: .now() + 2)
    }

    private static func now() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }

    private var isStopping: Bool {
        lock.withLock { stopping }
    }

    private func run() {
        guard let stack else { return }
        var buffer = [UInt8](repeating: 0, count: 4096)
        let udp = TunnelUDP(proxy: proxy)
        while !isStopping {
            var poller = pollfd(fd: utun, events: Int16(POLLIN), revents: 0)
            _ = poll(&poller, 1, bridges.isEmpty && udp.isIdle ? 50 : 2)
            for _ in 0 ..< 256 {
                let count = read(utun, &buffer, buffer.count)
                guard count > 4 else { break }
                if let datagram = TunnelDatagram(buffer, count: count) {
                    udp.receive(datagram)
                } else if buffer[3] == UInt8(AF_INET) || buffer[3] == UInt8(AF_INET6) {
                    netstack_push(stack, Array(buffer[4 ..< count]), count - 4)
                }
            }
            netstack_poll(stack, Self.now())
            acceptFlows(stack)
            for id in Array(bridges.keys) {
                service(stack, id)
            }
            netstack_poll(stack, Self.now())
            // Let smoltcp emit resets before removing the sockets.
            for id in aborted {
                _ = netstack_release(stack, id)
            }
            aborted.removeAll(keepingCapacity: true)
            flushOutbound(stack)
            udp.service(mtu: Self.mtu) { packet in
                _ = write(utun, packet, packet.count)
            }
        }
        for (id, bridge) in bridges {
            netstack_abort(stack, id)
            close(bridge.fd)
        }
        netstack_poll(stack, Self.now())
        flushOutbound(stack)
        netstack_free(stack)
        close(utun)
        stopped.signal()
    }

    private func flushOutbound(_ stack: OpaquePointer) {
        var packet = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = netstack_outbound(stack, &packet, packet.count)
            guard count > 0 else { break }
            let family = packet[0] >> 4 == 6 ? UInt8(AF_INET6) : UInt8(AF_INET)
            _ = write(utun, [0, 0, 0, family] + packet[..<count], 4 + count)
        }
    }

    private func abortFlow(_ stack: OpaquePointer, _ id: UInt64) {
        netstack_abort(stack, id)
        aborted.append(id)
    }

    private func acceptFlows(_ stack: OpaquePointer) {
        var flow = NetFlow()
        while netstack_accept(stack, &flow) {
            var pair: [Int32] = [0, 0]
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else {
                abortFlow(stack, flow.id)
                continue
            }
            for fd in pair {
                var enabled: Int32 = 1
                setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
            }
            _ = fcntl(pair[0], F_SETFL, fcntl(pair[0], F_GETFL) | O_NONBLOCK)
            let v6 = flow.version == 6
            let length = v6 ? 16 : 4
            let source = storage(Endpoint(bytes: withUnsafeBytes(of: flow.source_ip) { Array($0.prefix(length)) },
                                          port: flow.source_port), v6: v6)
            let destination = storage(Endpoint(bytes: withUnsafeBytes(of: flow.destination_ip) { Array($0.prefix(length)) },
                                               port: flow.destination_port), v6: v6)
            if proxy.submit(pair[1], source: source, destination: destination) {
                bridges[flow.id] = Bridge(fd: pair[0])
            } else {
                close(pair[0])
                close(pair[1])
                abortFlow(stack, flow.id)
            }
        }
    }

    /// Moves bytes between one flow and its proxy, and closes it when either side is done.
    private func service(_ stack: OpaquePointer, _ id: UInt64) {
        guard var bridge = bridges[id] else { return }
        var chunk = [UInt8](repeating: 0, count: 32768)

        if bridge.toProxy.isEmpty {
            let count = netstack_recv(stack, id, &chunk, chunk.count)
            if count > 0 {
                bridge.toProxy = Array(chunk[..<count])
            }
        }
        if !bridge.toProxy.isEmpty {
            let written = bridge.toProxy.withUnsafeBytes { write(bridge.fd, $0.baseAddress, $0.count) }
            if written > 0 {
                bridge.toProxy.removeFirst(written)
            } else if written < 0, errno != EAGAIN {
                bridge.proxyClosed = true
                bridge.toProxy = []
            }
        }
        if netstack_status(stack, id) & 1 == 0, bridge.toProxy.isEmpty, !bridge.shutdownDone {
            shutdown(bridge.fd, SHUT_WR)
            bridge.shutdownDone = true
        }

        if bridge.toApp.isEmpty, !bridge.proxyClosed {
            let count = read(bridge.fd, &chunk, chunk.count)
            if count > 0 {
                bridge.toApp = Array(chunk[..<count])
            } else if count == 0 || errno != EAGAIN {
                bridge.proxyClosed = true
            }
        }
        if !bridge.toApp.isEmpty {
            let queued = bridge.toApp.withUnsafeBufferPointer { netstack_send(stack, id, $0.baseAddress, $0.count) }
            if queued > 0 {
                bridge.toApp.removeFirst(queued)
                bridge.sentToApp = true
            }
        }

        let proxyFinished = bridge.proxyClosed && bridge.toApp.isEmpty
        if proxyFinished, bridge.sentToApp, bridge.closing == nil {
            netstack_close(stack, id)
            bridge.closing = Date()
        }
        // Reset blocked connections and peers that never finish closing.
        let expired = bridge.closing.map { Date().timeIntervalSince($0) > 30 } ?? false
        let reset = expired || (proxyFinished && !bridge.sentToApp)
        if reset {
            abortFlow(stack, id)
        }
        if reset || netstack_release(stack, id) {
            close(bridge.fd)
            bridges[id] = nil
            return
        }
        bridges[id] = bridge
    }

    private static func openUtun() -> (Int32, String)? {
        let fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)
        guard fd >= 0 else { return nil }
        var info = ctl_info()
        withUnsafeMutableBytes(of: &info.ctl_name) { name in
            for (index, byte) in "com.apple.net.utun_control".utf8.enumerated() {
                name[index] = byte
            }
        }
        guard ioctl(fd, 0xC064_4E03, &info) == 0 else { close(fd); return nil }
        var address = sockaddr_ctl()
        address.sc_len = UInt8(MemoryLayout<sockaddr_ctl>.size)
        address.sc_family = UInt8(AF_SYSTEM)
        address.ss_sysaddr = UInt16(AF_SYS_CONTROL)
        address.sc_id = info.ctl_id
        address.sc_unit = 0
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_ctl>.size)) }
        }
        guard connected == 0 else { close(fd); return nil }
        var name = [CChar](repeating: 0, count: 32)
        var length = socklen_t(name.count)
        guard getsockopt(fd, SYSPROTO_CONTROL, 2, &name, &length) == 0 else { close(fd); return nil }
        return (fd, String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
    }
}
