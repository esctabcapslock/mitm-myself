import Darwin
import Foundation

/// Accepts connections that pf redirected, looks up the app and the original destination,
/// then blocks, hands the socket to the dashboard for inspection, or relays untouched.
final class Proxy: @unchecked Sendable {
    private let settings: Settings
    private let control: ControlServer
    private let user: uid_t
    private let destinationOverride: sockaddr_storage?
    private let limit = DispatchSemaphore(value: 256)

    init(settings: Settings, control: ControlServer, user: uid_t, destinationOverride: sockaddr_storage?) {
        self.settings = settings
        self.control = control
        self.user = user
        self.destinationOverride = destinationOverride
    }

    /// Listens on a loopback address with an ephemeral port. Returns the port.
    func listen(on host: String, family: Int32) -> UInt16? {
        var hints = addrinfo()
        hints.ai_family = family
        hints.ai_socktype = SOCK_STREAM
        hints.ai_flags = AI_NUMERICHOST | AI_PASSIVE
        var list: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, "0", &hints, &list) == 0, let info = list else { return nil }
        defer { freeaddrinfo(list) }
        let fd = socket(family, SOCK_STREAM, 0)
        var enabled: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        guard fd >= 0, bind(fd, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0, Darwin.listen(fd, 128) == 0 else {
            return nil
        }
        var bound = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let named = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        guard named == 0, let port = endpoint(of: bound)?.port else { return nil }
        Thread.detachNewThread { [self] in
            while true {
                var peer = sockaddr_storage()
                var peerLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
                limit.wait()
                let client = withUnsafeMutablePointer(to: &peer) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(fd, $0, &peerLength) }
                }
                guard client >= 0 else {
                    limit.signal()
                    continue
                }
                let address = peer
                DispatchQueue.global().async {
                    self.handle(client, peer: address)
                    self.limit.signal()
                }
            }
        }
        return port
    }

    private func reset(_ fd: Int32) {
        var linger = linger(l_onoff: 1, l_linger: 0)
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, socklen_t(MemoryLayout<linger>.size))
        close(fd)
    }

    /// Takes a flow from the tunnel. Returns false if too many connections are in progress.
    func submit(_ client: Int32, source: sockaddr_storage, destination: sockaddr_storage) -> Bool {
        guard limit.wait(timeout: .now()) == .success else { return false }
        DispatchQueue.global().async {
            self.handle(client, peer: source, known: destination)
            self.limit.signal()
        }
        return true
    }

    private func handle(_ client: Int32, peer: sockaddr_storage, known: sockaddr_storage? = nil) {
        var enabled: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        guard let local = endpoint(of: peer) else { return reset(client) }
        var found: ClientSocket?
        for _ in 0 ..< 10 where found == nil {
            found = findClientSocket(local: local)
            if found == nil {
                usleep(20000)
            }
        }
        guard let found else { return reset(client) }
        let destination = destinationOverride ?? known ?? found.remote

        guard found.uid == user else { return passThrough(client, to: destination) }
        let app = appIdentifier(pid: found.pid)
        let serverName = peekServerName(client)
        let host: String = if case let .found(name) = serverName {
            name
        } else {
            ""
        }
        let ip = numericHost(destination)

        if !host.isEmpty, settings.isBlocked(host) {
            _ = control.publish(FlowEvent(app: app, host: host, ip: ip, action: "blocked"))
            return reset(client)
        }
        // The vault's upstream TLS must pass through without being handed back to it.
        if app != "org.mitmmyself.Vault", Self.isDNSName(host), !ip.isEmpty, settings.isInspected(app, pid: found.pid),
           control.publish(FlowEvent(app: app, host: host, ip: ip, action: "relay"), descriptor: client)
        {
            close(client)
            return
        }
        _ = control.publish(FlowEvent(app: app, host: host, ip: ip, action: "passed",
                                      tls: !host.isEmpty || serverName == .encrypted || serverName == .withoutName))
        passThrough(client, to: destination)
    }

    enum DatagramAction {
        case forward
        case block
        case inspect(FlowEvent)
    }

    func datagramAction(_ datagram: TunnelDatagram, host: String) -> DatagramAction {
        guard let client = findClientSocket(local: datagram.source, udpRemote: datagram.destination), client.uid == user else {
            return .forward
        }
        let app = appIdentifier(pid: client.pid)
        let destination = datagram.destination
        let ip = numericHost(storage(destination, v6: datagram.isIPv6))
        if settings.isBlocked(host), app != "org.mitmmyself.Vault" {
            let event = FlowEvent(app: app, host: host, ip: ip, action: "blocked", tls: true, transport: "UDP", port: destination.port)
            _ = control.publish(event)
            return .block
        }
        if app != "org.mitmmyself.Vault", Self.isDNSName(host), !ip.isEmpty, settings.isInspected(app, pid: client.pid) {
            return .inspect(FlowEvent(app: app, host: host, ip: ip, action: "relay", tls: true, transport: "UDP", port: destination.port))
        }
        if app != "org.mitmmyself.Vault" {
            let event = FlowEvent(app: app, host: host, ip: ip, action: "passed", tls: true, transport: "UDP", port: destination.port)
            _ = control.publish(event)
        }
        return .forward
    }

    func publishDatagram(_ event: FlowEvent, descriptor: Int32) -> Bool {
        control.publish(event, descriptor: descriptor)
    }

    func reportUninspectedDatagram(_ event: FlowEvent) {
        let passed = FlowEvent(app: event.app, host: event.host, ip: event.ip, action: "passed",
                               tls: event.tls, transport: event.transport, port: event.port)
        _ = control.publish(passed)
    }

    static func isDNSName(_ host: String) -> Bool {
        host.contains(".") && host.utf8.count <= 253 && !host.hasPrefix(".") && !host.hasSuffix(".")
            && host.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 122) || ($0 >= 65 && $0 <= 90) || $0 == 45 || $0 == 46 }
            && !host.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || $0 == 46 }
    }

    /// Reads the TLS server name without consuming the bytes, for up to about three seconds.
    private func peekServerName(_ fd: Int32) -> ServerName {
        var buffer = [UInt8](repeating: 0, count: 16384)
        var previous = 0
        for _ in 0 ..< 150 {
            var poller = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&poller, 1, 200) > 0 else { continue }
            let count = recv(fd, &buffer, buffer.count, MSG_PEEK)
            guard count > 0 else { return .absent }
            let result = parseServerName(Data(buffer[..<count]))
            if result != .incomplete || count == buffer.count {
                return result == .incomplete ? .absent : result
            }
            if count == previous {
                usleep(20000)
            }
            previous = count
        }
        return .absent
    }

    private func passThrough(_ client: Int32, to destination: sockaddr_storage) {
        guard let origin = connectSocket(destination) else { return reset(client) }
        let group = DispatchGroup()
        for (source, target) in [(client, origin), (origin, client)] {
            group.enter()
            DispatchQueue.global().async {
                var buffer = [UInt8](repeating: 0, count: 16384)
                copying: while true {
                    let count = read(source, &buffer, buffer.count)
                    guard count > 0 else { break }
                    var offset = 0
                    while offset < count {
                        let written = buffer.withUnsafeBytes { write(target, $0.baseAddress.map { $0 + offset }, count - offset) }
                        guard written > 0 else { break copying }
                        offset += written
                    }
                }
                shutdown(target, SHUT_WR)
                shutdown(source, SHUT_RD)
                group.leave()
            }
        }
        group.wait()
        close(client)
        close(origin)
    }
}

/// Connects to a numeric address, giving up after ten seconds.
func connectSocket(_ address: sockaddr_storage) -> Int32? {
    let fd = socket(Int32(address.ss_family), SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    var enabled: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
    let flags = fcntl(fd, F_GETFL)
    _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
    var copy = address
    var status = withUnsafePointer(to: &copy) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(address.ss_len)) }
    }
    if status != 0, errno == EINPROGRESS {
        var poller = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        status = -1
        if poll(&poller, 1, 10000) == 1 {
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)
            status = error == 0 ? 0 : -1
        }
    }
    guard status == 0 else {
        close(fd)
        return nil
    }
    _ = fcntl(fd, F_SETFL, flags)
    return fd
}
