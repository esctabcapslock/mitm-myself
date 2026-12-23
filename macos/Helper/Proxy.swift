import Darwin
import Foundation
#if CONNECTION_DIAGNOSTICS
    import OSLog
#endif

/// Accepts connections that pf redirected, looks up the app and the original destination,
/// then blocks, hands the socket to the dashboard for inspection, or relays untouched.
final class Proxy: @unchecked Sendable {
    private let settings: Settings
    private let control: ControlServer
    private let user: uid_t
    private let destinationOverride: sockaddr_storage?
    #if CONNECTION_DIAGNOSTICS
        private let log = Logger(subsystem: "org.mitmmyself", category: "connection-diagnostics")
    #endif

    /// Signing identifier of the vault service, whose upstream legs are not separate connections.
    static let vaultIdentifier = "org.mitmmyself.Vault"
    private let vaultRequirement: String?
    private let flowIDs = FlowIDs()
    /// Relays passed-through connections without a thread each.
    private let pump = Pump()

    init(settings: Settings, control: ControlServer, user: uid_t, destinationOverride: sockaddr_storage?,
         vaultRequirement: String? = nil)
    {
        self.vaultRequirement = vaultRequirement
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
                let client = withUnsafeMutablePointer(to: &peer) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(fd, $0, &peerLength) }
                }
                guard client >= 0 else {
                    pauseAfterAcceptFailure()
                    continue
                }
                let address = peer
                Thread.detachNewThread {
                    self.handle(client, peer: address)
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

    /// The app's identifier and whether the process really is the vault service. A signing identifier
    /// alone proves nothing, so the vault is recognized only by its pinned code requirement. A process
    /// that merely claims the identifier is shown as unverified.
    private func identify(pid: pid_t) -> (app: String, isVault: Bool) {
        let app = appIdentifier(pid: pid)
        guard app == Self.vaultIdentifier else { return (app, false) }
        if let vaultRequirement, processSatisfies(pid: pid, requirement: vaultRequirement) {
            return (app, true)
        }
        return ("Unverified: \(app)", false)
    }

    /// Takes a flow from the tunnel. Like the system, it sets no connection limit, so idle
    /// connections an app keeps open never lock out new ones.
    func submit(_ client: Int32, source: sockaddr_storage, destination: sockaddr_storage) -> Bool {
        Thread.detachNewThread {
            self.handle(client, peer: source, known: destination)
        }
        return true
    }

    private func handle(_ client: Int32, peer: sockaddr_storage, known: sockaddr_storage? = nil) {
        var enabled: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        let found = findOwner(of: peer)
        guard let destination = destinationOverride ?? known ?? found?.remote else {
            #if CONNECTION_DIAGNOSTICS
                log.error("TCP flow reset: original destination unavailable")
            #endif
            return reset(client)
        }
        // Other users' flows are not ours to inspect or report.
        if let found, found.uid != user {
            return passThrough(client, to: destination)
        }
        let (app, isVault) = found.map { identify(pid: $0.pid) } ?? (unknownAppIdentifier, false)
        // The vault's own upstream leg of an inspected exchange is not a separate connection.
        if isVault {
            return passThrough(client, to: destination)
        }
        route(client, destination: destination, owner: found, app: app)
    }

    /// Finds the socket that opened a redirected connection. The table can lag behind the redirect.
    private func findOwner(of peer: sockaddr_storage) -> ClientSocket? {
        guard let local = endpoint(of: peer) else { return nil }
        for _ in 0 ..< 10 {
            if let found = findClientSocket(local: local) {
                return found
            }
            usleep(20000)
        }
        return nil
    }

    /// Blocks the flow, hands it to the vault for inspection, or relays it untouched.
    private func route(_ client: Int32, destination: sockaddr_storage, owner found: ClientSocket?, app: String) {
        let process = flowProcess(found, identifier: app)
        let serverName = peekServerName(client)
        // Under ECH the outer name is the server's public name, or the real one for GREASE;
        // the vault decrypts or answers it and records the name it finds.
        let host: String = switch serverName {
        case let .found(name), let .encrypted(name?): name
        default: ""
        }
        let ip = numericHost(destination)

        if settings.isBlockedAddress(ip) || (!host.isEmpty && settings.isBlocked(host)) {
            _ = control.publish(FlowEvent(app: app, host: host, ip: ip, action: "blocked", process: process))
            return reset(client)
        }
        if let found, Self.isDNSName(host), !ip.isEmpty, settings.isInspected(app, pid: found.pid),
           control.publish(FlowEvent(app: app, host: host, ip: ip, action: "relay", process: process), descriptor: client)
        {
            close(client)
            return
        }
        let reportedApp = found.map { reportedAppIdentifier(app, pid: $0.pid) } ?? app
        let flow = flowIDs.next()
        if serverName == .closed {
            // Nothing to relay: record why the row has no app or protocol, and skip the origin.
            _ = control.publish(FlowEvent(app: reportedApp, host: host, ip: ip, action: "passed", process: process,
                                          tls: false, flow: flow))
            var event = FlowEvent(app: reportedApp, host: host, ip: ip, action: "detail", flow: flow)
            event.detail = FlowEvent.closedBeforeData
            _ = control.publish(event)
            close(client)
            return
        }
        _ = control.publish(FlowEvent(app: reportedApp, host: host, ip: ip, action: "passed", process: process,
                                      tls: !host.isEmpty || serverName == .encrypted(nil) || serverName == .withoutName,
                                      flow: flow))
        passThrough(client, to: destination, report: FlowEvent(app: reportedApp, host: host, ip: ip, action: "passed", flow: flow))
    }

    enum DatagramAction {
        case forward(FlowEvent?)
        case block
        case inspect(FlowEvent)
    }

    func datagramAction(_ datagram: TunnelDatagram, host: String) -> DatagramAction {
        guard let client = findClientSocket(local: datagram.source, udpRemote: datagram.destination), client.uid == user else {
            return .forward(nil)
        }
        let (app, isVault) = identify(pid: client.pid)
        let process = flowProcess(client, identifier: app)
        let destination = datagram.destination
        let ip = numericHost(storage(destination, v6: datagram.isIPv6))
        if settings.isBlocked(host) || settings.isBlockedAddress(ip), !isVault {
            let event = FlowEvent(app: app, host: host, ip: ip, action: "blocked", process: process, tls: true, transport: "UDP", port: destination.port)
            _ = control.publish(event)
            return .block
        }
        if !isVault, Self.isDNSName(host), !ip.isEmpty, settings.isInspected(app, pid: client.pid) {
            return .inspect(FlowEvent(app: app, host: host, ip: ip, action: "relay", process: process, tls: true, transport: "UDP", port: destination.port))
        }
        if !isVault {
            let event = FlowEvent(app: reportedAppIdentifier(app, pid: client.pid), host: host, ip: ip, action: "passed", process: process, tls: true, transport: "UDP", port: destination.port, flow: flowIDs.next())
            _ = control.publish(event)
            return .forward(event)
        }
        return .forward(nil)
    }

    func publishDatagram(_ event: FlowEvent, descriptor: Int32) -> Bool {
        control.publish(event, descriptor: descriptor)
    }

    func reportUninspectedDatagram(_ event: FlowEvent) {
        let passed = FlowEvent(app: event.app, host: event.host, ip: event.ip, action: "passed",
                               process: event.process, tls: event.tls, transport: event.transport, port: event.port, flow: event.flow)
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
            guard count > 0 else { return previous == 0 ? .closed : .absent }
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

    private func passThrough(_ client: Int32, to destination: sockaddr_storage, report: FlowEvent? = nil) {
        guard let origin = connectSocket(destination) else {
            #if CONNECTION_DIAGNOSTICS
                log.error("TCP flow reset: helper could not connect to origin")
            #endif
            return reset(client)
        }
        let announce = detailAnnouncer(report)
        pump.add(client: client, origin: origin, announce: announce) { [self] up, down in
            reportUsage(report, (up, down))
        }
    }

    /// Returns a callback that reports a flow's negotiated TLS session, or nil for unattributed flows.
    private func detailAnnouncer(_ flow: FlowEvent?) -> (@Sendable (String) -> Void)? {
        guard let flow else { return nil }
        let control = control
        return { detail in
            var event = FlowEvent(app: flow.app, host: flow.host, ip: flow.ip, action: "detail", flow: flow.flow)
            event.detail = detail
            _ = control.publish(event)
        }
    }

    /// Sends bytes moved since the last report. Nothing is sent for empty or unattributed flows.
    func reportUsage(_ flow: FlowEvent?, _ bytes: (up: UInt64, down: UInt64)) {
        guard let flow, bytes.up + bytes.down > 0 else { return }
        var event = FlowEvent(app: flow.app, host: flow.host, ip: flow.ip, action: "usage", flow: flow.flow)
        event.up = bytes.up
        event.down = bytes.down
        _ = control.publish(event)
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

/// Hands out flow identifiers: the start time in the high bits, a counter in the low bits.
private final class FlowIDs: @unchecked Sendable {
    private let lock = NSLock()
    private var counter: UInt64 = .init(Date().timeIntervalSince1970) << 24

    func next() -> UInt64 {
        lock.withLock {
            counter += 1
            return counter
        }
    }
}
