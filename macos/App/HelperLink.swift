import Darwin
import Foundation

private final class OneShot: @unchecked Sendable {
    private let lock = NSLock()
    private var action: (@Sendable () -> Void)?

    init(_ action: @escaping @Sendable () -> Void) {
        self.action = action
    }

    func run() {
        lock.withLock {
            let pending = action
            action = nil
            return pending
        }?()
    }
}

/// Connects to the root helper's control socket. It sends the lists the helper needs, records
/// the flows the helper reports, and relays handed-over sockets through the vault.
final class HelperLink: @unchecked Sendable {
    private let client: VaultClient
    private let lock = NSLock()
    private let packetTotalsRequest = DispatchSemaphore(value: 1)
    private var socketDescriptor: Int32?
    private var blocked: [String]?
    private var inspectionExceptions: [String]?
    private let onStatus: @Sendable (Bool) -> Void
    private let onPacketTotals: @Sendable (TunnelPacketTotals) -> Void
    private let onMonitoring: @Sendable (MonitoringState) -> Void
    private let onBuildIdentifier: @Sendable (String) -> Void

    init(client: VaultClient, onStatus: @escaping @Sendable (Bool) -> Void,
         onBuildIdentifier: @escaping @Sendable (String) -> Void,
         onMonitoring: @escaping @Sendable (MonitoringState) -> Void,
         onPacketTotals: @escaping @Sendable (TunnelPacketTotals) -> Void)
    {
        self.client = client
        self.onStatus = onStatus
        self.onBuildIdentifier = onBuildIdentifier
        self.onMonitoring = onMonitoring
        self.onPacketTotals = onPacketTotals
    }

    @discardableResult
    func setBlocked(_ names: [String]) -> Bool {
        lock.withLock {
            blocked = names
            let message = ConfigMessage(blocked: names, inspected: nil)
            guard let socketDescriptor, let data = try? JSONEncoder().encode(message) else { return false }
            return send(data, on: socketDescriptor)
        }
    }

    func configureInspection(exceptions: [String]?) {
        lock.withLock { inspectionExceptions = exceptions }
        sendConfig()
    }

    func setMonitoring(_ enabled: Bool) {
        sendConfig(monitoring: enabled)
    }

    func requestPacketTotals() {
        guard packetTotalsRequest.wait(timeout: .now()) == .success else { return }
        DispatchQueue.global().async {
            defer { self.packetTotalsRequest.signal() }
            self.lock.withLock {
                let request = ConfigMessage(blocked: nil, inspected: nil, requestPacketTotals: true)
                if let descriptor = self.socketDescriptor, let data = try? JSONEncoder().encode(request) {
                    _ = self.send(data, on: descriptor)
                }
            }
        }
    }

    private func sendConfig(requestBuildIdentifier: Bool? = nil, monitoring: Bool? = nil) {
        lock.withLock {
            let message = ConfigMessage(blocked: blocked, inspected: [], inspectionExceptions: inspectionExceptions,
                                        requestBuildIdentifier: requestBuildIdentifier, monitoring: monitoring)
            guard let socketDescriptor, let data = try? JSONEncoder().encode(message) else { return }
            _ = send(data, on: socketDescriptor)
        }
    }

    private func send(_ data: Data, on descriptor: Int32) -> Bool {
        guard sendMessage(data, on: descriptor) else {
            shutdown(descriptor, SHUT_RDWR)
            return false
        }
        return true
    }

    /// Reconnects every two seconds until cancelled.
    func run() async {
        while !Task.isCancelled {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                DispatchQueue.global().async {
                    self.session()
                    continuation.resume()
                }
            }
            try? await Task.sleep(for: .seconds(2))
        }
    }

    private func connectSocket() -> Int32? {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let path = helperSocketPath(user: getuid())
        guard descriptor >= 0, path.utf8.count < MemoryLayout.size(ofValue: address.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
        let status = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard status == 0 else {
            close(descriptor)
            return nil
        }
        var enabled: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        guard setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else {
            close(descriptor)
            return nil
        }
        return descriptor
    }

    private func session() {
        guard let descriptor = connectSocket() else { return }
        lock.withLock { socketDescriptor = descriptor }
        sendConfig(requestBuildIdentifier: true)
        onStatus(true)
        while let message = receiveMessage(on: descriptor) {
            if message.descriptor == nil, let build = try? JSONDecoder().decode(HelperBuildInfo.self, from: message.payload) {
                onBuildIdentifier(build.buildIdentifier)
                continue
            }
            if message.descriptor == nil, let state = try? JSONDecoder().decode(MonitoringState.self, from: message.payload) {
                onMonitoring(state)
                continue
            }
            if message.descriptor == nil, let totals = try? JSONDecoder().decode(TunnelPacketTotals.self, from: message.payload) {
                onPacketTotals(totals)
                continue
            }
            guard let event = try? JSONDecoder().decode(FlowEvent.self, from: message.payload) else {
                message.descriptor.map { _ = close($0) }
                continue
            }
            handle(event, descriptor: message.descriptor)
        }
        lock.withLock { socketDescriptor = nil }
        onStatus(false)
        close(descriptor)
    }

    private func handle(_ event: FlowEvent, descriptor: Int32?) {
        let transport = event.transport ?? "TCP"
        switch event.action {
        case "blocked":
            client.endpoint(onError: { _ in })?
                .recordBlocked(event.app, host: event.host, ip: event.ip, transport: transport, process: event.process ?? "") { _ in }
        case "passed":
            client.endpoint(onError: { _ in })?
                .record(event.app, host: event.host, ip: event.ip, transport: transport, listed: false, tls: event.tls == true, process: event.process ?? "", flow: event.flow ?? 0) { _ in }
        case "detail":
            client.endpoint(onError: { _ in })?
                .recordDetail(flow: event.flow ?? 0, detail: event.detail ?? "") { _ in }
        case "usage":
            client.endpoint(onError: { _ in })?
                .recordUsage(event.app, up: event.up ?? 0, down: event.down ?? 0) { _ in }
        case "relay":
            guard let descriptor else { return }
            let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            let release = OneShot { handle.closeFile() }
            guard let vault = client.endpoint(onError: { _ in release.run() }) else { return release.run() }
            vault.relayHttps(event.app, host: event.host, ip: event.ip, port: Int(event.port ?? 443), transport: transport, bridgePort: Int(event.bridgePort ?? 0), process: event.process ?? "", client: handle) { _ in release.run() }
        default:
            descriptor.map { _ = close($0) }
        }
    }
}
