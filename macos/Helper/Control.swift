import Darwin
import Foundation
import Security
#if CONNECTION_DIAGNOSTICS
    import OSLog
#endif

#if !EMBED_HELPER_BUILD_IDENTIFIER
    private let helperBuildIdentifier = ""
#endif

/// Unix socket for the dashboard. Only the chosen user's process that satisfies the signing
/// requirement may connect. It receives flow events and, for inspected flows, the client socket.
final class ControlServer: @unchecked Sendable {
    private let path: String
    private let user: uid_t
    private let requirement: String
    private let settings: Settings
    private let packetTotals: (@Sendable () -> TunnelPacketTotals?)?
    private let setMonitoring: (@Sendable (Bool) -> Bool)?
    private let lock = NSLock()
    #if CONNECTION_DIAGNOSTICS
        private let log = Logger(subsystem: "org.mitmmyself", category: "connection-diagnostics")
    #endif
    private var current: Int32?
    private var queued: [FlowEvent] = []

    init(path: String, user: uid_t, requirement: String, settings: Settings,
         setMonitoring: (@Sendable (Bool) -> Bool)? = nil,
         packetTotals: (@Sendable () -> TunnelPacketTotals?)? = nil)
    {
        self.path = path
        self.user = user
        self.requirement = requirement
        self.settings = settings
        self.setMonitoring = setMonitoring
        self.packetTotals = packetTotals
    }

    var connected: Bool {
        lock.withLock { current != nil }
    }

    func start() -> Bool {
        unlink(path)
        let listener = socket(AF_UNIX, SOCK_STREAM, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        guard listener >= 0, path.utf8.count < MemoryLayout.size(ofValue: address.sun_path) else { return false }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listener, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bound == 0, chown(path, user, gid_t.max) == 0, chmod(path, 0o600) == 0, listen(listener, 4) == 0
        else { return false }
        Thread.detachNewThread { [self] in
            while true {
                let client = accept(listener, nil, nil)
                guard client >= 0 else {
                    pauseAfterAcceptFailure()
                    continue
                }
                guard authorized(client) else {
                    close(client)
                    continue
                }
                var enabled: Int32 = 1
                setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
                var timeout = timeval(tv_sec: 1, tv_usec: 0)
                setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
                Thread.detachNewThread { [self] in serve(client) }
            }
        }
        return true
    }

    private func authorized(_ client: Int32) -> Bool {
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(client, &uid, &gid) == 0, uid == user else { return false }
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        // LOCAL_PEERTOKEN at level SOL_LOCAL.
        guard getsockopt(client, 0, 0x006, &token, &length) == 0 else { return false }
        let attributes = [kSecGuestAttributeAudit: Data(bytes: &token, count: MemoryLayout<audit_token_t>.size)] as CFDictionary
        var code: SecCode?
        var requirementRef: SecRequirement?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(requirement as CFString, [], &requirementRef) == errSecSuccess,
              let requirementRef
        else { return false }
        return SecCodeCheckValidity(code, [], requirementRef) == errSecSuccess
    }

    private func serve(_ client: Int32) {
        lock.withLock {
            let old = current
            if let old {
                shutdown(old, SHUT_RDWR)
                _ = setMonitoring?(false)
            }
            _ = settings.update(blocked: nil, inspected: [], inspectionExceptions: nil)
            current = client
            while let event = queued.first, send(event, descriptor: nil, to: client) {
                queued.removeFirst()
            }
        }
        while let message = receiveMessage(on: client) {
            if let descriptor = message.descriptor {
                close(descriptor)
            }
            if let config = try? JSONDecoder().decode(ConfigMessage.self, from: message.payload) {
                lock.withLock {
                    if current == client {
                        if config.requestPacketTotals == true {
                            if let totals = packetTotals?(),
                               let data = try? JSONEncoder().encode(totals), !sendMessage(data, on: client)
                            {
                                shutdown(client, SHUT_RDWR)
                            }
                            return
                        }
                        if config.requestBuildIdentifier == true,
                           let data = try? JSONEncoder().encode(HelperBuildInfo(buildIdentifier: helperBuildIdentifier)),
                           !sendMessage(data, on: client)
                        {
                            shutdown(client, SHUT_RDWR)
                        }
                        _ = settings.update(blocked: config.blocked, inspected: config.inspected, inspectionExceptions: config.inspectionExceptions)
                        if let setMonitoring, let requested = config.monitoring {
                            let active = setMonitoring(requested)
                            sendMonitoringState(active: active, failed: requested && !active, to: client)
                        } else if setMonitoring != nil, config.requestBuildIdentifier == true {
                            sendMonitoringState(active: false, failed: false, to: client)
                        }
                    }
                }
            }
        }
        lock.withLock {
            if current == client {
                _ = settings.update(blocked: nil, inspected: [], inspectionExceptions: nil)
                _ = setMonitoring?(false)
                current = nil
            }
        }
        close(client)
    }

    private func sendMonitoringState(active: Bool, failed: Bool, to client: Int32) {
        let state = MonitoringState(monitoringActive: active, monitoringStartFailed: failed)
        if let data = try? JSONEncoder().encode(state), !sendMessage(data, on: client) {
            shutdown(client, SHUT_RDWR)
        }
    }

    private func send(_ event: FlowEvent, descriptor: Int32?, to client: Int32) -> Bool {
        guard let data = try? JSONEncoder().encode(event) else { return false }
        guard sendMessage(data, descriptor: descriptor, on: client) else {
            #if CONNECTION_DIAGNOSTICS
                log.error("Helper control socket write failed; disconnecting dashboard")
            #endif
            shutdown(client, SHUT_RDWR)
            return false
        }
        return true
    }

    /// Delivers an event. Events without a descriptor wait (up to 256) while the dashboard is away.
    /// Returns false if a descriptor could not be delivered.
    func publish(_ event: FlowEvent, descriptor: Int32? = nil) -> Bool {
        lock.withLock {
            if let client = current {
                return send(event, descriptor: descriptor, to: client)
            }
            guard descriptor == nil else { return false }
            if queued.count >= 256 {
                queued.removeFirst()
            }
            queued.append(event)
            return true
        }
    }
}
