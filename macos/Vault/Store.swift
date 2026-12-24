import Foundation
#if CONNECTION_DIAGNOSTICS
    import OSLog
#endif

/// The open vault. One queue serializes the engine handle; each relay runs on its own thread.
final class Store: @unchecked Sendable {
    private let queue = DispatchQueue(label: "org.mitmmyself.vault")
    private var handle: OpaquePointer?
    private var roots: String?
    /// Bounds queued dashboard commands; relays and connection events have no limit.
    private let commands = DispatchSemaphore(value: 32)
    #if CONNECTION_DIAGNOSTICS
        private let log = Logger(subsystem: "org.mitmmyself", category: "connection-diagnostics")
    #endif
    deinit { vault_free(handle) }

    private var generation = 0
    private var historyGeneration = 0
    private var owner: UUID?
    private var activeRelays: [UUID: Int32] = [:]

    func unlock(owner: UUID, open: @escaping @Sendable () -> (OpaquePointer?, Bool),
                reply: @escaping @Sendable (Data?) -> Void)
    {
        guard commands.wait(timeout: .now()) == .success else { return reply(nil) }
        queue.async {
            defer { self.commands.signal() }
            guard self.owner == nil || self.owner == owner else { return reply(nil) }
            let (handle, enrollmentFailed) = open()
            guard let opened = handle else { return reply(nil) }
            guard let result = vault_command(opened, "inspectionExceptions", [123, 125], 2) else {
                vault_free(opened)
                return reply(nil)
            }
            defer { vault_release(result) }
            guard let certificate = vault_command(opened, "certificate", [123, 125], 2) else {
                vault_free(opened)
                return reply(nil)
            }
            defer { vault_release(certificate) }
            let publicCertificate = try? JSONDecoder().decode(String?.self, from: Data(String(cString: certificate).utf8))
            let inspectionExceptions = try? JSONDecoder().decode(String?.self, from: Data(String(cString: result).utf8))
            let response = VaultUnlockResult(inspectionExceptions: inspectionExceptions, publicCertificate: publicCertificate,
                                             touchIDEnabled: PassphraseVault.touchIDEnabled,
                                             enrollmentFailed: enrollmentFailed)
            guard let encoded = try? JSONEncoder().encode(response) else {
                vault_free(opened)
                return reply(nil)
            }
            vault_free(self.handle)
            self.handle = opened
            self.owner = owner
            self.generation += 1
            reply(encoded)
        }
    }

    func disableTouchID(owner: UUID, reply: @escaping @Sendable (Bool) -> Void) {
        queue.async {
            guard self.owner == owner else { return reply(false) }
            reply(PassphraseVault.disableTouchID())
        }
    }

    func lock(owner: UUID, reply: @escaping @Sendable (Bool) -> Void) {
        queue.async {
            if self.owner == owner {
                for descriptor in self.activeRelays.values {
                    shutdown(descriptor, SHUT_RDWR)
                }
                vault_free(self.handle)
                self.handle = nil
                self.owner = nil
                self.generation += 1
            }
            reply(self.owner == nil)
        }
    }

    func reset(reply: @escaping @Sendable (Bool) -> Void) {
        queue.async {
            guard self.handle == nil else { return reply(false) }
            reply(PassphraseVault.reset())
        }
    }

    /// Adds a connection row when its request is captured and remembers the row, so the end of the exchange finishes the same row.
    private final class EarlyRow: @unchecked Sendable {
        var id: Int64 = -1
        /// Origin IP, host, hits, and request preview.
        var record: (String, String, Int64, String) -> Void = { _, _, _, _ in }
        /// Why the relay ended before the engine could record it.
        var reason = ""
    }

    private struct Exchange: @unchecked Sendable {
        let pointer: OpaquePointer
    }

    private static func cancellationDescriptors(client: Int32, udp: Bool) -> (signal: Int32, peer: Int32)? {
        if udp {
            var pair = [Int32](repeating: -1, count: 2)
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { return nil }
            return (pair[0], pair[1])
        }
        let descriptor = dup(client)
        return descriptor < 0 ? nil : (descriptor, -1)
    }

    /// Relays an inspected connection on a background queue and saves its metadata.
    func relay(owner: UUID, app: String, host: String, ip: String, port: UInt16, transport: String, bridgePort: UInt16, process: String, client: FileHandle,
               reply: @escaping @Sendable (Bool) -> Void)
    {
        queue.async { () in
            guard self.owner == owner, let handle = self.handle,
                  let base = try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                          appropriateFor: nil, create: true),
                  let roots = self.roots ?? writeSystemRoots(to: base),
                  let pointer = vault_prepare_https(handle, app, host, port, process)
            else {
                client.closeFile()
                return reply(false)
            }
            let generation = self.generation
            let historyGeneration = self.historyGeneration
            self.roots = roots
            let exchange = Exchange(pointer: pointer)
            let udp = transport == "UDP"
            guard let cancellation = Self.cancellationDescriptors(client: client.fileDescriptor, udp: udp) else {
                vault_free_https(exchange.pointer)
                client.closeFile()
                return reply(false)
            }
            let early = EarlyRow()
            early.record = { ip, seenHost, hits, body in
                self.queue.sync { () in
                    guard generation == self.generation, historyGeneration == self.historyGeneration,
                          let handle = self.handle else { return }
                    early.id = vault_record_early(handle, app, seenHost, ip, hits, body, process)
                }
            }
            let relay = UUID()
            self.activeRelays[relay] = cancellation.signal
            // Relays can last minutes; a thread each keeps them from starving Dispatch's pool.
            Thread.detachNewThread {
                let relayed: Bool = {
                    if udp {
                        return ip.withCString { address in
                            roots.withCString {
                                vault_relay_http3(exchange.pointer, client.fileDescriptor, cancellation.peer, bridgePort, address, $0)
                            }
                        }
                    }
                    let origin: Int32
                    switch connectTCP(ip: ip, port: port) {
                    case let .success(socket):
                        origin = socket
                    case let .failure(failure):
                        early.reason = failure.reason
                        return false
                    }
                    defer { close(origin) }
                    let context = Unmanaged.passRetained(early)
                    defer { context.release() }
                    let seen: VaultRequestSeen = { context, address, seenHost, hits, body in
                        guard let context, let address, let seenHost, let body else { return }
                        Unmanaged<EarlyRow>.fromOpaque(context).takeUnretainedValue()
                            .record(String(cString: address), String(cString: seenHost), hits, String(cString: body))
                    }
                    return roots.withCString {
                        vault_relay_https(exchange.pointer, client.fileDescriptor, origin, $0, seen, context.toOpaque())
                    }
                }()
                client.closeFile()
                if cancellation.peer >= 0 {
                    close(cancellation.peer)
                }
                self.queue.async {
                    self.activeRelays.removeValue(forKey: relay)
                    close(cancellation.signal)
                    if generation == self.generation, historyGeneration == self.historyGeneration,
                       let handle = self.handle, !vault_save_https(handle, exchange.pointer, early.id)
                    {
                        _ = self.command("recordInspectionFailed", [
                            "app": app, "host": host, "ip": ip, "proto": transport, "listed": "0", "process": process,
                            "reason": early.reason,
                        ], handle: handle)
                    }
                    vault_free_https(exchange.pointer)
                    reply(relayed)
                }
            }
        }
    }

    func run(_ operation: String, _ fields: [String: String] = [:], owner: UUID? = nil,
             reply: @escaping @Sendable (Data?) -> Void)
    {
        guard commands.wait(timeout: .now()) == .success else { return reply(nil) }
        queue.async {
            defer { self.commands.signal() }
            guard owner == nil || self.owner == owner, let handle = self.handle,
                  let data = self.command(operation, fields, handle: handle)
            else { return reply(nil) }
            if operation == "clearHistory" {
                self.historyGeneration += 1
            }
            reply(data)
        }
    }

    /// Saves a connection event from the helper. These arrive in bursts and are not repeated, so
    /// none is turned away.
    func record(_ operation: String, _ fields: [String: String], reply: @escaping @Sendable (Bool) -> Void) {
        queue.async {
            guard let handle = self.handle else { return reply(false) }
            reply(self.command(operation, fields, handle: handle) != nil)
        }
    }

    private func command(_ operation: String, _ fields: [String: String], handle: OpaquePointer) -> Data? {
        guard let input = try? JSONEncoder().encode(fields),
              let result = input.withUnsafeBytes({ buffer in
                  operation.withCString {
                      vault_command(handle, $0, buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count)
                  }
              })
        else { return nil }
        defer { vault_release(result) }
        return Data(String(cString: result).utf8)
    }
}
