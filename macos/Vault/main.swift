import Foundation
import LocalAuthentication
import Security
#if CONNECTION_DIAGNOSTICS
    import OSLog
#endif

private final class Store: @unchecked Sendable {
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

private final class Session: NSObject, VaultEndpoint {
    let id = UUID()
    let store: Store
    init(store: Store) {
        self.store = store
    }

    func reset(reply: @escaping @Sendable (Bool) -> Void) {
        authorize("Delete the contents of the vault") { [store] allowed in
            guard allowed else { return reply(false) }
            store.reset(reply: reply)
        }
    }

    func accessState(reply: @escaping @Sendable (Data?) -> Void) {
        guard let state = PassphraseVault.accessState() else { return reply(nil) }
        reply(try? JSONEncoder().encode(state))
    }

    func unlock(_ password: Data, setup: Bool, enableTouchID: Bool, reply: @escaping @Sendable (Data?) -> Void) {
        store.unlock(owner: id, open: {
            PassphraseVault.open(password: password, setup: setup, enableTouchID: enableTouchID)
        }, reply: reply)
    }

    func unlockWithTouchID(reply: @escaping @Sendable (Data?) -> Void) {
        store.unlock(owner: id, open: { (PassphraseVault.openWithTouchID(), false) }, reply: reply)
    }

    func disableTouchID(reply: @escaping @Sendable (Bool) -> Void) {
        store.disableTouchID(owner: id, reply: reply)
    }

    func lock(reply: @escaping @Sendable (Bool) -> Void) {
        store.lock(owner: id, reply: reply)
    }

    private func authorize(_ reason: String.LocalizationValue, then: @escaping @Sendable (Bool) -> Void) {
        let prompt = String(localized: reason)
        Task {
            let context = LAContext()
            let allowed = await (try? context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: prompt)) == true
            context.invalidate()
            then(allowed)
        }
    }

    func certificate(reply: @escaping @Sendable (Data?) -> Void) {
        authorize("View the local certificate") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("certificate", reply: reply)
        }
    }

    func createCertificate(reply: @escaping @Sendable (Data?) -> Void) {
        authorize("Create a local certificate authority") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("createCertificate", reply: reply)
        }
    }

    func rotateCertificate(reply: @escaping @Sendable (Data?) -> Void) {
        authorize("Replace the local certificate authority") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("rotateCertificate", reply: reply)
        }
    }

    func removeCertificate(reply: @escaping @Sendable (Data?) -> Void) {
        authorize("Remove the local certificate authority") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("removeCertificate", reply: reply)
        }
    }

    func snapshot(reply: @escaping @Sendable (Data?) -> Void) {
        store.run("snapshot", owner: id, reply: reply)
    }

    func clearHistory(reply: @escaping @Sendable (Bool) -> Void) {
        store.run("clearHistory", owner: id) { reply($0 != nil) }
    }

    func rules(reply: @escaping @Sendable (Data?) -> Void) {
        authorize("View inspection rules") { [store] allowed in
            if allowed {
                store.run("rules", reply: reply)
            } else {
                reply(nil)
            }
        }
    }

    func saveRules(_ rules: String, reply: @escaping @Sendable (Bool) -> Void) {
        guard rules.utf8.count <= 8192 else { return reply(false) }
        authorize("Change inspection rules") { [store] allowed in
            guard allowed else { return reply(false) }
            store.run("saveRules", ["rules": rules]) { reply($0 != nil) }
        }
    }

    func blockedDomains(reply: @escaping @Sendable (Data?) -> Void) {
        authorize("View blocked domains") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("blockedDomains", reply: reply)
        }
    }

    func saveBlockedDomains(_ domains: String, reply: @escaping @Sendable (Data?) -> Void) {
        guard domains.utf8.count <= 65536 else { return reply(nil) }
        authorize("Change blocked domains") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("saveBlockedDomains", ["domains": domains], reply: reply)
        }
    }

    func recordBlocked(_ app: String, host: String, ip: String, transport: String, process: String,
                       reply: @escaping @Sendable (Bool) -> Void)
    {
        store.record("recordBlocked", ["app": app, "host": host, "ip": ip, "proto": transport,
                                       "listed": "0", "process": process], reply: reply)
    }

    func blockDomain(_ domain: String, reply: @escaping @Sendable (Data?) -> Void) {
        guard domain.utf8.count <= 253 else { return reply(nil) }
        authorize("Change blocked domains") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("blockDomain", ["domain": domain], reply: reply)
        }
    }

    func flowBody(_ id: UInt64, reply: @escaping @Sendable (Data?) -> Void) {
        store.run("flowBody", ["id": String(id)], owner: self.id, reply: reply)
    }

    func recordDetail(flow: UInt64, detail: String, reply: @escaping @Sendable (Bool) -> Void) {
        guard flow != 0 else { return reply(false) }
        store.record("recordDetail", ["flow": String(flow), "detail": detail], reply: reply)
    }

    func recordUsage(_ app: String, up: UInt64, down: UInt64,
                     reply: @escaping @Sendable (Bool) -> Void)
    {
        store.record("recordUsage", ["app": app, "up": String(up), "down": String(down)], reply: reply)
    }

    func replacements(reply: @escaping @Sendable (Data?) -> Void) {
        authorize("View replacement rules") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("replacements", reply: reply)
        }
    }

    func saveReplacements(_ rules: String, reply: @escaping @Sendable (Data?) -> Void) {
        guard rules.utf8.count <= 8192 else { return reply(nil) }
        authorize("Change replacement rules") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("saveReplacements", ["rules": rules], reply: reply)
        }
    }

    func inspectionExceptions(reply: @escaping @Sendable (Data?) -> Void) {
        authorize("View inspected apps") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("inspectionExceptions", reply: reply)
        }
    }

    func saveInspectionExceptions(_ apps: String, reply: @escaping @Sendable (Data?) -> Void) {
        guard apps.utf8.count <= 65536 else { return reply(nil) }
        authorize("Change inspected apps") { [store] allowed in
            guard allowed else { return reply(nil) }
            store.run("saveInspectionExceptions", ["apps": apps], reply: reply)
        }
    }

    func relayHttps(_ app: String, host: String, ip: String, port: Int, transport: String, bridgePort: Int, process: String, client: FileHandle,
                    reply: @escaping @Sendable (Bool) -> Void)
    {
        guard (1 ... 65535).contains(port), app.utf8.count <= 512, host.utf8.count <= 253,
              !ip.isEmpty, ip.utf8.count <= 64,
              transport == "TCP" || (transport == "UDP" && (1 ... 65535).contains(bridgePort))
        else {
            client.closeFile()
            return reply(false)
        }
        store.relay(owner: id, app: app, host: host, ip: ip, port: UInt16(port), transport: transport, bridgePort: UInt16(clamping: bridgePort), process: process, client: client, reply: reply)
    }

    func updateDomains(_ source: String, reply: @escaping @Sendable (Bool) -> Void) {
        guard source.utf8.count <= 2_097_152 else { return reply(false) }
        store.run("updateDomains", ["source": source]) { reply($0 != nil) }
    }

    func record(_ app: String, host: String, ip: String, transport: String,
                listed: Bool, tls: Bool, process: String, flow: UInt64, reply: @escaping @Sendable (Bool) -> Void)
    {
        store.record("record", ["app": app, "host": host, "ip": ip, "proto": transport,
                                "listed": listed ? "1" : "0", "tls": tls ? "1" : "0", "process": process,
                                "flow": String(flow)], reply: reply)
    }

    func recordInspected(_ app: String, host: String, ip: String, transport: String,
                         listed: Bool, request: Data, reply: @escaping @Sendable (Bool) -> Void)
    {
        guard request.count <= 65536, let text = String(data: request, encoding: .utf8) else {
            return reply(false)
        }
        store.record("recordInspected", ["app": app, "host": host, "ip": ip, "proto": transport,
                                         "listed": listed ? "1" : "0", "request": text], reply: reply)
    }
}

private final class Listener: NSObject, NSXPCListenerDelegate {
    private let store = Store()
    private func clientRequirement() -> String? {
        guard let configured = Bundle.main.object(forInfoDictionaryKey: "VaultClientRequirement") as? String,
              !configured.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else { return nil }
        guard configured == "@enclosing-app" else { return configured }
        let host = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        guard host.pathExtension == "app" else { return nil }
        var code: SecStaticCode?
        var requirement: SecRequirement?
        var text: CFString?
        guard SecStaticCodeCreateWithPath(host as CFURL, [], &code) == errSecSuccess, let code,
              SecCodeCopyDesignatedRequirement(code, [], &requirement) == errSecSuccess, let requirement,
              SecRequirementCopyString(requirement, [], &text) == errSecSuccess, let text
        else { return nil }
        return text as String
    }

    func listener(_: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard let requirement = clientRequirement() else { return false }
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface = NSXPCInterface(with: VaultEndpoint.self)
        let session = Session(store: store)
        let owner = session.id
        connection.exportedObject = session
        connection.invalidationHandler = { [store] in store.lock(owner: owner) { _ in } }
        connection.resume()
        return true
    }
}

raiseFileLimit()
/// A panic's message is kept for the app, which shows why the vault stopped.
let supportFolder = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/mitm-myself")
try? FileManager.default.createDirectory(at: supportFolder, withIntermediateDirectories: true)
supportFolder.appendingPathComponent("vault-exit.txt").path.withCString { vault_record_panics($0) }
let listener = NSXPCListener.service()
private let delegate = Listener()
listener.delegate = delegate
listener.resume()
