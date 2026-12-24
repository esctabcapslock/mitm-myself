import Foundation
import LocalAuthentication

/// One dashboard connection: checks its arguments, asks for authentication, and calls the store.
final class Session: NSObject, VaultEndpoint {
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
