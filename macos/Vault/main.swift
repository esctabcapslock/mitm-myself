import Foundation
import LocalAuthentication

private enum VaultError: Error {
    case invalidConfiguration, storeUnavailable
}

private final class Store: @unchecked Sendable {
    private let queue = DispatchQueue(label: "org.mitmmyself.vault")
    private var handle: OpaquePointer?
    private let pending = DispatchSemaphore(value: 128)
    deinit { vault_free(handle) }

    private func open() throws -> OpaquePointer {
        if let handle {
            return handle
        }
        guard let service = Bundle.main.bundleIdentifier else { throw VaultError.invalidConfiguration }
        let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                               appropriateFor: nil, create: true)
        guard let opened = macos_vault_open(base.path, service) else { throw VaultError.storeUnavailable }
        handle = opened
        return opened
    }

    func run(_ operation: String, _ fields: [String: String] = [:],
             reply: @escaping @Sendable (Data?) -> Void)
    {
        guard pending.wait(timeout: .now()) == .success else { return reply(nil) }
        queue.async {
            defer { self.pending.signal() }
            guard let handle = try? self.open(),
                  let input = try? JSONEncoder().encode(fields),
                  let result = input.withUnsafeBytes({ buffer in
                      operation.withCString {
                          vault_command(handle, $0, buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count)
                      }
                  }) else { return reply(nil) }
            defer { vault_release(result) }
            reply(Data(String(cString: result).utf8))
        }
    }
}

private final class Session: NSObject, VaultEndpoint {
    let store: Store
    init(store: Store) {
        self.store = store
    }

    private func authorize(_ reason: String, then: @escaping @Sendable (Bool) -> Void) {
        Task {
            let context = LAContext()
            let allowed = await (try? context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) == true
            context.invalidate()
            then(allowed)
        }
    }

    func snapshot(reply: @escaping @Sendable (Data?) -> Void) {
        authorize("View detailed network records") { [store] allowed in
            if allowed {
                store.run("snapshot", reply: reply)
            } else {
                reply(nil)
            }
        }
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
        authorize("Change inspection rules") { [store] allowed in
            guard allowed else { return reply(false) }
            store.run("saveRules", ["rules": rules]) { reply($0 != nil) }
        }
    }

    func record(_ app: String, host: String, ip: String, transport: String,
                listed: Bool, reply: @escaping @Sendable (Bool) -> Void)
    {
        store.run("record", ["app": app, "host": host, "ip": ip, "proto": transport,
                             "listed": listed ? "1" : "0"]) { reply($0 != nil) }
    }
}

private final class Listener: NSObject, NSXPCListenerDelegate {
    private let store = Store()
    func listener(_: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard let requirement = Bundle.main.object(forInfoDictionaryKey: "VaultClientRequirement") as? String,
              !requirement.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface = NSXPCInterface(with: VaultEndpoint.self)
        connection.exportedObject = Session(store: store)
        connection.resume()
        return true
    }
}

let listener = NSXPCListener.service()
private let delegate = Listener()
listener.delegate = delegate
listener.resume()
