import Foundation

final class VaultClient {
    private let connection: NSXPCConnection

    /// `onInterruption` runs when the vault process exits, for example after a crash. macOS
    /// starts a new one on the next call, and it starts locked.
    init(serviceRequirement: String, onInterruption: @escaping @Sendable () -> Void = {}) {
        precondition(!serviceRequirement.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        connection = NSXPCConnection(serviceName: "org.mitmmyself.Vault")
        connection.setCodeSigningRequirement(serviceRequirement)
        connection.remoteObjectInterface = NSXPCInterface(with: VaultEndpoint.self)
        connection.interruptionHandler = onInterruption
        connection.resume()
    }

    func endpoint(onError: @escaping @Sendable (any Error) -> Void) -> VaultEndpoint? {
        connection.remoteObjectProxyWithErrorHandler(onError) as? VaultEndpoint
    }

    deinit { connection.invalidate() }
}
