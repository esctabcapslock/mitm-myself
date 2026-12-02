import Foundation

final class VaultClient {
    private let connection: NSXPCConnection

    init(serviceRequirement: String) {
        precondition(!serviceRequirement.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        connection = NSXPCConnection(serviceName: "org.mitmmyself.Vault")
        connection.setCodeSigningRequirement(serviceRequirement)
        connection.remoteObjectInterface = NSXPCInterface(with: VaultEndpoint.self)
        connection.resume()
    }

    func endpoint(onError: @escaping @Sendable (any Error) -> Void) -> VaultEndpoint? {
        connection.remoteObjectProxyWithErrorHandler(onError) as? VaultEndpoint
    }

    deinit { connection.invalidate() }
}
