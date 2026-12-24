import Foundation
import Security

/// Accepts connections from the enclosing app only, by its code signature.
final class Listener: NSObject, NSXPCListenerDelegate {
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
