import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

enum VaultTouchID {
    private struct Envelope: Codable {
        let version: Int
        let privateKey: Data
        let peerPublicKey: Data
        let sealedKey: Data
    }

    private static func context() -> LAContext? {
        let context = LAContext()
        guard SecureEnclave.isAvailable,
              context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              context.biometryType == .touchID
        else { return nil }
        context.localizedFallbackTitle = ""
        context.localizedReason = String(localized: "Unlock the Vault with Touch ID")
        return context
    }

    static var isAvailable: Bool {
        context() != nil
    }

    private static func file(in directory: URL) -> URL {
        directory.appendingPathComponent("vault.touchid")
    }

    static func isEnabled(in directory: URL) -> Bool {
        FileManager.default.fileExists(atPath: file(in: directory).path)
    }

    static func disable(in directory: URL) -> Bool {
        do {
            try FileManager.default.removeItem(at: file(in: directory))
            return true
        } catch let error as CocoaError where error.code == .fileNoSuchFile {
            return true
        } catch {
            return false
        }
    }

    static func enroll(databaseKey: Data, in directory: URL) -> Bool {
        guard let context = context(),
              let access = SecAccessControlCreateWithFlags(
                  nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil
              )
        else { return false }
        defer { context.invalidate() }

        let temporary = directory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: temporary) }
        do {
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access, authenticationContext: context)
            let peer = P256.KeyAgreement.PrivateKey()
            let wrappingKey = try derive(key, peer: peer.publicKey)
            let box = try AES.GCM.seal(databaseKey, using: wrappingKey)
            guard let sealed = box.combined else { return false }
            let envelope = Envelope(version: 1, privateKey: key.dataRepresentation,
                                    peerPublicKey: peer.publicKey.rawRepresentation, sealedKey: sealed)
            try JSONEncoder().encode(envelope).write(to: temporary, options: .withoutOverwriting)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: temporary.path)
            return rename(temporary.path, file(in: directory).path) == 0
        } catch {
            return false
        }
    }

    static func unwrap(in directory: URL) -> Data? {
        guard let context = context(), let input = try? FileHandle(forReadingFrom: file(in: directory)) else { return nil }
        defer {
            context.invalidate()
            try? input.close()
        }
        do {
            guard let bytes = try input.read(upToCount: 4097), bytes.count <= 4096 else { return nil }
            let envelope = try JSONDecoder().decode(Envelope.self, from: bytes)
            guard envelope.version == 1, envelope.sealedKey.count == 60 else { return nil }
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: envelope.privateKey, authenticationContext: context
            )
            let peer = try P256.KeyAgreement.PublicKey(rawRepresentation: envelope.peerPublicKey)
            let wrappingKey = try derive(key, peer: peer)
            let box = try AES.GCM.SealedBox(combined: envelope.sealedKey)
            return try AES.GCM.open(box, using: wrappingKey)
        } catch {
            return nil
        }
    }

    private static func derive(_ key: SecureEnclave.P256.KeyAgreement.PrivateKey,
                               peer: P256.KeyAgreement.PublicKey) throws -> SymmetricKey
    {
        try key.sharedSecretFromKeyAgreement(with: peer)
            .hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(),
                                     sharedInfo: Data("org.mitmmyself.Vault.TouchID.v1".utf8), outputByteCount: 32)
    }
}
