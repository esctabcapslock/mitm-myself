import CryptoKit
import Foundation

enum PassphraseVault {
    private static let version: UInt8 = 1
    private static let saltSize = 16
    private static let envelopeSize = 1 + saltSize + 12 + 32 + 16

    private static func location() -> (directory: URL, service: String)? {
        guard let service = Bundle.main.bundleIdentifier,
              let base = try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                      appropriateFor: nil, create: true)
        else { return nil }
        return (base.appendingPathComponent(service, isDirectory: true), service)
    }

    static func accessState() -> VaultAccessState? {
        guard let (directory, _) = location() else { return nil }
        let files = FileManager.default
        let password: VaultPasswordState = if files.fileExists(atPath: directory.appendingPathComponent("vault.key").path) {
            .unlock
        } else {
            files.fileExists(atPath: directory.appendingPathComponent("vault.db").path) ? .migrate : .setup
        }
        return VaultAccessState(password: password, touchIDEnabled: VaultTouchID.isEnabled(in: directory),
                                touchIDAvailable: VaultTouchID.isAvailable)
    }

    static var touchIDEnabled: Bool {
        guard let (directory, _) = location() else { return false }
        return VaultTouchID.isEnabled(in: directory)
    }

    static func disableTouchID() -> Bool {
        guard let (directory, _) = location() else { return false }
        return VaultTouchID.disable(in: directory)
    }

    static func openWithTouchID() -> OpaquePointer? {
        guard let (directory, _) = location() else { return nil }
        return openWithTouchID(directory: directory)
    }

    static func openWithTouchID(directory: URL) -> OpaquePointer? {
        let database = directory.appendingPathComponent("vault.db")
        let envelope = directory.appendingPathComponent("vault.key")
        let files = FileManager.default
        guard files.fileExists(atPath: database.path), files.fileExists(atPath: envelope.path),
              var key = VaultTouchID.unwrap(in: directory)
        else { return nil }
        defer { key.resetBytes(in: key.indices) }
        return openDatabase(database, key: key)
    }

    static func reset() -> Bool {
        guard let (directory, _) = location() else { return false }
        return reset(directory: directory)
    }

    static func reset(directory: URL) -> Bool {
        do {
            try FileManager.default.removeItem(at: directory)
            return true
        } catch let error as CocoaError where error.code == .fileNoSuchFile {
            return true
        } catch {
            return false
        }
    }

    static func open(password: Data, setup: Bool, enableTouchID: Bool) -> (handle: OpaquePointer?, enrollmentFailed: Bool) {
        guard let (directory, service) = location() else { return (nil, false) }
        var enrollmentFailed = false
        let handle = open(password: password, setup: setup, directory: directory, legacyService: service) { key in
            if enableTouchID {
                enrollmentFailed = !VaultTouchID.enroll(databaseKey: key, in: directory)
            }
        }
        return (handle, enrollmentFailed)
    }

    static func open(password: Data, setup: Bool, directory: URL, legacyService: String? = nil,
                     onOpen: (Data) -> Void = { _ in }) -> OpaquePointer?
    {
        guard (1 ... 1024).contains(password.count), !setup || password.count >= 12 else { return nil }
        let database = directory.appendingPathComponent("vault.db")
        let envelope = directory.appendingPathComponent("vault.key")
        if !setup {
            guard let file = try? FileHandle(forReadingFrom: envelope) else { return nil }
            defer { try? file.close() }
            guard let bytes = try? file.read(upToCount: envelopeSize + 1), bytes.count == envelopeSize,
                  bytes.first == version,
                  let wrappingKey = derive(password, salt: Data(bytes.dropFirst().prefix(saltSize))),
                  let box = try? AES.GCM.SealedBox(combined: bytes.dropFirst(saltSize + 1)),
                  var key = try? AES.GCM.open(box, using: wrappingKey, authenticating: bytes.prefix(saltSize + 1))
            else { return nil }
            defer { key.resetBytes(in: key.indices) }
            guard let handle = openDatabase(database, key: key) else { return nil }
            onOpen(key)
            return handle
        }
        guard !FileManager.default.fileExists(atPath: envelope.path) else { return nil }
        return initialize(password: password, legacyService: legacyService, database: database, envelope: envelope, onOpen: onOpen)
    }

    private static func initialize(password: Data, legacyService: String?, database: URL, envelope: URL,
                                   onOpen: (Data) -> Void) -> OpaquePointer?
    {
        let files = FileManager.default
        let directory = envelope.deletingLastPathComponent()
        var key = randomBytes(32)
        defer { key.resetBytes(in: key.indices) }
        let existing = files.fileExists(atPath: database.path)
        if existing {
            guard let legacyService else { return nil }
            let loaded = key.withUnsafeMutableBytes { buffer in
                macos_vault_legacy_key(legacyService, buffer.bindMemory(to: UInt8.self).baseAddress)
            }
            guard loaded else { return nil }
        }
        let salt = randomBytes(saltSize)
        let header = Data([version]) + salt
        guard let wrappingKey = derive(password, salt: salt),
              let box = try? AES.GCM.seal(key, using: wrappingKey, authenticating: header),
              let sealed = box.combined
        else { return nil }

        let old = existing ? openDatabase(database, key: key) : nil
        guard !existing || old != nil else { return nil }
        let temporary = directory.appendingPathComponent(UUID().uuidString)
        defer { try? files.removeItem(at: temporary) }
        do {
            try files.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try (header + sealed).write(to: temporary, options: .withoutOverwriting)
            try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: temporary.path)
            try files.linkItem(at: temporary, to: envelope)
        } catch {
            vault_free(old)
            return nil
        }
        guard let handle = old ?? openDatabase(database, key: key) else { return nil }
        onOpen(key)
        return handle
    }

    private static func openDatabase(_ url: URL, key: Data) -> OpaquePointer? {
        key.withUnsafeBytes { vault_open(url.path, $0.bindMemory(to: UInt8.self).baseAddress) }
    }

    private static func randomBytes(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0 ..< count).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }

    private static func derive(_ password: Data, salt: Data) -> SymmetricKey? {
        var key = Data(count: 32)
        defer { key.resetBytes(in: key.indices) }
        let success = password.withUnsafeBytes { passwordBytes in
            salt.withUnsafeBytes { saltBytes in
                key.withUnsafeMutableBytes { output in
                    vault_derive_key(passwordBytes.bindMemory(to: UInt8.self).baseAddress, password.count,
                                     saltBytes.bindMemory(to: UInt8.self).baseAddress,
                                     output.bindMemory(to: UInt8.self).baseAddress)
                }
            }
        }
        return success ? SymmetricKey(data: key) : nil
    }
}
