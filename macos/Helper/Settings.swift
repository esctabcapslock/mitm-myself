import Darwin
import Foundation

/// Blocked domains and IP addresses, and inspected apps. Blocked domains are also saved in a root-only file so
/// blocking continues while the dashboard is closed. Inspected apps are re-sent on every connect.
final class Settings: @unchecked Sendable {
    private let lock = NSLock()
    private var blocked: Set<String> = []
    private var inspected: Set<String> = []
    private var inspectionExceptions: Set<String>?
    private let file: URL?

    init(directory: URL) {
        file = directory.appendingPathComponent("settings.json")
        if let file, let data = try? Data(contentsOf: file),
           let stored = try? JSONDecoder().decode([String: [String]].self, from: data),
           let names = stored["blocked"], Self.validDomains(names)
        {
            blocked = Set(names)
        }
    }

    private static func validDomains(_ names: [String]) -> Bool {
        names.count <= 1024 && names.allSatisfy {
            canonicalAddress($0) != nil
                || ($0.utf8.count <= 253 && $0.contains(".") && !$0.hasSuffix(".") && $0 == $0.lowercased())
        }
    }

    /// The numeric form of an IPv4 or IPv6 address, or nil if the text is not one.
    static func canonicalAddress(_ text: String) -> String? {
        var v4 = in_addr()
        var v6 = in6_addr()
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_pton(AF_INET, text, &v4) == 1 {
            return inet_ntop(AF_INET, &v4, &buffer, socklen_t(buffer.count)).map { String(cString: $0) }
        }
        if inet_pton(AF_INET6, text, &v6) == 1 {
            return inet_ntop(AF_INET6, &v6, &buffer, socklen_t(buffer.count)).map { String(cString: $0) }
        }
        return nil
    }

    /// Replaces the lists that are present. Returns false and changes nothing if any is invalid.
    func update(blocked names: [String]?, inspected apps: [String]?, inspectionExceptions exceptions: [String]?) -> Bool {
        let cleaned = names?.map { Self.canonicalAddress($0) ?? $0.lowercased() }
        if let cleaned, !Self.validDomains(cleaned) {
            return false
        }
        if let apps, apps.count > 64 || !apps.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 255 }) {
            return false
        }
        if let exceptions, exceptions.count > 64 || !exceptions.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 255 }) {
            return false
        }
        lock.withLock {
            if let cleaned {
                blocked = Set(cleaned)
                save()
            }
            if let apps {
                inspected = Set(apps)
                inspectionExceptions = exceptions.map(Set.init)
            }
        }
        return true
    }

    private func save() {
        guard let file, let data = try? JSONEncoder().encode(["blocked": blocked.sorted()]) else { return }
        try? FileManager.default.createDirectory(
            at: file.deletingLastPathComponent(), withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try? data.write(to: file, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    /// Matches the host and any parent domain that keeps at least two labels.
    func isBlocked(_ host: String) -> Bool {
        let labels = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")).split(separator: ".")
        guard labels.count >= 2 else { return false }
        return lock.withLock {
            !blocked.isEmpty && (0 ... labels.count - 2).contains { blocked.contains(labels[$0...].joined(separator: ".")) }
        }
    }

    /// Matches a destination address listed in the blocklist.
    func isBlockedAddress(_ address: String) -> Bool {
        guard let canonical = Self.canonicalAddress(address) else { return false }
        return lock.withLock { blocked.contains(canonical) }
    }

    func isInspected(_ app: String, pid: pid_t) -> Bool {
        // An unidentified process can be the Vault opening its upstream connection.
        guard app != unknownAppIdentifier else { return false }
        let (exceptions, explicitlyInspected) = lock.withLock { (inspectionExceptions, inspected.contains(app)) }
        guard let exceptions else { return explicitlyInspected }
        if exceptions.isEmpty {
            return true
        }
        return !exceptions.contains(app) && exceptions.isDisjoint(with: enclosingAppIdentifiers(pid: pid))
    }
}
