import Foundation

enum VaultPasswordState: Int, Codable {
    case setup, unlock, migrate

    var requiresSetup: Bool {
        self != .unlock
    }
}

struct VaultAccessState: Codable {
    let password: VaultPasswordState
    let touchIDEnabled: Bool
    let touchIDAvailable: Bool
}

struct VaultUnlockResult: Codable {
    let inspectionExceptions: String?
    let publicCertificate: String?
    let touchIDEnabled: Bool
    let enrollmentFailed: Bool
}

@objc protocol VaultEndpoint {
    func reset(reply: @escaping @Sendable (Bool) -> Void)
    func accessState(reply: @escaping @Sendable (Data?) -> Void)
    func unlock(_ password: Data, setup: Bool, enableTouchID: Bool, reply: @escaping @Sendable (Data?) -> Void)
    func unlockWithTouchID(reply: @escaping @Sendable (Data?) -> Void)
    func disableTouchID(reply: @escaping @Sendable (Bool) -> Void)
    func lock(reply: @escaping @Sendable (Bool) -> Void)
    func certificate(reply: @escaping @Sendable (Data?) -> Void)
    func createCertificate(reply: @escaping @Sendable (Data?) -> Void)
    func rotateCertificate(reply: @escaping @Sendable (Data?) -> Void)
    func removeCertificate(reply: @escaping @Sendable (Data?) -> Void)
    func snapshot(reply: @escaping @Sendable (Data?) -> Void)
    func clearHistory(reply: @escaping @Sendable (Bool) -> Void)
    func rules(reply: @escaping @Sendable (Data?) -> Void)
    func saveRules(_ rules: String, reply: @escaping @Sendable (Bool) -> Void)
    func blockedDomains(reply: @escaping @Sendable (Data?) -> Void)
    func saveBlockedDomains(_ domains: String, reply: @escaping @Sendable (Data?) -> Void)
    func recordBlocked(_ app: String, host: String, ip: String, transport: String, process: String,
                       reply: @escaping @Sendable (Bool) -> Void)
    func blockDomain(_ domain: String, reply: @escaping @Sendable (Data?) -> Void)
    func flowBody(_ id: UInt64, reply: @escaping @Sendable (Data?) -> Void)
    func recordDetail(_ app: String, host: String, ip: String, detail: String,
                      reply: @escaping @Sendable (Bool) -> Void)
    func recordUsage(_ app: String, up: UInt64, down: UInt64,
                     reply: @escaping @Sendable (Bool) -> Void)
    func replacements(reply: @escaping @Sendable (Data?) -> Void)
    func saveReplacements(_ rules: String, reply: @escaping @Sendable (Data?) -> Void)
    func inspectionExceptions(reply: @escaping @Sendable (Data?) -> Void)
    func saveInspectionExceptions(_ apps: String, reply: @escaping @Sendable (Data?) -> Void)
    func relayHttps(_ app: String, host: String, ip: String, port: Int, transport: String, bridgePort: Int, process: String, client: FileHandle,
                    reply: @escaping @Sendable (Bool) -> Void)
    func updateDomains(_ source: String, reply: @escaping @Sendable (Bool) -> Void)
    func record(_ app: String, host: String, ip: String, transport: String,
                listed: Bool, tls: Bool, process: String, reply: @escaping @Sendable (Bool) -> Void)
    func recordInspected(_ app: String, host: String, ip: String, transport: String,
                         listed: Bool, request: Data, reply: @escaping @Sendable (Bool) -> Void)
}
