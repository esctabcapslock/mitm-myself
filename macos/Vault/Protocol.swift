import Foundation

@objc protocol VaultEndpoint {
    func snapshot(reply: @escaping @Sendable (Data?) -> Void)
    func rules(reply: @escaping @Sendable (Data?) -> Void)
    func saveRules(_ rules: String, reply: @escaping @Sendable (Bool) -> Void)
    func record(_ app: String, host: String, ip: String, transport: String,
                listed: Bool, reply: @escaping @Sendable (Bool) -> Void)
}
