import Foundation

/// Text lists (blocked domains, replacement rules, inspection rules) for the egui dashboard.
@MainActor
final class ListsModel {
    private enum Kind: UInt8 {
        case blocked, replacements, rules

        var limit: Int {
            self == .rules ? 8192 : 65536
        }
    }

    private let client: VaultClient
    private weak var monitoring: MonitoringModel?
    private var busy = false

    init(client: VaultClient, monitoring: MonitoringModel) {
        self.client = client
        self.monitoring = monitoring
    }

    private struct Reply: Encodable {
        var ok = false
        var text: String?
        var status = ""
        var pending = false
    }

    private func decodeText(_ data: Data?) -> String? {
        guard let data,
              let value = try? JSONDecoder().decode([String?].self, from: Data("[".utf8) + data + Data("]".utf8)).first
        else { return nil }
        return value ?? ""
    }

    private func encode(_ reply: Reply) -> Data? {
        try? JSONEncoder().encode(reply)
    }

    private func request(_ send: (VaultEndpoint, @escaping @Sendable (Data?) -> Void) -> Void) async -> Data? {
        let result = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingNewest(1))
        guard let endpoint = client.endpoint(onError: { _ in result.continuation.finish() }) else { return nil }
        send(endpoint) { data in
            if let data {
                result.continuation.yield(data)
            }
            result.continuation.finish()
        }
        var replies = result.stream.makeAsyncIterator()
        return await replies.next()
    }

    func load(_ code: UInt8) async -> Data? {
        guard let kind = Kind(rawValue: code), !busy else { return nil }
        busy = true
        defer { busy = false }
        let data = await request { endpoint, reply in
            switch kind {
            case .blocked: endpoint.blockedDomains(reply: reply)
            case .replacements: endpoint.replacements(reply: reply)
            case .rules: endpoint.rules(reply: reply)
            }
        }
        guard let text = decodeText(data) else {
            return encode(Reply(status: String(localized: "Could not unlock this list.")))
        }
        if kind == .blocked {
            _ = apply(text)
        }
        return encode(Reply(ok: true, text: text))
    }

    func save(_ code: UInt8, text: String) async -> Data? {
        guard let kind = Kind(rawValue: code), !busy, text.utf8.count <= kind.limit else { return nil }
        busy = true
        defer { busy = false }
        let data = await request { endpoint, reply in
            switch kind {
            case .blocked: endpoint.saveBlockedDomains(text, reply: reply)
            case .replacements: endpoint.saveReplacements(text, reply: reply)
            case .rules: endpoint.saveRules(text) { reply($0 ? Data("\"\"".utf8) : nil) }
            }
        }
        guard let saved = decodeText(data) else {
            let failure = switch kind {
            case .blocked: String(localized: "Could not save. Use one domain with a dot per line, then authenticate again.")
            case .replacements: String(localized: "Could not save. Use at most 32 lines of pattern => replacement, and patterns that cannot match empty text.")
            case .rules: String(localized: "Could not save rules. Check the expressions and authenticate again.")
            }
            return encode(Reply(status: failure))
        }
        let list = kind == .rules ? text : saved
        let pending = kind == .blocked && !apply(list)
        let message = switch kind {
        case .blocked: blockedStatus(pending: pending)
        case .replacements: String(localized: "Saved. New inspected connections use these rules.")
        case .rules: String(localized: "Inspection rules saved.")
        }
        return encode(Reply(
            ok: true, text: list,
            status: !pending && list.isEmpty && kind != .rules ? String(localized: "The list is empty.") : message,
            pending: pending
        ))
    }

    /// Adds one domain to the blocked list and sends the result to the helper.
    func blockDomain(_ domain: String) async -> Data? {
        guard !busy else { return nil }
        busy = true
        defer { busy = false }
        let data = await request { endpoint, reply in endpoint.blockDomain(domain, reply: reply) }
        guard let list = decodeText(data) else {
            return encode(Reply(status: String(localized: "Could not block this domain.")))
        }
        let pending = !apply(list)
        return encode(Reply(ok: true, text: list, status: blockedStatus(pending: pending), pending: pending))
    }

    private func blockedStatus(pending: Bool) -> String {
        pending
            ? String(localized: "Saved. The monitoring helper has not received the update.")
            : String(localized: "Saved and sent to the helper for new connections.")
    }

    private func apply(_ list: String) -> Bool {
        monitoring?.link?.setBlocked(list.split(separator: "\n").map(String.init)) == true
    }

    func updateDomains() async -> Data? {
        guard !busy else { return nil }
        busy = true
        defer { busy = false }
        guard let source = try? await Self.download() else {
            return encode(Reply(status: String(localized: "List-KR could not be downloaded.")))
        }
        let result = await request { endpoint, reply in
            endpoint.updateDomains(source) { reply($0 ? Data([1]) : nil) }
        }
        return encode(Reply(ok: result != nil, status: result != nil
                ? String(localized: "List-KR updated.") : String(localized: "The vault could not save List-KR.")))
    }

    private nonisolated static func download() async throws -> String {
        let address = "https://cdn.jsdelivr.net/npm/@list-kr/filterslists@latest/dist/filterslist-DNS.txt"
        guard let url = URL(string: address) else { throw URLError(.badURL) }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForResource = 30
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(from: url)
        let limit = 2_097_152
        guard let response = response as? HTTPURLResponse,
              response.statusCode == 200, response.url == url,
              response.expectedContentLength <= Int64(limit)
        else { throw URLError(.badServerResponse) }
        var data = Data()
        for try await byte in bytes {
            guard data.count < limit else { throw URLError(.dataLengthExceedsMaximum) }
            data.append(byte)
        }
        guard let text = String(data: data, encoding: .utf8) else { throw URLError(.cannotDecodeContentData) }
        return text
    }
}
