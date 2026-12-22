import Foundation

/// A flow the helper handled. Sent over the control socket to the dashboard.
struct FlowEvent: Codable {
    let app: String
    let host: String
    let ip: String
    /// "blocked", "passed", "usage" (bytes moved), "detail" (negotiated TLS session), or "relay" (a socket travels with the message).
    let action: String
    var process: String? = nil
    var tls: Bool? = nil
    var transport: String? = nil
    var port: UInt16? = nil
    var bridgePort: UInt16? = nil
    /// Bytes sent and received, set only on a "usage" event when a flow closes.
    var up: UInt64? = nil
    var down: UInt64? = nil
    /// Protocol and cipher, set only on a "detail" event.
    var detail: String? = nil
    /// Identifies the flow across its "passed", "detail", and "usage" events. Unique for this
    /// helper's lifetime and across restarts, so the vault can tie later events to the right row.
    var flow: UInt64? = nil

    /// Detail for a flow the app closed before sending any data, such as the losing attempt of
    /// a parallel IPv4 and IPv6 connection. Its owner is usually gone before it can be found.
    static let closedBeforeData = "closed-before-data"
}

/// Lists the dashboard sends to the helper. A missing list is left unchanged.
struct ConfigMessage: Codable {
    let blocked: [String]?
    let inspected: [String]?
    var inspectionExceptions: [String]? = nil
    var requestBuildIdentifier: Bool? = nil
    var monitoring: Bool? = nil
    var requestPacketTotals: Bool? = nil
}

struct HelperBuildInfo: Codable {
    let buildIdentifier: String
}

struct MonitoringState: Codable {
    let monitoringActive: Bool
    let monitoringStartFailed: Bool
}

func helperSocketPath(user: uid_t) -> String {
    "/var/run/org.mitmmyself.helper.\(user).sock"
}

struct TunnelPacketTotals: Codable, Equatable, Sendable {
    var packets: UInt64 = 0
    var ipBytes: UInt64 = 0
    var ipFamilies: [String: UInt64]? = [:]
    var ipProtocols: [String: UInt64]? = [:]
}
