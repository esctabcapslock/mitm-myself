/// Classifies a single QUIC flow on the tunnel thread.
final class QUICClientHello {
    enum Result {
        case pending
        case bypass
        case http3(String)
    }

    private let handle: OpaquePointer

    init?() {
        guard let handle = quic_initial_new() else { return nil }
        self.handle = handle
    }

    deinit { quic_initial_free(handle) }

    func push(_ datagram: [UInt8]) -> Result {
        var host = [UInt8](repeating: 0, count: 253)
        let count = quic_initial_push(handle, datagram, datagram.count, &host, host.count)
        if count == 0 {
            return .pending
        }
        guard count > 0, let name = String(bytes: host.prefix(count), encoding: .utf8) else {
            return .bypass
        }
        return .http3(name)
    }
}
