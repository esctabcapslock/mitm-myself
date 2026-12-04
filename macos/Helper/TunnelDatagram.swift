import Darwin

struct TunnelDatagram {
    private let endpoints: NetDatagram
    let payload: [UInt8]

    /// Parses a UDP packet following the utun address-family header.
    init?(_ packet: [UInt8], count: Int) {
        guard count > 4, count <= packet.count else { return nil }
        let family = packet[3]
        guard family == UInt8(AF_INET) || family == UInt8(AF_INET6) else { return nil }
        var parsed = NetDatagram()
        let valid = packet.withUnsafeBufferPointer { buffer in
            guard let base = buffer.baseAddress else { return false }
            return netdatagram_parse(base.advanced(by: 4), count - 4, &parsed)
        }
        let familyMatches = parsed.version == 4 ? family == UInt8(AF_INET) : family == UInt8(AF_INET6)
        guard valid, familyMatches else { return nil }
        endpoints = parsed
        let start = 4 + parsed.payload_offset
        payload = Array(packet[start ..< start + parsed.payload_length])
    }

    var source: Endpoint {
        let bytes = withUnsafeBytes(of: endpoints.source_ip) { Array($0.prefix(isIPv6 ? 16 : 4)) }
        return Endpoint(bytes: bytes, port: endpoints.source_port)
    }

    var destination: Endpoint {
        let bytes = withUnsafeBytes(of: endpoints.destination_ip) { Array($0.prefix(isIPv6 ? 16 : 4)) }
        return Endpoint(bytes: bytes, port: endpoints.destination_port)
    }

    var isIPv6: Bool {
        endpoints.version == 6
    }

    /// Writes a reply with the original destination as its source.
    func reply(_ data: [UInt8], mtu: Int) -> [UInt8]? {
        guard mtu >= 48, mtu <= Int(UInt16.max) else { return nil }
        var reversed = endpoints
        (reversed.source_ip, reversed.destination_ip) = (endpoints.destination_ip, endpoints.source_ip)
        (reversed.source_port, reversed.destination_port) = (endpoints.destination_port, endpoints.source_port)
        var packet = [UInt8](repeating: 0, count: mtu + 4)
        packet[3] = endpoints.version == 4 ? UInt8(AF_INET) : UInt8(AF_INET6)
        let count = packet.withUnsafeMutableBufferPointer { buffer in
            guard let base = buffer.baseAddress else { return 0 }
            return netdatagram_emit(&reversed, data, data.count, base.advanced(by: 4), mtu)
        }
        guard count > 0 else { return nil }
        return Array(packet.prefix(count + 4))
    }
}
