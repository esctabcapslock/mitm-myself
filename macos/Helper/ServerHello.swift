import Foundation

/// Reads the negotiated TLS version and cipher suite from a server's first reply bytes.
/// Both are sent in the clear in a ServerHello, even in TLS 1.3.
enum ServerHello {
    static func describe(_ bytes: [UInt8]) -> String? {
        // Record header (5), handshake header (4), legacy version (2), random (32), session ID.
        guard bytes.count > 43, bytes[0] == 0x16, bytes[5] == 0x02,
              bytes[11 ..< 43] != retryRandom
        else { return nil }
        var index = 43
        index += 1 + Int(bytes[index])
        guard bytes.count >= index + 3 else { return nil }
        let suite = UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1])
        index += 3
        var version = UInt16(bytes[9]) << 8 | UInt16(bytes[10])
        if bytes.count >= index + 2 {
            var cursor = index + 2
            let end = min(bytes.count, cursor + Int(UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1])))
            while cursor + 4 <= end {
                let type = UInt16(bytes[cursor]) << 8 | UInt16(bytes[cursor + 1])
                let length = Int(UInt16(bytes[cursor + 2]) << 8 | UInt16(bytes[cursor + 3]))
                if type == 0x002B, length >= 2, cursor + 6 <= bytes.count {
                    version = UInt16(bytes[cursor + 4]) << 8 | UInt16(bytes[cursor + 5])
                }
                cursor += 4 + length
            }
        }
        guard let name = versionName(version) else { return nil }
        return "\(name) · \(cipherName(suite))"
    }

    /// A HelloRetryRequest carries this fixed random and does not name the final cipher suite.
    private static let retryRandom: ArraySlice<UInt8> = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ][...]

    private static func versionName(_ value: UInt16) -> String? {
        switch value {
        case 0x0304: "TLSv1.3"
        case 0x0303: "TLSv1.2"
        case 0x0302: "TLSv1.1"
        case 0x0301: "TLSv1"
        default: nil
        }
    }

    /// OpenSSL names, so passed and inspected connections read the same.
    private static func cipherName(_ value: UInt16) -> String {
        switch value {
        case 0x1301: "TLS_AES_128_GCM_SHA256"
        case 0x1302: "TLS_AES_256_GCM_SHA384"
        case 0x1303: "TLS_CHACHA20_POLY1305_SHA256"
        case 0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256"
        case 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384"
        case 0xC02F: "ECDHE-RSA-AES128-GCM-SHA256"
        case 0xC030: "ECDHE-RSA-AES256-GCM-SHA384"
        case 0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305"
        case 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305"
        case 0x009C: "AES128-GCM-SHA256"
        case 0x009D: "AES256-GCM-SHA384"
        default: String(format: "0x%04X", value)
        }
    }
}
