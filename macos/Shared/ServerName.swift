import Foundation

enum ServerName: Equatable {
    case found(String)
    /// No recognizable TLS ClientHello.
    case absent
    case withoutName
    /// The ClientHello contains an ECH extension, which may be GREASE, with its outer name.
    case encrypted(String?)
    /// More bytes are needed to decide.
    case incomplete
    /// The client closed the connection before sending anything.
    case closed
}

/// Reads the SNI host name from the first TLS record of a connection.
func parseServerName(_ data: Data) -> ServerName {
    let bytes = [UInt8](data)
    var position = 0

    func take(_ count: Int) -> ArraySlice<UInt8>? {
        guard count >= 0, bytes.count - position >= count else { return nil }
        defer { position += count }
        return bytes[position ..< position + count]
    }

    func number(_ count: Int) -> Int? {
        take(count)?.reduce(0) { $0 << 8 | Int($1) }
    }

    guard let first = bytes.first else { return .incomplete }
    guard first == 0x16 else { return .absent }
    if bytes.count >= 2, bytes[1] != 0x03 {
        return .absent
    }
    guard take(1) != nil, take(2) != nil, let recordLength = number(2), let body = take(recordLength).map(Array.init) else { return .incomplete }

    var inner = 0
    func read(_ count: Int) -> ArraySlice<UInt8>? {
        guard count >= 0, body.count - inner >= count else { return nil }
        defer { inner += count }
        return body[inner ..< inner + count]
    }

    func value(_ count: Int) -> Int? {
        read(count)?.reduce(0) { $0 << 8 | Int($1) }
    }

    guard read(1)?.first == 0x01, value(3) != nil, read(2) != nil, read(32) != nil,
          let sessionLength = value(1), read(sessionLength) != nil,
          let suitesLength = value(2), read(suitesLength) != nil,
          let compressionLength = value(1), read(compressionLength) != nil
    else { return .absent }
    if inner == body.count {
        return .withoutName
    }
    guard let extensionsLength = value(2), let extensions = read(extensionsLength).map(Array.init)
    else { return .absent }

    var cursor = 0
    var serverName: String?
    var hasECH = false
    while extensions.count - cursor >= 4 {
        let type = Int(extensions[cursor]) << 8 | Int(extensions[cursor + 1])
        let length = Int(extensions[cursor + 2]) << 8 | Int(extensions[cursor + 3])
        cursor += 4
        guard extensions.count - cursor >= length else { return .absent }
        defer { cursor += length }
        if type == 0xFE0D {
            hasECH = true
            continue
        }
        guard type == 0 else { continue }
        let list = Array(extensions[cursor ..< cursor + length])
        guard list.count >= 5, list[2] == 0 else { return .absent }
        let nameLength = Int(list[3]) << 8 | Int(list[4])
        guard list.count >= 5 + nameLength, nameLength > 0,
              let name = String(bytes: list[5 ..< 5 + nameLength], encoding: .ascii)
        else { return .absent }
        serverName = name
    }
    if hasECH {
        return .encrypted(serverName)
    }
    return serverName.map(ServerName.found) ?? .withoutName
}
