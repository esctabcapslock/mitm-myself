import Darwin
import Foundation

private let maxMessage = 65536
/// CMSG_SPACE for one descriptor on Darwin: 12-byte header plus 4 bytes of data.
private let controlSize = 16
private let socketLevel: Int32 = SOL_SOCKET
private let rightsType: Int32 = SCM_RIGHTS

/// Sends a length-prefixed message over a stream socket. A descriptor travels with the first byte.
func sendMessage(_ payload: Data, descriptor: Int32? = nil, on socket: Int32) -> Bool {
    guard payload.count <= maxMessage else { return false }
    var frame = Data()
    withUnsafeBytes(of: UInt32(payload.count).bigEndian) { frame.append(contentsOf: $0) }
    frame.append(payload)
    var control = [UInt8](repeating: 0, count: controlSize)
    if let descriptor {
        control.withUnsafeMutableBytes { raw in
            raw.storeBytes(of: UInt32(controlSize), toByteOffset: 0, as: UInt32.self)
            raw.storeBytes(of: socketLevel, toByteOffset: 4, as: Int32.self)
            raw.storeBytes(of: rightsType, toByteOffset: 8, as: Int32.self)
            raw.storeBytes(of: descriptor, toByteOffset: 12, as: Int32.self)
        }
    }
    let withControl = descriptor != nil
    var sent = frame.withUnsafeMutableBytes { data in
        control.withUnsafeMutableBytes { controlBytes in
            var vector = iovec(iov_base: data.baseAddress, iov_len: data.count)
            return withUnsafeMutablePointer(to: &vector) { pointer in
                var message = msghdr(
                    msg_name: nil, msg_namelen: 0, msg_iov: pointer, msg_iovlen: 1,
                    msg_control: withControl ? controlBytes.baseAddress : nil,
                    msg_controllen: withControl ? socklen_t(controlSize) : 0, msg_flags: 0
                )
                return sendmsg(socket, &message, 0)
            }
        }
    }
    guard sent > 0 else { return false }
    while sent < frame.count {
        let written = frame.withUnsafeBytes { send(socket, $0.baseAddress.map { $0 + sent }, frame.count - sent, 0) }
        guard written > 0 else { return false }
        sent += written
    }
    return true
}

/// Receives one message. Reads exactly the header and body, so a following message is never
/// consumed and a descriptor is attached to the message it was sent with.
func receiveMessage(on socket: Int32) -> (payload: Data, descriptor: Int32?)? {
    var header = [UInt8](repeating: 0, count: 4)
    var control = [UInt8](repeating: 0, count: controlSize)
    var controlLength: socklen_t = 0
    let first = header.withUnsafeMutableBytes { headerBytes in
        control.withUnsafeMutableBytes { controlBytes in
            var vector = iovec(iov_base: headerBytes.baseAddress, iov_len: 4)
            return withUnsafeMutablePointer(to: &vector) { pointer in
                var message = msghdr(
                    msg_name: nil, msg_namelen: 0, msg_iov: pointer, msg_iovlen: 1,
                    msg_control: controlBytes.baseAddress, msg_controllen: socklen_t(controlSize), msg_flags: 0
                )
                let count = recvmsg(socket, &message, MSG_WAITALL)
                controlLength = message.msg_controllen
                return count
            }
        }
    }
    var descriptor: Int32?
    if controlLength >= UInt32(controlSize) {
        descriptor = control.withUnsafeBytes { raw -> Int32? in
            guard raw.load(fromByteOffset: 4, as: Int32.self) == socketLevel,
                  raw.load(fromByteOffset: 8, as: Int32.self) == rightsType
            else { return nil }
            return raw.load(fromByteOffset: 12, as: Int32.self)
        }
    }
    func fail() -> (payload: Data, descriptor: Int32?)? {
        if let descriptor {
            close(descriptor)
        }
        return nil
    }
    guard first > 0 else { return fail() }
    var have = first
    while have < 4 {
        let count = header.withUnsafeMutableBytes { recv(socket, $0.baseAddress.map { $0 + have }, 4 - have, MSG_WAITALL) }
        guard count > 0 else { return fail() }
        have += count
    }
    let length = header.reduce(0) { $0 << 8 | Int($1) }
    guard length <= maxMessage else { return fail() }
    var body = [UInt8](repeating: 0, count: length)
    var read = 0
    while read < length {
        let count = body.withUnsafeMutableBytes { recv(socket, $0.baseAddress.map { $0 + read }, length - read, MSG_WAITALL) }
        guard count > 0 else { return fail() }
        read += count
    }
    return (Data(body), descriptor)
}
