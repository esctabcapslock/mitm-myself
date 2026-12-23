import Darwin
import Foundation
import Security

/// Opens a connected blocking TCP socket, or returns nil if no address answers within 10 seconds.
/// Why the vault could not reach a server, shown as the connection's failure reason.
struct ConnectFailure: Error {
    let reason: String
}

func connectTCP(ip: String, port: UInt16) -> Result<Int32, ConnectFailure> {
    var failure = "could not connect to the server"
    var hints = addrinfo()
    hints.ai_socktype = SOCK_STREAM
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV
    var list: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(ip, String(port), &hints, &list) == 0, let first = list else {
        return .failure(ConnectFailure(reason: "\(failure) (invalid address)"))
    }
    defer { freeaddrinfo(list) }
    var current: UnsafeMutablePointer<addrinfo>? = first
    while let info = current {
        defer { current = info.pointee.ai_next }
        let fd = socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
        guard fd >= 0 else { continue }
        var enabled: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        let flags = fcntl(fd, F_GETFL)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        var status = connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen)
        var code = status == 0 ? 0 : errno
        if status != 0, code == EINPROGRESS {
            var poller = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            status = -1
            code = ETIMEDOUT
            if poll(&poller, 1, 10000) == 1 {
                var error: Int32 = 0
                var length = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)
                status = error == 0 ? 0 : -1
                code = error
            }
        }
        if status == 0 {
            _ = fcntl(fd, F_SETFL, flags)
            return .success(fd)
        }
        failure = "could not connect to the server (\(String(cString: strerror(code))))"
        close(fd)
    }
    return .failure(ConnectFailure(reason: failure))
}

/// Encodes certificates as PEM, leaving out the inspection CA by name.
func pemBundle(_ certificates: [SecCertificate]) -> String {
    var pem = ""
    for certificate in certificates where SecCertificateCopySubjectSummary(certificate) as String? != "mitm-myself Local CA" {
        let body = (SecCertificateCopyData(certificate) as Data)
            .base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        pem += "-----BEGIN CERTIFICATE-----\n\(body)\n-----END CERTIFICATE-----\n"
    }
    return pem
}

/// Writes the trusted root certificates to a PEM file for verifying origin servers. The set can
/// include roots the user trusted locally, so the inspection CA is filtered out by name.
func writeSystemRoots(to directory: URL) -> String? {
    var anchors: CFArray?
    guard SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess,
          let certificates = anchors as? [SecCertificate], !certificates.isEmpty
    else { return nil }
    let file = directory.appendingPathComponent("roots.pem")
    do {
        try pemBundle(certificates).write(to: file, atomically: true, encoding: .utf8)
    } catch {
        return nil
    }
    return file.path
}
