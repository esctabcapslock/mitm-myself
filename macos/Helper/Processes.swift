import Darwin
import Foundation
import Security

/// The process-side view of a connection that pf redirected to this helper.
struct ClientSocket {
    let pid: pid_t
    let uid: uid_t
    /// Destination the app connected to, before the redirect.
    let remote: sockaddr_storage
}

struct Endpoint: Hashable {
    var bytes: [UInt8]
    var port: UInt16
}

/// Extracts a numeric address and port from a socket address.
func endpoint(of storage: sockaddr_storage) -> Endpoint? {
    var copy = storage
    return withUnsafePointer(to: &copy) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { base in
            switch Int32(base.pointee.sa_family) {
            case AF_INET:
                base.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    Endpoint(bytes: withUnsafeBytes(of: $0.pointee.sin_addr) { Array($0) },
                             port: UInt16(bigEndian: $0.pointee.sin_port))
                }
            case AF_INET6:
                base.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                    Endpoint(bytes: withUnsafeBytes(of: $0.pointee.sin6_addr) { Array($0) },
                             port: UInt16(bigEndian: $0.pointee.sin6_port))
                }
            default:
                nil
            }
        }
    }
}

func numericHost(_ storage: sockaddr_storage) -> String {
    var copy = storage
    var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
    let status = withUnsafePointer(to: &copy) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getnameinfo($0, socklen_t(storage.ss_len), &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST)
        }
    }
    return status == 0 ? String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) : ""
}

private func socketEndpoints(_ info: in_sockinfo) -> (local: Endpoint, remote: Endpoint, v6: Bool)? {
    let port = { (value: Int32) in UInt16(truncatingIfNeeded: Int(UInt32(bitPattern: value))).bigEndian }
    // Ports are stored in network byte order in the low 16 bits.
    let local = port(info.insi_lport)
    let remote = port(info.insi_fport)
    if info.insi_vflag & UInt8(INI_IPV4) != 0 {
        let l = withUnsafeBytes(of: info.insi_laddr.ina_46.i46a_addr4) { Array($0) }
        let r = withUnsafeBytes(of: info.insi_faddr.ina_46.i46a_addr4) { Array($0) }
        return (Endpoint(bytes: l, port: local), Endpoint(bytes: r, port: remote), false)
    }
    if info.insi_vflag & UInt8(INI_IPV6) != 0 {
        let l = withUnsafeBytes(of: info.insi_laddr.ina_6) { Array($0) }
        let r = withUnsafeBytes(of: info.insi_faddr.ina_6) { Array($0) }
        return (Endpoint(bytes: l, port: local), Endpoint(bytes: r, port: remote), true)
    }
    return nil
}

func storage(_ endpoint: Endpoint, v6: Bool) -> sockaddr_storage {
    var result = sockaddr_storage()
    if v6 {
        withUnsafeMutablePointer(to: &result) {
            $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                $0.pointee.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                $0.pointee.sin6_family = sa_family_t(AF_INET6)
                $0.pointee.sin6_port = endpoint.port.bigEndian
                withUnsafeMutableBytes(of: &$0.pointee.sin6_addr) { $0.copyBytes(from: endpoint.bytes) }
            }
        }
    } else {
        withUnsafeMutablePointer(to: &result) {
            $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                $0.pointee.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                $0.pointee.sin_family = sa_family_t(AF_INET)
                $0.pointee.sin_port = endpoint.port.bigEndian
                withUnsafeMutableBytes(of: &$0.pointee.sin_addr) { $0.copyBytes(from: endpoint.bytes) }
            }
        }
    }
    return result
}

/// Finds the TCP socket whose local end is `local`, skipping `excluding`. Root sees every
/// process; other users see only their own.
func findClientSocket(local: Endpoint, udpRemote: Endpoint? = nil, excluding: pid_t = getpid()) -> ClientSocket? {
    let count = proc_listallpids(nil, 0)
    guard count > 0 else { return nil }
    var pids = [pid_t](repeating: 0, count: Int(count) + 32)
    let filled = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
    guard filled > 0 else { return nil }
    var udpClient: ClientSocket?
    for pid in pids.prefix(Int(filled)) where pid > 0 && pid != excluding {
        let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard size > 0 else { continue }
        var descriptors = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.size + 8)
        let used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &descriptors, Int32(descriptors.count * MemoryLayout<proc_fdinfo>.size))
        guard used > 0 else { continue }
        for descriptor in descriptors.prefix(Int(used) / MemoryLayout<proc_fdinfo>.size)
            where descriptor.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET)
        {
            var info = socket_fdinfo()
            let read = proc_pidfdinfo(pid, descriptor.proc_fd, PROC_PIDFDSOCKETINFO, &info, Int32(MemoryLayout<socket_fdinfo>.size))
            guard read == Int32(MemoryLayout<socket_fdinfo>.size) else { continue }
            let socket: in_sockinfo
            if udpRemote != nil, info.psi.soi_kind == SOCKINFO_IN, info.psi.soi_protocol == IPPROTO_UDP {
                socket = info.psi.soi_proto.pri_in
            } else if udpRemote == nil, info.psi.soi_kind == SOCKINFO_TCP {
                socket = info.psi.soi_proto.pri_tcp.tcpsi_ini
            } else {
                continue
            }
            guard let ends = socketEndpoints(socket) else { continue }
            if let udpRemote {
                guard ends.local.port == local.port,
                      ends.local.bytes.count == local.bytes.count,
                      ends.local.bytes == local.bytes || ends.local.bytes.allSatisfy({ $0 == 0 }),
                      ends.remote == udpRemote || ends.remote.port == 0
                else { continue }
            } else {
                guard ends.local == local, ends.remote.port != 0 else { continue }
            }
            var bsd = proc_bsdshortinfo()
            guard proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdshortinfo>.size)) > 0
            else { continue }
            let client = ClientSocket(pid: pid, uid: bsd.pbsi_uid, remote: storage(ends.remote, v6: ends.v6))
            if udpRemote == nil {
                return client
            }
            if let udpClient, udpClient.pid != pid {
                return nil
            }
            udpClient = client
        }
    }
    return udpClient
}

let unknownAppIdentifier = "Unknown app"

/// The signing identifier of a running process, or the unknown app marker.
func appIdentifier(pid: pid_t) -> String {
    var code: SecCode?
    var staticCode: SecStaticCode?
    var info: CFDictionary?
    let attributes = [kSecGuestAttributePid: pid] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
          SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
          SecCodeCopySigningInformation(staticCode, [], &info) == errSecSuccess,
          let identifier = (info as? [String: Any])?[kSecCodeInfoIdentifier as String] as? String,
          !identifier.isEmpty, identifier.utf8.count <= 512
    else { return unknownAppIdentifier }
    return identifier
}

/// Whether the process's code satisfies a code signing requirement.
func processSatisfies(pid: pid_t, requirement: String) -> Bool {
    var code: SecCode?
    var requirementRef: SecRequirement?
    let attributes = [kSecGuestAttributePid: pid] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
          SecRequirementCreateWithString(requirement as CFString, [], &requirementRef) == errSecSuccess,
          let requirementRef
    else { return false }
    return SecCodeCheckValidity(code, [], requirementRef) == errSecSuccess
}

/// Captures process data while the socket owner is still known.
func flowProcess(_ client: ClientSocket?, identifier: String) -> String? {
    var data: [String: String] = [:]
    if let client {
        let pid = client.pid
        data["pid"] = String(pid)
        if identifier != unknownAppIdentifier {
            data["signingId"] = identifier
        }
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        if proc_pidpath(pid, &path, UInt32(path.count)) > 0 {
            let executable = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            data["executable"] = executable
            if let app = executable.range(of: ".app/", options: .caseInsensitive) {
                let bundlePath = String(executable[..<app.upperBound])
                data["bundleId"] = Bundle(path: bundlePath)?.bundleIdentifier
            }
        }
        var info = proc_bsdshortinfo()
        if proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdshortinfo>.size)) > 0,
           info.pbsi_ppid > 0
        {
            let parent = pid_t(info.pbsi_ppid)
            data["parent"] = reportedAppIdentifier(unknownAppIdentifier, pid: parent)
        }
    }
    guard let encoded = try? JSONEncoder().encode(data), encoded.count <= 8192 else { return nil }
    return String(decoding: encoded, as: UTF8.self)
}

/// A display fallback for sockets whose owner has no signing identifier.
func reportedAppIdentifier(_ identifier: String, pid: pid_t) -> String {
    guard identifier == unknownAppIdentifier else { return identifier }
    var name = [CChar](repeating: 0, count: 256)
    let length = proc_name(pid, &name, UInt32(name.count))
    guard length > 0 else { return "PID \(pid)" }
    let process = String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    return "\(process) (PID \(pid))"
}

/// Includes enclosing app bundles for browser and other nested helper processes.
func enclosingAppIdentifiers(pid: pid_t) -> Set<String> {
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(pid, &path, UInt32(path.count)) > 0 else { return [] }
    var directory = URL(fileURLWithFileSystemRepresentation: path, isDirectory: false, relativeTo: nil)
        .resolvingSymlinksInPath().deletingLastPathComponent()
    var identifiers: Set<String> = []
    while directory.path != "/" {
        if directory.pathExtension.lowercased() == "app" {
            var code: SecStaticCode?
            var info: CFDictionary?
            if SecStaticCodeCreateWithPath(directory as CFURL, [], &code) == errSecSuccess, let code,
               SecCodeCopySigningInformation(code, [], &info) == errSecSuccess,
               let identifier = (info as? [String: Any])?[kSecCodeInfoIdentifier as String] as? String
            {
                identifiers.insert(identifier)
            }
        }
        directory.deleteLastPathComponent()
    }
    return identifiers
}
