// Probe for the utun approach. Needs root for `serve`.
//
//   serve   Create a utun and route test traffic into it with pf route-to. Phase 1 and 2 use
//           192.0.2.1 (TEST-NET-1, reaches nothing): with and without a user match, for UDP
//           sockets that are unconnected and connected, answering probes by injecting replies.
//           Phase 3 uses a real address (default 1.1.1.1, TCP port 80, this user only) to tell
//           "traffic is blocked" from "traffic bypasses the rule" when the utun is destroyed.
//   client  Probe a target and report what happens.
//   selftest  Check the packet helpers without root.
import Darwin
import Foundation

setvbuf(stdout, nil, _IOLBF, 0)
let probeHost: [UInt8] = [192, 0, 2, 1]
let anchor = "com.apple/250.UtunProbe"

// MARK: - Packet helpers

func checksum(_ bytes: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    var index = 0
    while index + 1 < bytes.count {
        sum += UInt32(bytes[index]) << 8 | UInt32(bytes[index + 1])
        index += 2
    }
    if index < bytes.count {
        sum += UInt32(bytes[index]) << 8
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16)
    }
    return ~UInt16(sum & 0xFFFF)
}

struct IPv4 {
    let proto: UInt8
    let source: [UInt8]
    let destination: [UInt8]
    let payload: [UInt8]
}

func parseIPv4(_ packet: [UInt8]) -> IPv4? {
    guard packet.count >= 20, packet[0] >> 4 == 4 else { return nil }
    let header = Int(packet[0] & 0xF) * 4
    let total = Int(packet[2]) << 8 | Int(packet[3])
    guard header >= 20, total >= header, total <= packet.count else { return nil }
    return IPv4(proto: packet[9], source: Array(packet[12 ..< 16]), destination: Array(packet[16 ..< 20]),
                payload: Array(packet[header ..< total]))
}

func buildIPv4(source: [UInt8], destination: [UInt8], proto: UInt8, payload: [UInt8]) -> [UInt8] {
    let total = 20 + payload.count
    var header: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0x40, 0, 64, proto, 0, 0]
    header += source + destination
    let sum = checksum(header)
    header[10] = UInt8(sum >> 8)
    header[11] = UInt8(sum & 0xFF)
    return header + payload
}

/// Answers a UDP datagram as if the destination had replied. The UDP checksum is left at zero,
/// which IPv4 allows.
func udpReply(to packet: [UInt8], body: [UInt8]) -> [UInt8]? {
    guard let ip = parseIPv4(packet), ip.proto == 17, ip.payload.count >= 8 else { return nil }
    let sourcePort = Array(ip.payload[0 ..< 2]), destinationPort = Array(ip.payload[2 ..< 4])
    let length = 8 + body.count
    let udp = destinationPort + sourcePort + [UInt8(length >> 8), UInt8(length & 0xFF), 0, 0] + body
    return buildIPv4(source: ip.destination, destination: ip.source, proto: 17, payload: udp)
}

func text(_ address: [UInt8]) -> String {
    address.map(String.init).joined(separator: ".")
}

func port(_ payload: [UInt8], at offset: Int) -> Int {
    Int(payload[offset]) << 8 | Int(payload[offset + 1])
}

// MARK: - selftest

func selftest() {
    // RFC 1071 example: the folded sum is 0xddf2, so the checksum is its complement, 0x220d.
    precondition(checksum([0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7]) == 0x220D, "RFC 1071 vector")
    let request = buildIPv4(source: [10, 77, 0, 1], destination: probeHost, proto: 17,
                            payload: [0xC0, 0x01, 0x27, 0x0F, 0, 13, 0, 0] + Array("probe".utf8))
    precondition(checksum(Array(request[0 ..< 20])) == 0, "header checksum verifies")
    let parsed = parseIPv4(request)
    precondition(parsed?.proto == 17 && parsed?.destination == probeHost && text(parsed?.source ?? []) == "10.77.0.1")
    guard let reply = udpReply(to: request, body: Array("echo:probe".utf8)), let answer = parseIPv4(reply) else {
        fatalError("no reply")
    }
    precondition(checksum(Array(reply[0 ..< 20])) == 0, "reply header checksum verifies")
    precondition(answer.source == probeHost && text(answer.destination) == "10.77.0.1")
    precondition(port(answer.payload, at: 0) == 9999 && port(answer.payload, at: 2) == 0xC001, "ports are swapped")
    precondition(String(decoding: answer.payload[8...], as: UTF8.self) == "echo:probe")
    precondition(parseIPv4([0x45, 0, 0, 20]) == nil, "short packet is rejected")
    print("selftest ok")
}

// MARK: - client

func sockaddr(_ host: String, _ port: UInt16) -> sockaddr_in {
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr(host)
    address.sin_port = port.bigEndian
    return address
}

func udpProbe(label: String, host: String, connected: Bool) {
    let descriptor = socket(AF_INET, SOCK_DGRAM, 0)
    defer { close(descriptor) }
    var timeout = timeval(tv_sec: 3, tv_usec: 0)
    setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    var address = sockaddr(host, 9999)
    let sent: Int = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { pointer in
            if connected {
                guard connect(descriptor, pointer, socklen_t(pointer.pointee.sa_len)) == 0 else { return -1 }
                return send(descriptor, "probe", 5, 0)
            }
            return sendto(descriptor, "probe", 5, 0, pointer, socklen_t(pointer.pointee.sa_len))
        }
    }
    guard sent >= 0 else {
        print("CLIENT \(label): send failed errno=\(errno) \(String(cString: strerror(errno)))")
        return
    }
    var buffer = [UInt8](repeating: 0, count: 64)
    var from = sockaddr_in()
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let count = withUnsafeMutablePointer(to: &from) {
        $0.withMemoryRebound(to: Darwin.sockaddr.self, capacity: 1) { recvfrom(descriptor, &buffer, buffer.count, 0, $0, &length) }
    }
    if count > 0 {
        let origin = String(cString: inet_ntoa(from.sin_addr)) + ":" + String(UInt16(bigEndian: from.sin_port))
        print("CLIENT \(label): reply from \(origin) body=\(String(decoding: buffer[..<count], as: UTF8.self))")
    } else {
        print("CLIENT \(label): no reply (errno=\(errno))")
    }
}

func tcpProbe(host: String, port: UInt16) {
    let descriptor = socket(AF_INET, SOCK_STREAM, 0)
    defer { close(descriptor) }
    _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
    var address = sockaddr(host, port)
    let started = Date()
    let status = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: Darwin.sockaddr.self, capacity: 1) { connect(descriptor, $0, socklen_t($0.pointee.sa_len)) }
    }
    if status == 0 {
        print("CLIENT tcp: connected")
        return
    }
    guard errno == EINPROGRESS else {
        print("CLIENT tcp: connect failed errno=\(errno) \(String(cString: strerror(errno)))")
        return
    }
    var poller = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
    let ready = poll(&poller, 1, 3000)
    var error: Int32 = 0
    var size = socklen_t(MemoryLayout<Int32>.size)
    getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &error, &size)
    let seconds = String(format: "%.1f", Date().timeIntervalSince(started))
    if ready == 0 {
        print("CLIENT tcp: no answer within 3s")
    } else if error == 0 {
        print("CLIENT tcp: connected after \(seconds)s")
    } else {
        print("CLIENT tcp: failed after \(seconds)s errno=\(error) \(String(cString: strerror(error)))")
    }
}

func client(host: String, port: UInt16, tcpOnly: Bool) {
    if !tcpOnly {
        udpProbe(label: "udp-unconnected", host: host, connected: false)
        udpProbe(label: "udp-connected", host: host, connected: true)
    }
    tcpProbe(host: host, port: port)
}

// MARK: - serve

@discardableResult
func run(_ path: String, _ arguments: [String], input: String? = nil) -> (status: Int32, output: String) {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: path)
    process.arguments = arguments
    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = pipe
    let stdin = Pipe()
    process.standardInput = stdin
    do { try process.run() } catch { return (-1, "") }
    if let input {
        stdin.fileHandleForWriting.write(Data(input.utf8))
    }
    try? stdin.fileHandleForWriting.close()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return (process.terminationStatus, String(decoding: data, as: UTF8.self))
}

func openUtun() -> (fd: Int32, name: String)? {
    let fd = socket(32 /* PF_SYSTEM */, SOCK_DGRAM, 2 /* SYSPROTO_CONTROL */ )
    guard fd >= 0 else { return nil }
    var info = [UInt8](repeating: 0, count: 100) // struct ctl_info: u32 id, char name[96]
    info.replaceSubrange(4 ..< 4 + 25, with: Array("com.apple.net.utun_control".utf8))
    // CTLIOCGINFO = _IOWR('N', 3, struct ctl_info)
    guard ioctl(fd, 0xC064_4E03, &info) == 0 else { return nil }
    let controlID = info.withUnsafeBytes { $0.load(as: UInt32.self) }
    var address = sockaddr_ctl()
    address.sc_len = UInt8(MemoryLayout<sockaddr_ctl>.size)
    address.sc_family = UInt8(32)
    address.ss_sysaddr = UInt16(2) // AF_SYS_CONTROL
    address.sc_id = controlID
    address.sc_unit = 0
    let connected = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: Darwin.sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_ctl>.size)) }
    }
    guard connected == 0 else { return nil }
    var name = [CChar](repeating: 0, count: 32)
    var length = socklen_t(name.count)
    // UTUN_OPT_IFNAME = 2
    guard getsockopt(fd, 2, 2, &name, &length) == 0 else { return nil }
    return (fd, String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
}

final class Observed: @unchecked Sendable {
    private let lock = NSLock()
    private var target: [UInt8] = probeHost
    private var udp = 0, syn = 0
    func aim(at host: String) {
        lock.withLock {
            target = host.split(separator: ".").compactMap { UInt8($0) }
            udp = 0
            syn = 0
        }
    }

    var current: [UInt8] {
        lock.withLock { target }
    }

    func note(udp isUDP: Bool) {
        lock.withLock {
            if isUDP {
                udp += 1
            } else {
                syn += 1
            }
        }
    }

    var counts: (udp: Int, syn: Int) {
        lock.withLock { (udp, syn) }
    }
}

func serve(user: uid_t, realTarget: String) {
    guard geteuid() == 0 else { print("run with sudo"); exit(2) }
    guard let (utun, interface) = openUtun() else { print("FAIL utun: could not create (errno \(errno))"); exit(1) }
    print("RESULT utun: created \(interface)")
    var token: String?
    func cleanup() {
        run("/sbin/pfctl", ["-a", anchor, "-F", "all"])
        if let token {
            run("/sbin/pfctl", ["-X", token])
        }
    }
    for number in [SIGINT, SIGTERM] {
        signal(number, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
        source.setEventHandler { cleanup(); exit(130) }
        source.resume()
        withExtendedLifetime(source) {}
    }

    run("/sbin/ifconfig", [interface, "inet", "10.77.0.1", "10.77.0.2", "up"])
    func load(target: String, matchUser: Bool) -> Bool {
        let owner = matchUser ? " user \(user)" : ""
        let rule = "pass out route-to (\(interface) 10.77.0.2) inet proto { udp tcp } from any to \(target)\(owner) keep state\n"
        let loaded = run("/sbin/pfctl", ["-a", anchor, "-f", "-"], input: rule)
        if loaded.status != 0 {
            print("RESULT pf-rule: FAILED \(loaded.output)")
        }
        return loaded.status == 0
    }
    guard load(target: "192.0.2.1", matchUser: true) else { cleanup(); exit(1) }
    token = run("/sbin/pfctl", ["-E"]).output.components(separatedBy: "Token :").last?.filter(\.isNumber)

    let observed = Observed()
    let reader = Thread {
        var buffer = [UInt8](repeating: 0, count: 2048)
        while true {
            let count = read(utun, &buffer, buffer.count)
            if count <= 0 {
                return
            }
            let packet = Array(buffer[4 ..< count])
            guard let ip = parseIPv4(packet), ip.destination == observed.current else { continue }
            if ip.proto == 17, ip.payload.count >= 8, port(ip.payload, at: 2) == 9999 {
                observed.note(udp: true)
                if let reply = udpReply(to: packet, body: Array("echo:probe".utf8)) {
                    _ = write(utun, [0, 0, 0, 2] + reply, 4 + reply.count)
                }
            } else if ip.proto == 6, ip.payload.count >= 14, ip.payload[13] & 0x02 != 0 {
                observed.note(udp: false)
            }
        }
    }
    reader.start()

    let me = CommandLine.arguments[0]
    func runClient(_ label: String, host: String, tcpPort: UInt16, tcpOnly: Bool = false) {
        print("--- client: \(label) ---")
        let result = run("/usr/bin/sudo", ["-u", "#\(user)", me, "client", host, String(tcpPort)] + (tcpOnly ? ["tcp-only"] : []))
        print(result.output.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    runClient("phase 1: TEST-NET, rule matches this user", host: "192.0.2.1", tcpPort: 80)
    let first = observed.counts
    print("RESULT phase1: UDP packets seen in utun=\(first.udp), TCP SYN seen=\(first.syn)")

    _ = load(target: "192.0.2.1", matchUser: false)
    observed.aim(at: "192.0.2.1")
    runClient("phase 2: TEST-NET, rule has no user match", host: "192.0.2.1", tcpPort: 80)
    let second = observed.counts
    print("RESULT phase2: UDP packets seen in utun=\(second.udp), TCP SYN seen=\(second.syn)")

    cleanup()
    observed.aim(at: realTarget)
    runClient("phase 3a: \(realTarget):80, no rule (baseline)", host: realTarget, tcpPort: 80, tcpOnly: true)
    _ = load(target: realTarget, matchUser: true)
    runClient("phase 3b: rule active, utun present, nobody answers", host: realTarget, tcpPort: 80, tcpOnly: true)
    print("RESULT phase3b: TCP SYN seen in utun=\(observed.counts.syn)")
    print("--- destroying the utun while the pf rule stays loaded ---")
    close(utun)
    usleep(500_000)
    print("RESULT utun-destroyed: \(run("/sbin/ifconfig", [interface]).status != 0 ? "interface is gone" : "interface still exists")")
    runClient("phase 3c: rule active, utun gone", host: realTarget, tcpPort: 80, tcpOnly: true)
    cleanup()
    runClient("phase 3d: rule removed", host: realTarget, tcpPort: 80, tcpOnly: true)
    print("done")
}

switch CommandLine.arguments.dropFirst().first {
case "selftest": selftest()
case "stack-client": stackClient()
case "stack":
    guard CommandLine.arguments.count == 4, CommandLine.arguments[2] == "--user", let user = uid_t(CommandLine.arguments[3]), user != 0
    else { print("usage: stack --user <uid>"); exit(2) }
    stackServe(user: user)
case "client":
    let arguments = CommandLine.arguments
    guard arguments.count >= 4, let tcpPort = UInt16(arguments[3]) else { print("usage: client <host> <tcp-port> [tcp-only]"); exit(2) }
    client(host: arguments[2], port: tcpPort, tcpOnly: arguments.count > 4)
case "serve":
    let arguments = CommandLine.arguments
    guard arguments.count >= 4, arguments[2] == "--user", let user = uid_t(arguments[3]), user != 0
    else { print("usage: serve --user <uid> [--real-target <ipv4>]"); exit(2) }
    let target = arguments.count >= 6 && arguments[4] == "--real-target" ? arguments[5] : "1.1.1.1"
    serve(user: user, realTarget: target)
default: print("usage: selftest | client | serve --user <uid>"); exit(2)
}
