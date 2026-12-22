// `stack` mode: the Rust user-space stack terminates a TCP connection that pf route-to sends
// into a utun. The client connects to 192.0.2.1:443 (TEST-NET-1), sends "ping" and expects
// "echo:ping" from the stack.
import Darwin
import Foundation

final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var isSet: Bool {
        lock.withLock { value }
    }

    func set() {
        lock.withLock { value = true }
    }
}

struct Echo {
    var pending: [UInt8] = []
    var received = 0
}

func nowMillis() -> Int64 {
    Int64(Date().timeIntervalSince1970 * 1000)
}

func stackClient() {
    let descriptor = socket(AF_INET, SOCK_STREAM, 0)
    defer { close(descriptor) }
    var timeout = timeval(tv_sec: 5, tv_usec: 0)
    setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    var address = sockaddr("192.0.2.1", 443)
    let started = Date()
    let status = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: Darwin.sockaddr.self, capacity: 1) { connect(descriptor, $0, socklen_t($0.pointee.sa_len)) }
    }
    let seconds = String(format: "%.2f", Date().timeIntervalSince(started))
    guard status == 0 else {
        print("CLIENT stack: connect failed after \(seconds)s errno=\(errno) \(String(cString: strerror(errno)))")
        return
    }
    print("CLIENT stack: connected in \(seconds)s")
    _ = "ping".withCString { send(descriptor, $0, 4, 0) }
    var buffer = [UInt8](repeating: 0, count: 64)
    let count = recv(descriptor, &buffer, buffer.count, 0)
    print("CLIENT stack: reply=\(count > 0 ? String(decoding: buffer[..<count], as: UTF8.self) : "none (errno \(errno))")")
    // A larger transfer checks segmentation and windowing.
    let payload = [UInt8](repeating: 0x61, count: 200_000)
    var sent = 0
    while sent < payload.count {
        let written = payload[sent...].withUnsafeBytes { send(descriptor, $0.baseAddress, $0.count, 0) }
        if written <= 0 {
            break
        }
        sent += written
    }
    var echoed = 0
    var chunk = [UInt8](repeating: 0, count: 65536)
    while echoed < sent {
        let got = recv(descriptor, &chunk, chunk.count, 0)
        if got <= 0 {
            break
        }
        echoed += got
    }
    print("CLIENT stack: bulk sent=\(sent) echoed=\(echoed) \(sent == payload.count && echoed == sent ? "ok" : "MISMATCH")")
}

func stackServe(user: uid_t) {
    guard geteuid() == 0 else { print("run with sudo"); exit(2) }
    guard let (utun, interface) = openUtun() else { print("FAIL utun: could not create"); exit(1) }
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
    let rule = "pass out route-to (\(interface) 10.77.0.2) inet proto tcp from any to 192.0.2.1 port 443 user \(user) keep state\n"
    guard run("/sbin/pfctl", ["-a", anchor, "-f", "-"], input: rule).status == 0 else { print("FAIL pf rule"); cleanup(); exit(1) }
    token = run("/sbin/pfctl", ["-E"]).output.components(separatedBy: "Token :").last?.filter(\.isNumber)

    let stop = Flag()
    let finished = Flag()
    let loop = Thread {
        let gateway: [UInt8] = [10, 77, 0, 2]
        guard let stack = netstack_new(gateway, nil, nowMillis()) else { return }
        var buffer = [UInt8](repeating: 0, count: 4096)
        var packet = [UInt8](repeating: 0, count: 4096)
        var flows: [UInt64: Echo] = [:]
        while !stop.isSet {
            var poller = pollfd(fd: utun, events: Int16(POLLIN), revents: 0)
            if poll(&poller, 1, 20) > 0 {
                let count = read(utun, &buffer, buffer.count)
                if count > 4 {
                    netstack_push(stack, Array(buffer[4 ..< count]), count - 4)
                }
            }
            netstack_poll(stack, nowMillis())
            var flow = NetFlow()
            while netstack_accept(stack, &flow) {
                let ip = flow.destination_ip
                let destination = "\(ip.0).\(ip.1).\(ip.2).\(ip.3)"
                print("STACK accepted flow \(flow.id) to \(destination):\(flow.destination_port)")
                flows[flow.id] = Echo()
            }
            for id in Array(flows.keys) {
                var state = flows[id] ?? Echo()
                if state.pending.isEmpty {
                    let count = netstack_recv(stack, id, &packet, packet.count)
                    if count > 0 {
                        state.pending = (state.received == 0 && count == 4 ? Array("echo:".utf8) : []) + packet[..<count]
                        state.received += count
                    }
                }
                if !state.pending.isEmpty {
                    let queued = state.pending.withUnsafeBufferPointer { netstack_send(stack, id, $0.baseAddress, $0.count) }
                    if queued > 0 {
                        state.pending.removeFirst(queued)
                    }
                }
                flows[id] = state
            }
            netstack_poll(stack, nowMillis())
            while true {
                let count = netstack_outbound(stack, &packet, packet.count)
                if count <= 0 {
                    break
                }
                _ = write(utun, [0, 0, 0, 2] + packet[..<count], 4 + count)
            }
        }
        netstack_free(stack)
        finished.set()
    }
    loop.start()

    let result = run("/usr/bin/sudo", ["-u", "#\(user)", CommandLine.arguments[0], "stack-client"])
    print(result.output.trimmingCharacters(in: .whitespacesAndNewlines))
    stop.set()
    while !finished.isSet {
        usleep(10000)
    }
    cleanup()
    print("done")
}
