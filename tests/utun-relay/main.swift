import Darwin
import Foundation

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("FAIL: \(message)\n".utf8))
    exit(1)
}

guard CommandLine.arguments.count == 2 else { fail("expected a helper socket path") }
let path = CommandLine.arguments[1]
var address = sockaddr_un()
address.sun_family = sa_family_t(AF_UNIX)
guard path.utf8.count < MemoryLayout.size(ofValue: address.sun_path) else { fail("socket path is too long") }
withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
let control = socket(AF_UNIX, SOCK_STREAM, 0)
guard control >= 0 else { fail("could not open control socket") }
let status = withUnsafePointer(to: &address) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        connect(control, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
    }
}

guard status == 0 else { fail("could not connect to the helper") }
signal(SIGPIPE, SIG_IGN)
var timeout = timeval(tv_sec: 10, tv_usec: 0)
setsockopt(control, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
let config = try JSONEncoder().encode(ConfigMessage(blocked: nil, inspected: ["com.apple.curl"]))
guard sendMessage(config, on: control) else { fail("could not configure the helper") }
print("Run the curl command in another terminal now.")
fflush(nil)

let deadline = Date().addingTimeInterval(30)
while Date() < deadline, let message = receiveMessage(on: control) {
    let event = try JSONDecoder().decode(FlowEvent.self, from: message.payload)
    guard event.app == "com.apple.curl", event.host == "example.com" else {
        if let descriptor = message.descriptor {
            close(descriptor)
        }
        continue
    }
    guard event.action == "relay", let descriptor = message.descriptor else { fail("expected a relay descriptor") }
    setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    var hello = Data()
    var buffer = [UInt8](repeating: 0, count: 4096)
    while hello.count < 65540, parseServerName(hello) == .incomplete {
        let count = read(descriptor, &buffer, buffer.count)
        guard count > 0 else { fail("could not read ClientHello from the descriptor") }
        hello.append(contentsOf: buffer.prefix(count))
    }
    guard parseServerName(hello) == .found("example.com") else { fail("expected the original ClientHello") }
    // Send a fatal TLS handshake_failure alert back to curl.
    let alert: [UInt8] = [21, 3, 3, 0, 2, 2, 40]
    guard write(descriptor, alert, alert.count) == alert.count else { fail("could not send the TLS alert") }
    close(descriptor)
    close(control)
    print("PASS: relay descriptor carried the original ClientHello and accepted a TLS alert")
    exit(0)
}

fail("no matching flow event. Restart the test client and run curl promptly")
