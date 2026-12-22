import Darwin
import Foundation

setvbuf(stdout, nil, _IOLBF, 0)
let dir = CommandLine.arguments[1]
let helperPath = CommandLine.arguments[2]
func load(_ name: String) -> Data {
    try! Data(contentsOf: URL(fileURLWithPath: "\(dir)/\(name).bin"))
}

func check(_ condition: Bool, _ message: String) {
    if !condition {
        print("FAIL:", message); exit(1)
    } else {
        print("ok  :", message)
    }
}

func tcpListener() -> (Int32, UInt16) {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    var addr = sockaddr_in(); addr.sin_len = 16; addr.sin_family = sa_family_t(AF_INET); addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = bind(fd, $0, 16) } }
    listen(fd, 8)
    var bound = sockaddr_in(); var len = socklen_t(16)
    withUnsafeMutablePointer(to: &bound) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = getsockname(fd, $0, &len) } }
    return (fd, UInt16(bigEndian: bound.sin_port))
}

func tcpConnect(_ port: UInt16) -> Int32 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    var addr = sockaddr_in(); addr.sin_len = 16; addr.sin_family = sa_family_t(AF_INET); addr.sin_port = port.bigEndian; addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let status = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, 16) } }
    precondition(status == 0)
    var timeout = timeval(tv_sec: 3, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    return fd
}

func send(_ fd: Int32, _ data: Data) {
    data.withUnsafeBytes { _ = write(fd, $0.baseAddress!, data.count) }
}

func readAll(_ fd: Int32, count: Int) -> Data {
    var data = Data(); var buffer = [UInt8](repeating: 0, count: 4096)
    while data.count < count {
        let n = read(fd, &buffer, buffer.count); if n <= 0 {
            break
        }; data.append(contentsOf: buffer[..<n])
    }
    return data
}

/// Echo server standing in for the original destination.
let (echo, echoPort) = tcpListener()
Thread.detachNewThread {
    while true {
        let c = accept(echo, nil, nil); if c < 0 {
            continue
        }
        Thread.detachNewThread { var b = [UInt8](repeating: 0, count: 4096); while true {
            let n = read(c, &b, b.count); if n <= 0 {
                break
            }; _ = write(c, b, n)
        }; close(c) }
    }
}

final class Helper {
    let process = Process(); let pipe = Pipe(); var port: UInt16 = 0
    init(requirement: String, socketPath: String, configDir: String) {
        process.executableURL = URL(fileURLWithPath: helperPath)
        process.arguments = ["--no-pf", "--user", String(getuid()), "--client-requirement", requirement,
                             "--socket-path", socketPath, "--config-dir", configDir, "--destination", "127.0.0.1:\(echoPort)"]
        process.standardOutput = pipe
        try! process.run()
        var line = Data(); var byte = [UInt8](repeating: 0, count: 1)
        while read(pipe.fileHandleForReading.fileDescriptor, &byte, 1) == 1, byte[0] != 10 {
            line.append(byte[0])
        }
        let text = String(decoding: line, as: UTF8.self)
        port = UInt16(text.components(separatedBy: "127.0.0.1:")[1].prefix { $0.isNumber })!
    }

    func stop() {
        process.terminate(); process.waitUntilExit()
    }
}

func controlConnect(_ path: String) -> Int32 {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    var addr = sockaddr_un(); addr.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: path.utf8) }
    let status = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
    precondition(status == 0, "control connect")
    return fd
}

func config(_ fd: Int32, blocked: [String]?, inspected: [String]?, exceptions: [String]? = nil) {
    var object: [String: Any] = [:]
    if let blocked {
        object["blocked"] = blocked
    }; if let inspected {
        object["inspected"] = inspected
    }
    if let exceptions {
        object["inspectionExceptions"] = exceptions
    }
    precondition(sendMessage(try! JSONSerialization.data(withJSONObject: object), on: fd))
    usleep(200_000)
}

struct Event: Decodable { let app, host, ip, action: String; let up, down, flow: UInt64? }

/// Next flow event on the control socket. Usage and detail reports follow a flow and are skipped here.
func nextFlowEvent(_ fd: Int32) -> (message: (payload: Data, descriptor: Int32?), event: Event) {
    while true {
        let message = receiveMessage(on: fd)!
        let event = try! JSONDecoder().decode(Event.self, from: message.payload)
        if event.action != "usage", event.action != "detail" { return (message, event) }
    }
}

let socketPath = NSTemporaryDirectory() + "mmh-\(getpid()).sock", configDir = "\(dir)/config"
try? FileManager.default.removeItem(atPath: configDir)

// A: a client that does not satisfy the signing requirement is dropped.
let rejecting = Helper(requirement: "identifier \"org.test.other\"", socketPath: socketPath, configDir: configDir)
let denied = controlConnect(socketPath)
check(receiveMessage(on: denied) == nil, "client with the wrong signing identity is disconnected")
rejecting.stop()

let helper = Helper(requirement: "identifier \"org.test.client\"", socketPath: socketPath, configDir: configDir)
var control = controlConnect(socketPath)
var controlTimeout = timeval(tv_sec: 5, tv_usec: 0)
setsockopt(control, SOL_SOCKET, SO_RCVTIMEO, &controlTimeout, socklen_t(MemoryLayout<timeval>.size))
precondition(sendMessage(Data(#"{"requestBuildIdentifier":true}"#.utf8), on: control))
let buildMessage = receiveMessage(on: control)!
let buildInfo = try! JSONSerialization.jsonObject(with: buildMessage.payload) as! [String: String]
check(buildInfo["buildIdentifier"]?.count == 64 && buildMessage.descriptor == nil, "helper reports its running build")
config(control, blocked: ["example.org"], inspected: [], exceptions: ["org.test.client"])

// B: blocked by SNI parent domain; the connection is reset and an event is reported.
var c = tcpConnect(helper.port)
send(c, load("tracker"))
check(readAll(c, count: 1).isEmpty, "blocked flow is reset without data")
close(c)
var message = receiveMessage(on: control)!
var event = try! JSONDecoder().decode(Event.self, from: message.payload)
check(event.action == "blocked" && event.host == "tracker.example.org" && event.app == "org.test.client" && event.ip == "127.0.0.1", "blocked event names app, host, and destination")

// C: not blocked, excluded from inspection -> relayed to the original destination untouched.
c = tcpConnect(helper.port)
let allowed = load("allowed")
send(c, allowed)
check(readAll(c, count: allowed.count) == allowed, "passed flow reaches the original destination and back")
close(c)
message = receiveMessage(on: control)!
event = try! JSONDecoder().decode(Event.self, from: message.payload)
check(event.action == "passed" && event.host == "allowed.example.net", "passed event reports the server name")
let passedFlow = event.flow
check(passedFlow != nil && passedFlow != 0, "passed event carries a flow number")
message = receiveMessage(on: control)!
event = try! JSONDecoder().decode(Event.self, from: message.payload)
check(event.flow == passedFlow, "usage event carries the same flow number")
check(event.action == "usage" && event.app == "org.test.client" && event.up == UInt64(allowed.count) && event.down == UInt64(allowed.count),
      "usage event reports the bytes moved in each direction")

// D: an empty exception list includes all eligible apps -> the client socket is handed over with the ClientHello unread.
config(control, blocked: nil, inspected: [], exceptions: [])
c = tcpConnect(helper.port)
let relay = load("relay")
send(c, relay)
(message, event) = nextFlowEvent(control)
check(event.action == "relay" && event.host == "relay.example.net" && message.descriptor != nil, "relay event carries a descriptor")
let handed = message.descriptor!
var timeout = timeval(tv_sec: 3, tv_usec: 0)
setsockopt(handed, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
check(readAll(handed, count: relay.count) == relay, "handed-over socket still holds the whole ClientHello")
send(handed, Data("reply".utf8))
check(readAll(c, count: 5) == Data("reply".utf8), "handed-over socket talks to the original client")
close(handed); close(c)

// E: no server name -> never handed over, even for an inspected app.
c = tcpConnect(helper.port)
send(c, Data("GET / HTTP/1.1\r\n\r\n".utf8))
check(readAll(c, count: 18) == Data("GET / HTTP/1.1\r\n\r\n".utf8), "flow without a server name is passed through")
close(c)
(message, event) = nextFlowEvent(control)
check(event.action == "passed" && event.host.isEmpty, "no server name is reported as passed")

// F: losing the dashboard stops inspection and allows a new connection through.
close(control)
c = tcpConnect(helper.port)
send(c, relay)
check(readAll(c, count: relay.count) == relay, "new TLS flow passes through after the dashboard disconnects")
close(c)
control = controlConnect(socketPath)
setsockopt(control, SOL_SOCKET, SO_RCVTIMEO, &controlTimeout, socklen_t(MemoryLayout<timeval>.size))
(message, event) = nextFlowEvent(control)
check(event.action == "passed", "reconnected dashboard receives the passed event")

// G: invalid config is ignored; blocklist survives a restart without the dashboard.
config(control, blocked: ["bad_name"], inspected: nil)
c = tcpConnect(helper.port); send(c, load("tracker"))
check(readAll(c, count: 1).isEmpty, "invalid update leaves the previous blocklist in place")
close(c); close(control); helper.stop()
let restarted = Helper(requirement: "identifier \"org.test.client\"", socketPath: socketPath, configDir: configDir)
c = tcpConnect(restarted.port); send(c, load("tracker"))
check(readAll(c, count: 1).isEmpty, "blocklist persists across a restart")
close(c)
let mode = try! FileManager.default.attributesOfItem(atPath: "\(configDir)/settings.json")[.posixPermissions] as! Int
check(mode == 0o600, "settings file is mode 0600")
let socketMode = try! FileManager.default.attributesOfItem(atPath: socketPath)[.posixPermissions] as! Int
check(socketMode == 0o600, "control socket is mode 0600")
restarted.stop()
print("all helper checks passed")
