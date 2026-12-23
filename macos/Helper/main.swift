import Darwin
import Foundation
import OSLog
import Security

private let helperLog = Logger(subsystem: "org.mitmmyself", category: "helper")

func fail(_ reason: StaticString, detail: String? = nil) -> Never {
    helperLog.error("Helper startup failed: \(reason.description, privacy: .public)")
    FileHandle.standardError.write(Data("mitm-myself-helper: \(detail ?? reason.description)\n".utf8))
    exit(2)
}

// Hidden mode: restore pf after the helper exits, even if it was killed.
if CommandLine.arguments.count == 4, CommandLine.arguments[1] == "--watchdog", let parent = pid_t(CommandLine.arguments[2]) {
    signal(SIGTERM, SIG_DFL)
    PacketFilter.watch(parent: parent, token: CommandLine.arguments[3])
}

let fileLimit = raiseFileLimit()
helperLog.notice("Monitoring helper started, file limit \(fileLimit, privacy: .public)")

var options: [String: String] = [:]
var flags: Set<String> = []
var arguments = CommandLine.arguments.dropFirst().makeIterator()
while let argument = arguments.next() {
    switch argument {
    case "--no-pf", "--utun", "--managed": flags.insert(argument)
    case "--user", "--client-requirement", "--vault-requirement", "--socket-path", "--config-dir", "--destination":
        guard let value = arguments.next() else { fail("missing option value", detail: "\(argument) needs a value") }
        options[argument] = value
    default: fail("unknown argument", detail: "unknown argument \(argument)")
    }
}

let usePF = !flags.contains("--no-pf")
let useTunnel = flags.contains("--utun")
if useTunnel, !usePF {
    fail("--utun needs pf, so it cannot be combined with --no-pf")
}

guard let user = options["--user"].flatMap({ uid_t($0) }), user != 0 else { fail("--user must be a non-root user ID") }
let clientRequirement = options["--client-requirement"]
guard let requirement = clientRequirement, !requirement.trimmingCharacters(in: .whitespaces).isEmpty
else { fail("--client-requirement must pin the dashboard's signing identity") }
if usePF {
    guard geteuid() == 0 else { fail("run with sudo, or pass --no-pf for local tests") }
    guard options["--destination"] == nil else { fail("--destination is for --no-pf tests only") }
}

let managed = flags.contains("--managed")
guard !managed || useTunnel else { fail("--managed requires --utun") }

signal(SIGPIPE, SIG_IGN)
let configDirectory = options["--config-dir"].map { URL(fileURLWithPath: $0) }
    ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    .appendingPathComponent("org.mitmmyself.Helper", isDirectory: true)
let settings = Settings(directory: configDirectory)
let socketPath = options["--socket-path"] ?? helperSocketPath(user: user)
let managedTunnel = managed ? ManagedTunnel(user: user) : nil
let standaloneObservation = usePF && !managed ? PacketObservation() : nil
let packetTotals: (@Sendable () -> TunnelPacketTotals?)? = if let managedTunnel {
    managedTunnel.packetTotals
} else if let standaloneObservation {
    { standaloneObservation.snapshot }
} else {
    nil
}

let control = ControlServer(
    path: socketPath,
    user: user, requirement: requirement, settings: settings,
    setMonitoring: managedTunnel?.setMonitoring, packetTotals: packetTotals
)

var override: sockaddr_storage?
if let text = options["--destination"] {
    let parts = text.split(separator: ":")
    var hints = addrinfo()
    hints.ai_socktype = SOCK_STREAM
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV
    var list: UnsafeMutablePointer<addrinfo>?
    guard parts.count == 2, getaddrinfo(String(parts[0]), String(parts[1]), &hints, &list) == 0, let info = list
    else { fail("--destination must be ipv4:port") }
    var storage = sockaddr_storage()
    memcpy(&storage, info.pointee.ai_addr, Int(info.pointee.ai_addrlen))
    freeaddrinfo(list)
    override = storage
}

let proxy = Proxy(settings: settings, control: control, user: user, destinationOverride: override,
                  vaultRequirement: options["--vault-requirement"])
if let managedTunnel {
    managedTunnel.proxy = proxy
}

guard control.start() else { fail("could not create the control socket") }
helperLog.notice("Monitoring control socket is listening")
var tunnel: Tunnel?
var port4: UInt16?
var port6: UInt16?
if managed {
    // The dashboard enables routing after authenticating.
} else if useTunnel {
    let created = Tunnel(proxy: proxy)
    guard created.start() else { fail("could not create the utun interface") }
    tunnel = created
} else {
    port4 = proxy.listen(on: "127.0.0.1", family: AF_INET)
    port6 = proxy.listen(on: "::1", family: AF_INET6)
    guard port4 != nil else { fail("could not listen on 127.0.0.1") }
}

let token: String?
if usePF, !managed {
    let rules: String
    if let tunnel {
        rules = PacketFilter.tunnelRules(user: user, interface: tunnel.interface, gateway: Tunnel.gateway, gateway6: tunnel.gateway6)
    } else {
        guard let port4, let port6 else { fail("could not listen on ::1") }
        rules = PacketFilter.rules(user: user, port4: port4, port6: port6)
    }
    guard let enabled = PacketFilter.install(rules) else { fail("pf rules could not be loaded") }
    token = enabled
    let watchdog = Process()
    watchdog.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
    watchdog.arguments = ["--watchdog", String(getpid()), enabled]
    try? watchdog.run()
} else {
    token = nil
}

setvbuf(stdout, nil, _IOLBF, 0)
standaloneObservation?.start()
helperLog.notice("Monitoring helper is ready")
if let tunnel {
    print("mitm-myself-helper: tunnel \(tunnel.interface), pf active for user \(user)")
} else if let port4 {
    print("mitm-myself-helper: listening on 127.0.0.1:\(port4)\(usePF ? ", pf active for user \(user)" : ", pf not used")")
}

let shouldRestorePF = usePF && !managed
let activeTunnel = tunnel
let enableToken = token
func stop() -> Never {
    helperLog.notice("Monitoring helper is stopping")
    standaloneObservation?.stop()
    if shouldRestorePF {
        PacketFilter.remove(token: enableToken)
    }
    _ = managedTunnel?.setMonitoring(false)
    activeTunnel?.stop()
    unlink(socketPath)
    exit(0)
}

var sources: [DispatchSourceSignal] = []
for number in [SIGINT, SIGTERM, SIGHUP] {
    signal(number, SIG_IGN)
    let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
    source.setEventHandler { stop() }
    source.resume()
    sources.append(source)
}

dispatchMain()
