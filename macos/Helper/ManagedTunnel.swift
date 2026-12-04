import Foundation
import OSLog

final class ManagedTunnel: @unchecked Sendable {
    private let user: uid_t
    private let lock = NSLock()
    private let log = Logger(subsystem: "org.mitmmyself", category: "helper")
    private var session: (tunnel: Tunnel, token: String, watchdog: Process, observation: PacketObservation)?
    var proxy: Proxy?

    init(user: uid_t) {
        self.user = user
    }

    func packetTotals() -> TunnelPacketTotals? {
        lock.withLock { session?.observation.snapshot }
    }

    func setMonitoring(_ enabled: Bool) -> Bool {
        lock.withLock {
            if !enabled {
                if let session {
                    session.observation.stop()
                    PacketFilter.remove(token: session.token)
                    session.watchdog.terminate()
                    session.watchdog.waitUntilExit()
                    session.tunnel.stop()
                    self.session = nil
                    log.notice("Monitoring stopped")
                }
                return false
            }
            if session != nil {
                return true
            }
            guard let proxy else { return false }
            let tunnel = Tunnel(proxy: proxy)
            guard tunnel.start() else {
                log.error("Could not start the monitoring tunnel")
                return false
            }
            let rules = PacketFilter.tunnelRules(user: user, interface: tunnel.interface, gateway: Tunnel.gateway, gateway6: tunnel.gateway6)
            guard let token = PacketFilter.install(rules) else {
                tunnel.stop()
                log.error("Could not install monitoring rules")
                return false
            }
            let watchdog = Process()
            watchdog.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
            watchdog.arguments = ["--watchdog", String(getpid()), token]
            do {
                try watchdog.run()
            } catch {
                PacketFilter.remove(token: token)
                tunnel.stop()
                log.error("Could not start the monitoring watchdog")
                return false
            }
            let observation = PacketObservation()
            session = (tunnel, token, watchdog, observation)
            observation.start()
            log.notice("Monitoring started")
            return true
        }
    }
}
