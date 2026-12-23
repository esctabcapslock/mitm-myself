import AppKit
import Foundation
import OSLog

private let vaultLog = Logger(subsystem: "org.mitmmyself", category: "vault")

/// Points the vault connection's exit handler back at the bridge, which owns that connection.
private final class ExitRelay: @unchecked Sendable {
    /// Set once, right after the bridge is created and before the vault can exit.
    weak var bridge: VaultBridge?
}

private final class VaultBridge: @unchecked Sendable {
    typealias Reply = @convention(c) (UnsafeRawPointer?, Int, UnsafeMutableRawPointer?) -> Void

    private let client: VaultClient
    /// Set when the vault process exited; the next history request reports it with its reason.
    @MainActor private var vaultRestarted: VaultExit.Reason?
    /// Exits before this were already reported.
    @MainActor private var lastExit = Date()
    /// Counts unlocks, so an exit from before the latest one is not reported.
    @MainActor private var unlocks = 0
    @MainActor private lazy var monitoring = MonitoringModel(client: client)
    @MainActor private var monitoringTask: Task<Void, Never>?
    @MainActor private lazy var lists = ListsModel(client: client, monitoring: monitoring)
    @MainActor private lazy var inspection = InspectionModel(client: client, monitoring: monitoring)

    init?() {
        guard let requirement = Bundle.main.object(forInfoDictionaryKey: "VaultServiceRequirement") as? String,
              !requirement.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else { return nil }
        let exits = ExitRelay()
        client = VaultClient(serviceRequirement: requirement) {
            Task { @MainActor in exits.bridge?.vaultExited() }
        }
        exits.bridge = self
    }

    /// The vault process ended, so its unlocked state is gone. Inspection stops at once, so the
    /// helper passes connections through instead of handing them to a locked vault.
    @MainActor private func vaultExited() {
        inspection.didLock()
        NSApp.requestUserAttention(.criticalRequest)
        let since = lastExit
        lastExit = Date()
        let unlocks = unlocks
        Task { @MainActor in
            let reason = await VaultExit.find(since: since.addingTimeInterval(-5))
            vaultLog.error("Vault stopped unexpectedly: \(reason.reason, privacy: .public)")
            guard unlocks == self.unlocks else { return }
            self.vaultRestarted = reason
        }
    }

    @MainActor private func didUnlock(_ result: VaultUnlockResult) {
        unlocks += 1
        vaultRestarted = nil
        inspection.didUnlock(result)
        startMonitoringLink()
    }

    func request(_ operation: UInt32, data: Data, reply: @escaping @Sendable (Data?) -> Void) {
        if (7 ... 9).contains(operation) {
            Task { @MainActor in
                self.requestMonitoring(operation, reply: reply)
            }
            return
        }
        if (23 ... 26).contains(operation) {
            requestAccount(operation, data: data, reply: reply)
            return
        }
        if operation == 28 {
            Task { @MainActor in
                self.startMonitoringLink()
                await reply(self.lists.blockDomain(String(decoding: data, as: UTF8.self)))
            }
            return
        }
        if [27, 30, 31, 32, 33, 34, 35].contains(operation) {
            Task { @MainActor in
                await self.requestInspection(operation, data: data, reply: reply)
            }
            return
        }
        if (20 ... 22).contains(operation) {
            Task { @MainActor in
                self.startMonitoringLink()
                switch operation {
                case 20: await reply(self.lists.load(data.first ?? 255))
                case 21: await reply(self.lists.save(data.first ?? 255, text: String(decoding: data.dropFirst(), as: UTF8.self)))
                default: await reply(self.lists.updateDomains())
                }
            }
            return
        }
        if (10 ... 19).contains(operation) {
            Task { @MainActor in
                await self.requestInspection(operation, data: data, reply: reply)
            }
            return
        }
        guard let endpoint = client.endpoint(onError: { _ in reply(nil) }) else { return reply(nil) }
        let unlocked: @Sendable (Data?) -> Void = { result in
            if let result, let value = try? JSONDecoder().decode(VaultUnlockResult.self, from: result) {
                Task { @MainActor in
                    self.didUnlock(value)
                    reply(result)
                }
            } else {
                reply(result)
            }
        }
        switch operation {
        case 0: endpoint.accessState(reply: reply)
        case 3: endpoint.unlockWithTouchID(reply: unlocked)
        case 4:
            Task { @MainActor in
                if let exit = self.vaultRestarted {
                    self.vaultRestarted = nil
                    let detail = (try? JSONEncoder().encode(exit)) ?? Data("{}".utf8)
                    return reply(Data((Self.restartedMarker + "\n").utf8) + detail)
                }
                endpoint.snapshot { data in
                    Task { @MainActor in
                        reply(Self.history(data))
                    }
                }
            }
        case 5:
            endpoint.lock { success in
                Task { @MainActor in
                    if success {
                        self.inspection.didLock()
                    }
                    reply(success ? Data([1]) : nil)
                }
            }
        case 6: endpoint.clearHistory { reply($0 ? Data([1]) : nil) }
        case 36:
            // Only a vault crash report is revealed.
            let url = URL(fileURLWithPath: String(decoding: data, as: UTF8.self)).standardizedFileURL
            let reports = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/DiagnosticReports")
            guard url.deletingLastPathComponent() == reports.standardizedFileURL,
                  url.lastPathComponent.hasPrefix("Vault"), url.pathExtension == "ips"
            else { return reply(nil) }
            Task { @MainActor in
                NSWorkspace.shared.activateFileViewerSelecting([url])
                reply(Data([1]))
            }
        case 29:
            guard let id = UInt64(String(decoding: data, as: UTF8.self)) else { return reply(nil) }
            endpoint.flowBody(id, reply: reply)
        default: reply(nil)
        }
    }

    @MainActor
    private static func history(_ data: Data?) -> Data? {
        guard let data,
              var snapshot = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let rows = snapshot["recent"] as? [[String]]
        else { return nil }
        var apps: [String: String] = [:]
        var dates: [String: String] = [:]
        for row in rows where row.count >= 2 {
            let stamp = row[0]
            if dates[stamp] == nil, let seconds = Int64(stamp) {
                dates[stamp] = Date(timeIntervalSince1970: TimeInterval(seconds))
                    .formatted(date: .abbreviated, time: .standard)
            }
            let app = row[1]
            if apps[app] == nil {
                apps[app] = appDisplayName(app)
            }
        }
        snapshot["appNames"] = apps
        snapshot["dates"] = dates
        return try? JSONSerialization.data(withJSONObject: snapshot)
    }

    @MainActor
    private static func appDisplayName(_ identifier: String) -> String {
        if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: identifier) {
            return applicationName(at: url)
        }
        switch identifier {
        case "org.mitmmyself.Vault": return String(localized: "mitm-myself Vault")
        case "Unknown app": return String(localized: "Unknown app")
        default: return identifier
        }
    }

    private func requestAccount(_ operation: UInt32, data: Data, reply: @escaping @Sendable (Data?) -> Void) {
        if operation == 26 {
            let on = CGEventSource.flagsState(.combinedSessionState).contains(.maskAlphaShift)
            return reply(Data([on ? 1 : 0]))
        }
        guard let endpoint = client.endpoint(onError: { _ in reply(nil) }) else { return reply(nil) }
        switch operation {
        case 23:
            let password = data.dropFirst(2)
            endpoint.unlock(Data(password), setup: data.first == 1, enableTouchID: data.dropFirst().first == 1) { result in
                guard let result, let value = try? JSONDecoder().decode(VaultUnlockResult.self, from: result) else {
                    return reply(result)
                }
                Task { @MainActor in
                    self.didUnlock(value)
                    reply(result)
                }
            }
        case 24: endpoint.disableTouchID { reply($0 ? Data([1]) : nil) }
        default:
            endpoint.reset { success in
                Task { @MainActor in
                    if success {
                        self.inspection.didReset()
                        self.monitoring.link?.setBlocked([])
                    }
                    reply(success ? Data([1]) : nil)
                }
            }
        }
    }

    /// History reply meaning the vault process restarted and is locked.
    private static let restartedMarker = "vault-restarted"

    @MainActor
    private func startMonitoringLink() {
        if monitoringTask == nil {
            let link = monitoring.link
            monitoringTask = Task { await link?.run() }
        }
    }

    @MainActor
    private func requestInspection(_ operation: UInt32, data: Data, reply: @escaping @Sendable (Data?) -> Void) async {
        startMonitoringLink()
        switch operation {
        case 11: await inspection.manageCertificate(inspection.hasCertificate ? .export : .create, openAfterSaving: true)
        case 12: await inspection.manageCertificate(.export, openAfterSaving: false)
        case 13: await inspection.manageCertificate(.rotate, openAfterSaving: false)
        case 14: await inspection.manageCertificate(.remove, openAfterSaving: false)
        case 15: inspection.setEnabled(data.first == 1)
        case 16: inspection.trustCertificate()
        case 17: await inspection.chooseApps()
        case 18: inspection.removeApp(String(decoding: data, as: UTF8.self))
        case 19: await inspection.saveExceptions()
        case 30: inspection.setNodeTrust(data.first == 1)
        case 31: inspection.setUvTrust(data.first == 1)
        case 32: inspection.setPythonTrust(data.first == 1)
        case 33: await inspection.chooseCertifi()
        case 34: inspection.removeCertifi(String(decoding: data, as: UTF8.self))
        case 35: inspection.addCertifi(path: String(decoding: data, as: UTF8.self))
        case 27: await inspection.excludeApp(String(decoding: data, as: UTF8.self))
        default: break
        }
        reply(inspection.state())
    }

    @MainActor
    private func requestMonitoring(_ operation: UInt32, reply: @escaping @Sendable (Data?) -> Void) {
        startMonitoringLink()
        monitoring.refreshMonitoringStatus()
        if monitoring.monitoringActive {
            monitoring.link?.requestPacketTotals()
        }
        switch operation {
        case 8: monitoring.startMonitoring()
        case 9: monitoring.stopMonitoring()
        default: break
        }
        reply(try? JSONEncoder().encode(BridgeMonitoringState(
            active: monitoring.monitoringActive,
            busy: monitoring.monitoringBusy,
            updateAvailable: monitoring.helperUpdateAvailable,
            error: monitoring.monitoringError,
            installed: monitoring.installedHelper.map {
                BridgeHelperBuild($0, identifier: monitoring.installedHelperIdentifier)
            },
            bundled: BridgeHelperBuild(monitoring.bundledHelper),
            packets: monitoring.monitoringActive ? monitoring.packetTotals.map { BridgePackets(packets: $0.packets, ipBytes: $0.ipBytes, ipFamilies: $0.ipFamilies ?? [:], ipProtocols: $0.ipProtocols ?? [:]) } : nil
        )))
    }
}

private struct BridgeMonitoringState: Encodable {
    let active: Bool
    let busy: Bool
    let updateAvailable: Bool
    let error: String?
    let installed: BridgeHelperBuild?
    let bundled: BridgeHelperBuild
    let packets: BridgePackets?
}

private struct BridgePackets: Encodable {
    let packets: UInt64
    let ipBytes: UInt64
    let ipFamilies: [String: UInt64]
    let ipProtocols: [String: UInt64]
}

private struct BridgeHelperBuild: Encodable {
    let version: String?
    let identifier: String?
    let date: String?

    init(_ build: MonitoringInstaller.Build, identifier: String? = nil) {
        version = build.version
        self.identifier = identifier ?? build.identifier
        date = build.date?.formatted(date: .abbreviated, time: .shortened)
    }
}

private final class BridgeReply: @unchecked Sendable {
    private let lock = NSLock()
    private var callback: VaultBridge.Reply?
    private let context: UnsafeMutableRawPointer?

    init(_ callback: @escaping VaultBridge.Reply, context: UnsafeMutableRawPointer?) {
        self.callback = callback
        self.context = context
    }

    func finish(_ data: Data?) {
        lock.lock()
        let callback = callback
        self.callback = nil
        lock.unlock()
        if let data {
            data.withUnsafeBytes { callback?($0.baseAddress, $0.count, context) }
        } else {
            callback?(nil, 0, context)
        }
    }
}

@_cdecl("mitm_vault_connect")
public func bridgeConnect() -> UnsafeMutableRawPointer? {
    VaultBridge().map { Unmanaged.passRetained($0).toOpaque() }
}

@_cdecl("mitm_vault_disconnect")
public func bridgeDisconnect(_ handle: UnsafeMutableRawPointer) {
    Unmanaged<VaultBridge>.fromOpaque(handle).release()
}

@_cdecl("mitm_vault_request")
public func bridgeRequest(_ handle: UnsafeMutableRawPointer, _ operation: UInt32, _ bytes: UnsafeRawPointer?,
                          _ count: Int, _ context: UnsafeMutableRawPointer?,
                          _ callback: @escaping @convention(c) (UnsafeRawPointer?, Int, UnsafeMutableRawPointer?) -> Void)
{
    let bridge = Unmanaged<VaultBridge>.fromOpaque(handle).takeUnretainedValue()
    let data = bytes.map { Data(bytes: $0, count: count) } ?? Data()
    let reply = BridgeReply(callback, context: context)
    bridge.request(operation, data: data) { reply.finish($0) }
}
