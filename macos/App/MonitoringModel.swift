import Combine
import Foundation
import OSLog
import ServiceManagement

private let monitoringLog = Logger(subsystem: "org.mitmmyself", category: "monitoring")

@MainActor
class MonitoringModel: ObservableObject {
    let client: VaultClient?

    init() {
        guard let requirement = Bundle.main.object(forInfoDictionaryKey: "VaultServiceRequirement") as? String,
              !requirement.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            client = nil
            return
        }
        client = VaultClient(serviceRequirement: requirement)
    }

    init(client: VaultClient) {
        self.client = client
    }

    @Published private(set) var monitoringError: String?
    @Published private(set) var helperConnected = false
    @Published private(set) var monitoringActive = false
    @Published private(set) var packetTotals: TunnelPacketTotals?
    @Published private(set) var monitoringInstalled = false
    @Published private(set) var monitoringBusy = false
    @Published private(set) var helperUpdateAvailable = false
    private var pendingMonitoring: Bool?
    private var monitoringWaitStarted: ContinuousClock.Instant?
    private lazy var dashboardRequirement = MonitoringInstaller.dashboardRequirement()
    let bundledHelper = MonitoringInstaller.bundledBuild
    @Published private(set) var installedHelper: MonitoringInstaller.Build?
    @Published private var runningHelperBuild: String?
    @Published var helperUpdatePresented = false

    var installedHelperIdentifier: String? {
        installedHelper?.identifier ?? runningHelperBuild
    }

    func refreshMonitoringStatus() {
        let installed = MonitoringInstaller.installation
        if installedHelper != installed?.build {
            installedHelper = installed?.build
        }
        if monitoringInstalled != (installed != nil) {
            monitoringInstalled = installed != nil
        }
        let update = installed != nil &&
            (installed?.requirement != dashboardRequirement ||
                installed?.vaultRequirement != MonitoringInstaller.vaultRequirement ||
                installedHelperIdentifier.map { $0 != bundledHelper.identifier } == true)
        if helperUpdateAvailable != update {
            helperUpdateAvailable = update
        }
        if let started = monitoringWaitStarted, started.duration(to: .now) >= .seconds(8) {
            monitoringWaitStarted = nil
            monitoringLog.error("Monitoring helper connection timed out")
            Task {
                let signingFailure = await Task.detached(priority: .utility) {
                    MonitoringInstaller.wasBlockedByCodeSigning()
                }.value
                guard monitoringBusy, monitoringWaitStarted == nil else { return }
                finishMonitoringChange()
                if signingFailure {
                    monitoringLog.error("macOS rejected the monitoring helper code signature")
                    monitoringError = String(localized: "macOS blocked monitoring because of the helper’s code signature.")
                } else {
                    monitoringError = String(localized: "Monitoring did not connect.")
                }
            }
        }
    }

    private func finishMonitoringChange() {
        monitoringWaitStarted = nil
        pendingMonitoring = nil
        monitoringBusy = false
    }

    func startMonitoring() {
        guard !monitoringBusy else { return }
        monitoringError = nil
        monitoringBusy = true
        if !monitoringInstalled || helperUpdateAvailable || !helperConnected {
            guard let dashboardRequirement else {
                finishMonitoringChange()
                monitoringError = String(localized: "The app signature could not be verified.")
                return
            }
            Task {
                if !monitoringInstalled {
                    let legacy = SMAppService.daemon(plistName: "org.mitmmyself.Helper.plist")
                    if legacy.status == .enabled || legacy.status == .requiresApproval {
                        try? await legacy.unregister()
                    }
                }
                let installed = await Task.detached(priority: .userInitiated) {
                    MonitoringInstaller.install(requirement: dashboardRequirement)
                }.value
                guard installed else {
                    finishMonitoringChange()
                    monitoringError = String(localized: "The monitoring service could not be installed.")
                    monitoringLog.error("Monitoring service installation failed")
                    return
                }
                refreshMonitoringStatus()
                requestMonitoring(true)
            }
        } else {
            requestMonitoring(true)
        }
    }

    private func requestMonitoring(_ enabled: Bool) {
        monitoringBusy = true
        pendingMonitoring = enabled
        monitoringWaitStarted = .now
        link?.setMonitoring(enabled)
    }

    func stopMonitoring() {
        guard !monitoringBusy else { return }
        monitoringError = nil
        requestMonitoring(false)
    }

    lazy var link: HelperLink? = client.map { client in
        HelperLink(client: client, onStatus: { [weak self] connected in
            Task { @MainActor in
                guard let self else { return }
                self.helperConnected = connected
                if connected, let requested = self.pendingMonitoring {
                    self.link?.setMonitoring(requested)
                }
                if !connected {
                    self.monitoringActive = false
                    self.packetTotals = nil
                    self.runningHelperBuild = nil
                }
                self.refreshMonitoringStatus()
            }
        }, onBuildIdentifier: { [weak self] identifier in
            Task { @MainActor in
                guard let self else { return }
                self.runningHelperBuild = identifier
                self.refreshMonitoringStatus()
            }
        }, onMonitoring: { [weak self] state in
            Task { @MainActor in
                guard let self else { return }
                self.monitoringActive = state.monitoringActive
                if state.monitoringActive {
                    self.link?.requestPacketTotals()
                } else {
                    self.packetTotals = nil
                }
                if state.monitoringStartFailed {
                    self.monitoringError = String(localized: "Monitoring could not start.")
                }
                if self.pendingMonitoring == state.monitoringActive || state.monitoringStartFailed {
                    self.finishMonitoringChange()
                }
            }
        }, onPacketTotals: { [weak self] totals in
            Task { @MainActor in
                guard let self else { return }
                if self.monitoringActive, self.packetTotals != totals {
                    self.packetTotals = totals
                }
            }
        })
    }
}
