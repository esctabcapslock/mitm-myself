import AppKit
import Charts
import CoreGraphics
import Foundation
import OSLog
import Security
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

private let monitoringLog = Logger(subsystem: "org.mitmmyself", category: "monitoring")

private struct Snapshot: Decodable, Equatable, Sendable {
    struct Connection: Decodable, Equatable, Identifiable {
        let id: Int64
        let date: Date
        let app: String
        let host: String
        let ip: String
        let transport: String
        let tracker: Bool
        let inspected: Bool
        let privacyFlag: Bool
        let blocked: Bool
        let tls: Bool
        let inspectionFailed: Bool

        init(from decoder: Decoder) throws {
            var fields = try decoder.unkeyedContainer()
            let timestamp = try fields.decode(String.self)
            guard let seconds = Int64(timestamp) else {
                throw DecodingError.dataCorruptedError(in: fields, debugDescription: "Invalid timestamp")
            }
            date = Date(timeIntervalSince1970: TimeInterval(seconds))
            app = try fields.decode(String.self)
            host = try fields.decode(String.self)
            ip = try fields.decode(String.self)
            transport = try fields.decode(String.self)
            tracker = try fields.decode(String.self) == "1"
            let state = try fields.decode(String.self)
            let hits = try fields.decode(String.self)
            inspected = state == "inspected"
            privacyFlag = inspected && (Int(hits) ?? 0) > 0
            blocked = state == "blocked"
            tls = !host.isEmpty || state == "tls"
            inspectionFailed = state == "inspectionFailed"
            id = try Int64(fields.decode(String.self)) ?? 0
        }
    }

    struct Destination: Decodable, Hashable {
        let ip: String
        let transport: String
        let count: Int

        init(from decoder: Decoder) throws {
            var fields = try decoder.unkeyedContainer()
            ip = try fields.decode(String.self)
            transport = try fields.decode(String.self)
            let value = try fields.decode(String.self)
            guard let count = Int(value) else {
                throw DecodingError.dataCorruptedError(in: fields, debugDescription: "Invalid connection count")
            }
            self.count = count
        }
    }

    struct Activity: Decodable, Equatable {
        let liveEnd: String
        let hourStart: String
        let live: [[String]]
        let hourly: [[String]]
        let totals: [[String]]
        let apps: [[String]]
        let destinations: [[String]]
        let protocols: [[String]]?
        let ipFamilies: [[String]]?
    }

    let recent: [Connection]
    let stats: [Destination]
    let activity: Activity?
}

@MainActor
private final class DashboardModel: ObservableObject {
    let client: VaultClient? = {
        guard let requirement = Bundle.main.object(forInfoDictionaryKey: "VaultServiceRequirement") as? String,
              !requirement.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else { return nil }
        return VaultClient(serviceRequirement: requirement)
    }()

    @Published private(set) var monitoringError: LocalizedStringKey?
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
                    monitoringError = "macOS blocked monitoring because of the helper’s code signature."
                } else {
                    monitoringError = "Monitoring did not connect."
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
                monitoringError = "The app signature could not be verified."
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
                    monitoringError = "The monitoring service could not be installed."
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
        HelperLink(client: client, onStatus: { connected in
            Task { @MainActor in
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
        }, onBuildIdentifier: { identifier in
            Task { @MainActor in
                self.runningHelperBuild = identifier
                self.refreshMonitoringStatus()
            }
        }, onMonitoring: { state in
            Task { @MainActor in
                self.monitoringActive = state.monitoringActive
                if state.monitoringActive {
                    self.link?.requestPacketTotals()
                } else {
                    self.packetTotals = nil
                }
                if state.monitoringStartFailed {
                    self.monitoringError = "Monitoring could not start."
                }
                if self.pendingMonitoring == state.monitoringActive || state.monitoringStartFailed {
                    self.finishMonitoringChange()
                }
            }
        }, onPacketTotals: { totals in
            Task { @MainActor in
                if self.monitoringActive, self.packetTotals != totals {
                    self.packetTotals = totals
                }
            }
        })
    }

    @Published private(set) var unlocked = false
    private var publicCertificate: Data?
    var hasCertificate: Bool {
        publicCertificate != nil
    }

    @Published private(set) var certificateTrust: CertificateTrust = .checking

    enum CertificateTrust: Equatable {
        case checking, missing, untrusted, trusted, unavailable

        nonisolated static func check(_ bytes: Data) -> Self {
            guard let certificate = SecCertificateCreateWithData(nil, bytes as CFData) else { return .unavailable }
            let query: [String: Any] = [
                kSecClass as String: kSecClassCertificate,
                kSecMatchLimit as String: kSecMatchLimitAll,
                kSecReturnRef as String: true,
            ]
            var matches: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &matches)
            if status == errSecItemNotFound {
                return .missing
            }
            guard status == errSecSuccess, let certificates = matches as? [SecCertificate] else { return .unavailable }
            guard certificates.contains(where: { SecCertificateCopyData($0) as Data == bytes }) else { return .missing }
            var trust: SecTrust?
            guard SecTrustCreateWithCertificates(certificate, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
                  let trust, SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess
            else { return .unavailable }
            return SecTrustEvaluateWithError(trust, nil) ? .trusted : .untrusted
        }
    }

    private func setPublicCertificate(_ bytes: Data?) {
        publicCertificate = bytes
        certificateTrust = .checking
        updateInspection()
        Task { await refreshCertificateTrust() }
    }

    func refreshCertificateTrust() async {
        guard unlocked, let bytes = publicCertificate else { return }
        let state = await Task.detached(priority: .utility) { CertificateTrust.check(bytes) }.value
        guard unlocked, publicCertificate == bytes, certificateTrust != state else { return }
        certificateTrust = state
        updateInspection()
    }

    func openKeychainAccess() {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.keychainaccess"),
              NSWorkspace.shared.open(url)
        else {
            certificateStatus = String(localized: "Could not open Keychain Access.")
            return
        }
    }

    @Published var inspectionEnabled = UserDefaults.standard.bool(forKey: "HTTPSInspectionEnabled") {
        didSet {
            UserDefaults.standard.set(inspectionEnabled, forKey: "HTTPSInspectionEnabled")
            updateInspection()
        }
    }

    private var inspectionExceptions: [String] = []

    func setInspectionExceptions(_ apps: [String]) {
        inspectionExceptions = apps
        updateInspection()
    }

    private func updateInspection() {
        link?.configureInspection(exceptions: unlocked && certificateTrust == .trusted && inspectionEnabled ? inspectionExceptions : nil)
    }

    @Published private(set) var passwordState: VaultPasswordState?
    @Published private(set) var touchIDEnabled = false
    @Published private(set) var touchIDAvailable = false
    @Published private(set) var touchIDStatus = ""
    @Published var passwordPresented = false
    @Published var passwordError: String?
    @Published var resetConfirmation = false
    @Published var snapshot: Snapshot?
    @Published private(set) var historyRefreshFailed = false
    private var historyRequest: UUID?
    @Published var historyApp: String?
    @Published var showAllConnections = false
    @Published var clearHistoryConfirmation = false
    @Published var clearHistoryFailed = false
    @Published var status = String(localized: "Checking the vault…")
    @Published var pending = false
    @Published var rulesPresented = false
    @Published var activeList: ListKind?
    @Published var certificateConfirmation = false
    @Published private(set) var certificateBusy = false
    @Published private(set) var certificateStatus = ""

    private func certificateBytes(_ encoded: String) -> Data? {
        guard encoded.hasPrefix("der:") else { return Data(base64Encoded: encoded) }
        let hex = encoded.dropFirst(4)
        guard hex.count.isMultiple(of: 2) else { return nil }
        var result = Data()
        var start = hex.startIndex
        while start != hex.endIndex {
            let end = hex.index(start, offsetBy: 2)
            guard let byte = UInt8(hex[start ..< end], radix: 16) else { return nil }
            result.append(byte)
            start = end
        }
        return result
    }

    enum CertificateAction {
        case create, export, rotate, remove
    }

    func manageCertificate(_ action: CertificateAction, openAfterSaving: Bool = false) async {
        guard !certificateBusy, let client else { return }
        certificateBusy = true
        certificateStatus = String(localized: "Waiting for authentication…")
        defer { certificateBusy = false }

        let result = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingNewest(1))
        guard let endpoint = client.endpoint(onError: { _ in result.continuation.finish() }) else {
            certificateStatus = String(localized: "The vault is unavailable.")
            return
        }
        let reply: @Sendable (Data?) -> Void = { data in
            if let data {
                result.continuation.yield(data)
            }
            result.continuation.finish()
        }
        switch action {
        case .create: endpoint.createCertificate(reply: reply)
        case .export: endpoint.certificate(reply: reply)
        case .rotate: endpoint.rotateCertificate(reply: reply)
        case .remove: endpoint.removeCertificate(reply: reply)
        }
        var replies = result.stream.makeAsyncIterator()
        guard let response = await replies.next() else {
            certificateStatus = String(localized: "The certificate operation could not be completed.")
            return
        }
        if action == .remove {
            setPublicCertificate(nil)
            inspectionEnabled = false
            certificateStatus = String(localized: "Local certificate and key removed from the vault.")
            return
        }
        do {
            guard let encoded = try JSONDecoder().decode(String?.self, from: response),
                  let certificate = certificateBytes(encoded)
            else {
                certificateStatus = String(localized: "No local certificate is available.")
                return
            }
            setPublicCertificate(certificate)
            if action == .rotate {
                inspectionEnabled = false
            }

            let panel = NSSavePanel()
            panel.nameFieldStringValue = "mitm-myself-local-ca.cer"
            if let type = UTType(filenameExtension: "cer") {
                panel.allowedContentTypes = [type]
            }
            if await panel.begin() == .OK, let url = panel.url {
                try certificate.write(to: url, options: .atomic)
                certificateStatus = String(localized: "Public certificate exported.")
                if openAfterSaving, !NSWorkspace.shared.open(url) {
                    certificateStatus = String(localized: "Certificate saved. Could not open it.")
                }
            } else {
                switch action {
                case .create: certificateStatus = String(localized: "Certificate created and stored in the vault.")
                case .rotate: certificateStatus = String(localized: "The vault now uses the replacement certificate.")
                case .export, .remove: certificateStatus = ""
                }
            }
        } catch {
            certificateStatus = String(localized: "The public certificate could not be exported.")
        }
    }

    @Published private(set) var updatingDomains = false
    @Published private(set) var domainStatus = ""

    func updateDomains() async {
        guard !updatingDomains, let client else { return }
        updatingDomains = true
        domainStatus = String(localized: "Downloading List-KR…")
        defer { updatingDomains = false }

        do {
            let source = try await downloadDomains()
            let result = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingNewest(1))
            guard let endpoint = client.endpoint(onError: { _ in result.continuation.finish() }) else {
                domainStatus = String(localized: "The vault is unavailable.")
                return
            }
            endpoint.updateDomains(source) { success in
                result.continuation.yield(success)
                result.continuation.finish()
            }
            var replies = result.stream.makeAsyncIterator()
            let saved = await replies.next() ?? false
            domainStatus = saved ? String(localized: "List-KR updated.") : String(localized: "The vault could not save List-KR.")
        } catch {
            domainStatus = String(localized: "List-KR could not be downloaded.")
        }
    }

    private func downloadDomains() async throws -> String {
        let address = "https://cdn.jsdelivr.net/npm/@list-kr/filterslists@latest/dist/filterslist-DNS.txt"
        guard let url = URL(string: address) else { throw URLError(.badURL) }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForResource = 30
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }

        let (bytes, response) = try await session.bytes(from: url)
        let limit = 2_097_152
        guard let response = response as? HTTPURLResponse,
              response.statusCode == 200, response.url == url,
              response.expectedContentLength <= Int64(limit)
        else { throw URLError(.badServerResponse) }

        var data = Data()
        for try await byte in bytes {
            guard data.count < limit else { throw URLError(.dataLengthExceedsMaximum) }
            data.append(byte)
        }
        guard let text = String(data: data, encoding: .utf8) else { throw URLError(.cannotDecodeContentData) }
        return text
    }

    var canResetVault: Bool {
        !unlocked && (passwordState == .unlock || passwordState == .migrate)
    }

    var vaultButtonTitle: String {
        if unlocked {
            return String(localized: "Refresh History")
        }
        switch passwordState {
        case .setup: return String(localized: "Create Vault Password")
        case .unlock: return String(localized: "Unlock Vault")
        case .migrate: return String(localized: "Set Password for Existing Vault")
        case nil: return String(localized: "Check Vault")
        }
    }

    func checkPasswordState() {
        guard !pending else { return }
        pending = true
        status = String(localized: "Checking the vault…")
        let reply: @Sendable (Data?) -> Void = { data in
            Task { @MainActor in
                self.pending = false
                let access = data.flatMap { try? JSONDecoder().decode(VaultAccessState.self, from: $0) }
                self.passwordState = access?.password
                self.touchIDEnabled = access?.touchIDEnabled ?? false
                self.touchIDAvailable = access?.touchIDAvailable ?? false
                switch self.passwordState {
                case .setup: self.status = String(localized: "Create a password to start using your vault.")
                case .unlock: self.status = String(localized: "Unlock the vault to record and inspect connections.")
                case .migrate: self.status = String(localized: "Create a password for your existing vault.")
                case nil: self.status = String(localized: "Could not connect to the vault. Try checking again.")
                }
            }
        }
        guard let endpoint = client?.endpoint(onError: { _ in reply(nil) }) else { return reply(nil) }
        endpoint.accessState(reply: reply)
    }

    func unlock(_ password: String, setup: Bool, enableTouchID: Bool) {
        let failure = switch passwordState {
        case .migrate: String(localized: "Could not open the existing vault with its original key.")
        case .setup: String(localized: "Could not create the vault. Try again.")
        default: String(localized: "Could not unlock the vault. Check your password and try again.")
        }
        passwordError = nil
        openVault(failure: failure, enableTouchID: enableTouchID) { endpoint, reply in
            endpoint.unlock(Data(password.utf8), setup: setup, enableTouchID: enableTouchID, reply: reply)
        }
    }

    func unlockWithTouchID() {
        openVault(failure: String(localized: "Touch ID could not unlock the vault. Use your vault password to try again.")) { endpoint, reply in
            endpoint.unlockWithTouchID(reply: reply)
        }
    }

    private func openVault(failure: String, enableTouchID: Bool = false,
                           request: (VaultEndpoint, @escaping @Sendable (Data?) -> Void) -> Void)
    {
        guard !pending else { return }
        pending = true
        touchIDStatus = ""
        status = String(localized: "Opening the vault…")
        let reply: @Sendable (Data?) -> Void = { data in
            Task { @MainActor in
                self.pending = false
                guard let data, let result = try? JSONDecoder().decode(VaultUnlockResult.self, from: data) else {
                    self.status = failure
                    if self.passwordPresented {
                        self.passwordError = failure
                    }
                    return
                }
                if result.enrollmentFailed {
                    self.touchIDStatus = String(localized: "Touch ID setup did not complete. Your vault password still works.")
                } else if enableTouchID {
                    self.touchIDStatus = String(localized: "Touch ID is enabled for this vault.")
                }
                self.touchIDEnabled = result.touchIDEnabled
                if result.publicCertificate == nil {
                    self.inspectionEnabled = false
                }
                let apps = (result.inspectionExceptions ?? "").split(whereSeparator: \.isNewline).map(String.init)
                self.passwordState = .unlock
                self.unlocked = true
                self.setPublicCertificate(result.publicCertificate.flatMap(self.certificateBytes))
                self.status = ""
                self.historyRefreshFailed = false
                self.setInspectionExceptions(apps)
                self.passwordPresented = false
                self.load()
            }
        }
        guard let endpoint = client?.endpoint(onError: { _ in reply(nil) }) else { return reply(nil) }
        request(endpoint, reply)
    }

    func disableTouchID() {
        guard unlocked, !pending else { return }
        pending = true
        let reply: @Sendable (Bool) -> Void = { success in
            Task { @MainActor in
                self.pending = false
                if success {
                    self.touchIDEnabled = false
                }
                self.touchIDStatus = success ? String(localized: "Touch ID is disabled for this vault.") : String(localized: "Could not disable Touch ID.")
            }
        }
        guard let endpoint = client?.endpoint(onError: { _ in reply(false) }) else { return reply(false) }
        endpoint.disableTouchID(reply: reply)
    }

    func resetVault() {
        guard canResetVault, !pending else { return }
        pending = true
        status = String(localized: "Waiting for authentication to reset the vault…")
        let reply: @Sendable (Bool) -> Void = { success in
            Task { @MainActor in
                self.pending = false
                guard success else {
                    self.status = String(localized: "Vault reset was not completed.")
                    return
                }
                self.snapshot = nil
                self.historyRequest = nil
                self.certificateStatus = ""
                self.touchIDEnabled = false
                self.touchIDStatus = ""
                self.inspectionEnabled = false
                self.setPublicCertificate(nil)
                self.setInspectionExceptions([])
                self.link?.setBlocked([])
                self.passwordState = .setup
                self.status = String(localized: "Vault reset. Create a new password to get started.")
                self.passwordError = nil
                self.passwordPresented = true
            }
        }
        guard let endpoint = client?.endpoint(onError: { _ in reply(false) }) else { return reply(false) }
        endpoint.reset(reply: reply)
    }

    func lockVault() {
        guard !pending else { return }
        pending = true
        link?.configureInspection(exceptions: nil)
        let reply: @Sendable (Bool) -> Void = { success in
            Task { @MainActor in
                self.pending = false
                if success {
                    self.unlocked = false
                    self.setPublicCertificate(nil)
                    self.snapshot = nil
                    self.historyRequest = nil
                    self.showAllConnections = false
                    self.historyApp = nil
                    self.status = String(localized: "Unlock the vault to record and inspect connections.")
                } else {
                    self.updateInspection()
                    self.status = String(localized: "Could not confirm that the vault locked.")
                }
            }
        }
        guard let endpoint = client?.endpoint(onError: { _ in reply(false) }) else { return reply(false) }
        endpoint.lock(reply: reply)
    }

    func clearHistory() {
        guard unlocked, !pending else { return }
        pending = true
        historyRequest = nil
        let previous = snapshot
        snapshot = Snapshot(recent: [], stats: [], activity: nil)
        let reply: @Sendable (Bool) -> Void = { success in
            Task { @MainActor in
                guard self.pending else { return }
                self.pending = false
                if success {
                    self.historyApp = nil
                    self.showAllConnections = false
                } else {
                    self.snapshot = previous
                    self.clearHistoryFailed = true
                }
            }
        }
        guard let endpoint = client?.endpoint(onError: { _ in reply(false) }) else { return reply(false) }
        endpoint.clearHistory(reply: reply)
    }

    func load() {
        guard unlocked, !pending, historyRequest == nil else { return }
        let request = UUID()
        historyRequest = request
        let reply: @Sendable (Data?) -> Void = { data in
            Task { @MainActor in self.finishHistory(data, request: request) }
        }
        guard let endpoint = client?.endpoint(onError: { _ in reply(nil) }) else { return reply(nil) }
        endpoint.snapshot(reply: reply)
    }

    private func finishHistory(_ data: Data?, request: UUID) {
        guard historyRequest == request else { return }
        historyRequest = nil
        guard unlocked, !pending else { return }
        guard let data, let refreshed = try? JSONDecoder().decode(Snapshot.self, from: data) else {
            if !historyRefreshFailed {
                historyRefreshFailed = true
            }
            return
        }
        if snapshot != refreshed {
            snapshot = refreshed
        }
        if historyRefreshFailed {
            historyRefreshFailed = false
        }
    }
}

@MainActor
private final class RulesModel: ObservableObject {
    private let client: VaultClient
    @Published private(set) var loaded = false
    @Published private(set) var busy = false
    @Published private(set) var status = ""
    @Published var draft = ""
    @Published var selectedApps: [String: URL] = [:]
    @Published var appSelectionError = false

    init(client: VaultClient) {
        self.client = client
    }

    func load() async {
        guard !busy else { return }
        busy = true
        status = String(localized: "Waiting for authentication…")
        defer { busy = false }

        let result = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingNewest(1))
        guard let endpoint = client.endpoint(onError: { _ in result.continuation.finish() }) else {
            status = String(localized: "The vault is unavailable.")
            return
        }
        endpoint.rules { data in
            if let data {
                result.continuation.yield(data)
            }
            result.continuation.finish()
        }

        var replies = result.stream.makeAsyncIterator()
        guard let data = await replies.next() else {
            status = String(localized: "Inspection rules could not be unlocked.")
            return
        }
        do {
            draft = try JSONDecoder().decode(String?.self, from: data) ?? ""
            loaded = true
            status = ""
        } catch {
            status = String(localized: "The vault returned unreadable rules.")
        }
    }

    func save() async {
        guard loaded, !busy, draft.utf8.count <= 8192 else { return }
        busy = true
        status = String(localized: "Waiting for authentication…")
        defer { busy = false }

        let result = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingNewest(1))
        guard let endpoint = client.endpoint(onError: { _ in result.continuation.finish() }) else {
            status = String(localized: "The vault is unavailable.")
            return
        }
        endpoint.saveRules(draft) { saved in
            result.continuation.yield(saved)
            result.continuation.finish()
        }

        var replies = result.stream.makeAsyncIterator()
        if await replies.next() == true {
            status = String(localized: "Inspection rules saved.")
        } else {
            status = String(localized: "Could not save rules. Check the expressions and authenticate again.")
        }
    }
}

private enum ListKind: String, Identifiable {
    case blockedDomains, inspectionExceptions, replacements
    var id: String {
        rawValue
    }

    var title: String {
        switch self {
        case .blockedDomains: String(localized: "Blocked Domains")
        case .inspectionExceptions: String(localized: "Inspection Exceptions")
        case .replacements: String(localized: "Replacement Rules")
        }
    }

    var prompt: String {
        switch self {
        case .blockedDomains: String(localized: "Enter one domain per line. Subdomains are blocked too. Clear all lines to disable blocking.")
        case .inspectionExceptions: String(localized: "Choose apps to exclude from HTTPS inspection.")
        case .replacements: String(localized: "Enter one rule per line as: pattern => replacement. Regular expression matches in text request bodies of inspected apps are replaced with the literal text. Headers are not changed.")
        }
    }

    var invalid: String {
        switch self {
        case .blockedDomains: String(localized: "Could not save. Use one domain with a dot per line, then authenticate again.")
        case .inspectionExceptions: String(localized: "Could not save the app exceptions.")
        case .replacements: String(localized: "Could not save. Use at most 32 lines of pattern => replacement, and patterns that cannot match empty text.")
        }
    }

    var saved: String {
        switch self {
        case .blockedDomains: String(localized: "Saved. The network helper blocks these domains.")
        case .inspectionExceptions: String(localized: "Saved. The network helper applies it to new connections.")
        case .replacements: String(localized: "Saved. New inspected connections use these rules.")
        }
    }

    func load(_ endpoint: VaultEndpoint, _ reply: @escaping @Sendable (Data?) -> Void) {
        switch self {
        case .blockedDomains: endpoint.blockedDomains(reply: reply)
        case .inspectionExceptions: endpoint.inspectionExceptions(reply: reply)
        case .replacements: endpoint.replacements(reply: reply)
        }
    }

    func save(_ endpoint: VaultEndpoint, _ text: String, _ reply: @escaping @Sendable (Data?) -> Void) {
        switch self {
        case .blockedDomains: endpoint.saveBlockedDomains(text, reply: reply)
        case .inspectionExceptions: endpoint.saveInspectionExceptions(text, reply: reply)
        case .replacements: endpoint.saveReplacements(text, reply: reply)
        }
    }
}

@MainActor
private final class ListModel: ObservableObject {
    private let client: VaultClient
    private let kind: ListKind
    private let applied: @MainActor ([String]) -> Void
    @Published private(set) var loaded = false
    @Published private(set) var busy = false
    @Published private(set) var status = ""
    @Published var draft = ""
    @Published var selectedApps: [String: URL] = [:]
    @Published var appSelectionError = false

    init(client: VaultClient, kind: ListKind, applied: @escaping @MainActor ([String]) -> Void) {
        self.client = client
        self.kind = kind
        self.applied = applied
    }

    private func request(_ send: (VaultEndpoint, @escaping @Sendable (Data?) -> Void) -> Void) async -> String? {
        let result = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingNewest(1))
        guard let endpoint = client.endpoint(onError: { _ in result.continuation.finish() }) else {
            return nil
        }
        send(endpoint) { data in
            if let data {
                result.continuation.yield(data)
            }
            result.continuation.finish()
        }
        var replies = result.stream.makeAsyncIterator()
        guard let data = await replies.next() else { return nil }
        return try? JSONDecoder().decode(String?.self, from: data) ?? ""
    }

    private func apply(_ list: String) {
        applied(list.split(separator: "\n").map(String.init))
    }

    func load() async {
        guard !busy else { return }
        busy = true
        status = String(localized: "Waiting for authentication…")
        defer { busy = false }
        let kind = kind
        guard let list = await request({ kind.load($0, $1) }) else {
            status = String(localized: "Could not unlock this list.")
            return
        }
        draft = list
        loaded = true
        status = ""
        apply(list)
    }

    func save() async {
        guard loaded, !busy, draft.utf8.count <= 65536 else { return }
        busy = true
        status = String(localized: "Waiting for authentication…")
        defer { busy = false }
        let (kind, source) = (kind, draft)
        guard let list = await request({ kind.save($0, source, $1) }) else {
            status = kind.invalid
            return
        }
        draft = list
        apply(list)
        status = list.isEmpty ? String(localized: "The list is empty.") : kind.saved
    }
}

private struct ListEditor: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model: ListModel
    private let kind: ListKind

    init(client: VaultClient, kind: ListKind, applied: @escaping @MainActor ([String]) -> Void) {
        self.kind = kind
        _model = StateObject(wrappedValue: ListModel(client: client, kind: kind, applied: applied))
    }

    private var appIdentifiers: [String] {
        model.draft.split(whereSeparator: \.isNewline).map(String.init)
    }

    private func appURL(_ identifier: String) -> URL? {
        model.selectedApps[identifier] ?? NSWorkspace.shared.urlForApplication(withBundleIdentifier: identifier)
    }

    private func chooseApps() async {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = true
        panel.directoryURL = FileManager.default.urls(for: .applicationDirectory, in: .localDomainMask).first
        guard await panel.begin() == .OK else { return }
        var identifiers = appIdentifiers
        model.appSelectionError = false
        for url in panel.urls {
            var code: SecStaticCode?
            var information: CFDictionary?
            guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
                  SecCodeCopySigningInformation(code, [], &information) == errSecSuccess,
                  let fields = information as? [String: Any],
                  let identifier = fields[kSecCodeInfoIdentifier as String] as? String
            else {
                model.appSelectionError = true
                continue
            }
            model.selectedApps[identifier] = url
            if !identifiers.contains(identifier) {
                identifiers.append(identifier)
            }
        }
        model.draft = identifiers.joined(separator: "\n")
    }

    private var appsEditor: some View {
        VStack(alignment: .leading) {
            if appIdentifiers.isEmpty {
                Text("No apps excluded").foregroundStyle(.secondary)
                    .frame(maxHeight: .infinity)
            } else {
                List(appIdentifiers, id: \.self) { identifier in
                    let url = appURL(identifier)
                    let name = url.map { FileManager.default.displayName(atPath: $0.path) } ?? identifier
                    HStack {
                        if let url {
                            Image(nsImage: NSWorkspace.shared.icon(forFile: url.path))
                                .resizable()
                                .frame(width: 24, height: 24)
                                .accessibilityHidden(true)
                        }
                        Text(name)
                        Spacer()
                        Button(role: .destructive) {
                            model.draft = appIdentifiers.filter { $0 != identifier }.joined(separator: "\n")
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                        .accessibilityLabel(Text("Remove \(name)"))
                    }
                }
            }
            Button {
                Task { await chooseApps() }
            } label: {
                Label("Add Apps…", systemImage: "plus")
            }
            if model.appSelectionError {
                Text("Some apps could not be added.").foregroundStyle(.secondary)
            }
        }
        .disabled(model.busy)
    }

    var body: some View {
        VStack(alignment: .leading) {
            Text(kind.title).font(.headline)
            if model.loaded {
                Text(kind.prompt)
                if kind == .inspectionExceptions {
                    appsEditor
                } else {
                    TextEditor(text: $model.draft)
                        .font(.system(.body, design: .monospaced))
                        .accessibilityLabel(kind.title)
                        .disabled(model.busy)
                }
            }
            if !model.status.isEmpty {
                Text(model.status)
            }
            HStack {
                Button("Close") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(model.busy && model.loaded)
                if model.loaded {
                    Button("Save and Apply") { Task { await model.save() } }
                        .disabled(model.busy || model.draft.utf8.count > 65536)
                } else {
                    Button("Unlock List") { Task { await model.load() } }
                        .disabled(model.busy)
                }
            }
        }
        .textSelection(.enabled)
        .padding()
        .frame(minWidth: 440, minHeight: 300)
        .interactiveDismissDisabled(model.busy && model.loaded)
        .task { await model.load() }
    }
}

private struct RulesEditor: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model: RulesModel

    init(client: VaultClient) {
        _model = StateObject(wrappedValue: RulesModel(client: client))
    }

    var body: some View {
        VStack(alignment: .leading) {
            Text("Inspection Rules").font(.headline)
            if model.loaded {
                Text("Enter one regular expression per line. Clear all lines to disable matching.")
                TextEditor(text: $model.draft)
                    .font(.system(.body, design: .monospaced))
                    .accessibilityLabel("Regular expressions")
                    .disabled(model.busy)
                if model.draft.utf8.count > 8192 {
                    Text("Rules must fit within 8 KiB.")
                }
            }
            if !model.status.isEmpty {
                Text(model.status)
            }
            HStack {
                Button("Close") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(model.busy && model.loaded)
                if model.loaded {
                    Button("Save Rules") { Task { await model.save() } }
                        .disabled(model.busy || model.draft.utf8.count > 8192)
                } else {
                    Button("Unlock Rules") { Task { await model.load() } }
                        .disabled(model.busy)
                }
            }
        }
        .textSelection(.enabled)
        .padding()
        .frame(minWidth: 440, minHeight: 300)
        .interactiveDismissDisabled(model.busy && model.loaded)
        .task { await model.load() }
    }
}

@MainActor
private final class VaultPasswordForm: ObservableObject {
    @Published var password = ""
    @Published var confirmation = ""
    @Published var passwordVisible = false
    @Published var enableTouchID = false
    @Published private(set) var capsLockOn = false
    func monitorCapsLock() async {
        while !Task.isCancelled {
            let enabled = CGEventSource.flagsState(.combinedSessionState).contains(.maskAlphaShift)
            if capsLockOn != enabled {
                capsLockOn = enabled
            }
            do {
                try await Task.sleep(for: .milliseconds(100))
            } catch {
                return
            }
        }
    }
}

private struct VaultPasswordSheet: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var form = VaultPasswordForm()
    let state: VaultPasswordState
    let touchIDAvailable: Bool
    let touchIDEnabled: Bool
    let pending: Bool
    let error: String?
    let submit: (String, Bool, Bool) -> Void

    private var setup: Bool {
        state.requiresSetup
    }

    @ViewBuilder
    private func passwordField(_ title: LocalizedStringKey, text: Binding<String>) -> some View {
        if form.passwordVisible {
            TextField(title, text: text)
        } else if setup {
            if #available(macOS 14, *) {
                SecureField(title, text: text).textContentType(.newPassword)
            } else {
                SecureField(title, text: text)
            }
        } else {
            SecureField(title, text: text).textContentType(.password)
        }
    }

    var body: some View {
        Form {
            Text(setup ? String(localized: "Choose a Vault Password") : String(localized: "Unlock Vault"))
                .font(.headline)
            Label("Caps Lock is on", systemImage: "exclamationmark.triangle.fill")
                .font(.callout.weight(.semibold))
                .fixedSize(horizontal: false, vertical: true)
                .opacity(form.capsLockOn ? 1 : 0)
                .accessibilityHidden(!form.capsLockOn)
            passwordField(setup ? "New vault password" : "Vault password", text: $form.password)
            if setup {
                passwordField("Confirm vault password", text: $form.confirmation)
                Text("Use at least 12 characters. Keep a copy of your password to recover your vault.")
            }
            Toggle("Show password", isOn: $form.passwordVisible)
            if touchIDAvailable {
                Toggle(touchIDEnabled ? String(localized: "Set up Touch ID again") : String(localized: "Enable Touch ID on this Mac"), isOn: $form.enableTouchID)
            }
            if let error {
                Label(error, systemImage: "exclamationmark.circle")
                    .fixedSize(horizontal: false, vertical: true)
            }
            if pending {
                ProgressView("Opening the vault…")
            }
            HStack {
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(pending)
                Button(setup ? String(localized: "Create Password") : String(localized: "Unlock")) {
                    submit(form.password, setup, form.enableTouchID)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(pending || form.password.isEmpty || form.password.utf8.count > 1024 ||
                    (setup && (form.password.count < 12 || form.password != form.confirmation)))
            }
        }
        .textSelection(.enabled)
        .padding()
        .frame(minWidth: 370, idealWidth: 440)
        .interactiveDismissDisabled(pending)
        .task { await form.monitorCapsLock() }
    }
}

private struct AppDisplay {
    let name: String
    let icon: NSImage?

    init(_ identifier: String) {
        let workspace = NSWorkspace.shared
        if let url = workspace.urlForApplication(withBundleIdentifier: identifier) {
            name = FileManager.default.displayName(atPath: url.path)
            icon = workspace.icon(forFile: url.path)
        } else {
            switch identifier {
            case "org.mitmmyself.Vault": name = String(localized: "mitm-myself Vault")
            case "Unknown app": name = String(localized: "Unknown app")
            default: name = identifier
            }
            icon = nil
        }
    }

    var label: some View {
        Label {
            Text(name)
        } icon: {
            if let icon {
                Image(nsImage: icon)
                    .resizable()
                    .frame(width: 18, height: 18)
            } else {
                Image(systemName: "app")
            }
        }
    }
}

private struct ConnectionCharts: View {
    let activity: Snapshot.Activity?
    let packetTotals: TunnelPacketTotals?

    private struct Point: Identifiable {
        let date: Date
        let value: Double
        var id: Date {
            date
        }
    }

    private struct Rank: Identifiable {
        let id: String
        let value: Int
    }

    private func series(_ rows: [[String]], last: String, count: Int, step: Int, divisor: Double = 1) -> [Point] {
        guard let end = Int(last) else { return [] }
        var values: [Int: Int] = [:]
        for row in rows {
            if row.count == 2, let second = Int(row[0]), let count = Int(row[1]) {
                values[second] = count
            }
        }
        return (0 ..< count).reversed().map { index in
            let second = end - index * step
            return Point(date: Date(timeIntervalSince1970: Double(second)), value: Double(values[second, default: 0]) / divisor)
        }
    }

    private func metric(_ title: LocalizedStringKey, _ value: Int) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(value, format: .number).font(.title2.monospacedDigit())
            Text(title).font(.callout).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private func summary(_ totals: [Int]) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 24) {
                metrics(totals)
            }.fixedSize(horizontal: true, vertical: false)
            VStack(alignment: .leading, spacing: 12) {
                metrics(totals)
            }
        }
    }

    @ViewBuilder
    private func metrics(_ totals: [Int]) -> some View {
        metric("Recorded connections", totals[0])
        metric("HTTPS inspected", totals[1])
        metric("Blocked", totals[2])
    }

    private func timeline(_ title: LocalizedStringKey, detail: LocalizedStringKey, points: [Point], live: Bool) -> some View {
        GroupBox {
            Chart(points) { point in
                if live {
                    AreaMark(x: .value(String(localized: "Time"), point.date),
                             y: .value(String(localized: "Connections per second"), point.value))
                        .foregroundStyle(Color.accentColor.opacity(0.15))
                        .accessibilityHidden(true)
                    LineMark(x: .value(String(localized: "Time"), point.date),
                             y: .value(String(localized: "Connections per second"), point.value))
                        .foregroundStyle(Color.accentColor)
                } else {
                    BarMark(x: .value(String(localized: "Time"), point.date),
                            y: .value(String(localized: "Connections"), point.value))
                        .foregroundStyle(Color.accentColor)
                }
            }
            .chartXAxis {
                AxisMarks(values: .automatic(desiredCount: 4)) {
                    AxisGridLine()
                    AxisValueLabel(format: .dateTime.hour().minute())
                }
            }
            .chartYScale(domain: 0 ... max(1, points.map(\.value).max() ?? 0))
            .frame(height: 150)
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.headline).accessibilityAddTraits(.isHeader)
                Text(detail).font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    private func ranking(_ title: LocalizedStringKey, rows: [[String]], apps: Bool = false, share: Bool = false) -> some View {
        let ranks = rows.compactMap { row in
            row.count == 2 ? Int(row[1]).map { Rank(id: row[0], value: $0) } : nil
        }
        let total = ranks.reduce(0) { $0 + $1.value }
        let maximum = max(1, share ? total : ranks.map(\.value).max() ?? 0)
        return GroupBox {
            if ranks.isEmpty {
                Text("No recent connections").foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            ForEach(ranks) { rank in
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        if apps {
                            AppDisplay(rank.id).label.help(rank.id)
                        } else {
                            Text(rank.id)
                        }
                        Spacer()
                        if share, total > 0 {
                            Text(Double(rank.value) / Double(total), format: .percent.precision(.fractionLength(1)))
                                .monospacedDigit()
                        }
                        Text(rank.value, format: .number).monospacedDigit()
                    }
                    GeometryReader { geometry in
                        Capsule().fill(Color.accentColor)
                            .frame(width: geometry.size.width * CGFloat(rank.value) / CGFloat(maximum))
                    }
                    .frame(height: 4)
                    .accessibilityHidden(true)
                }
                .padding(.vertical, 4)
                .accessibilityElement(children: .combine)
            }
        } label: {
            Text(title).font(.headline).accessibilityAddTraits(.isHeader)
        }
    }

    private var packetSummary: some View {
        GroupBox {
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                GridRow {
                    Text("Packets").foregroundStyle(.secondary)
                    if let packetTotals {
                        Text(packetTotals.packets, format: .number).monospacedDigit()
                    } else {
                        Text("Unavailable")
                    }
                }
                GridRow {
                    Text("Total IP bytes").foregroundStyle(.secondary)
                    if let packetTotals {
                        Text(packetTotals.ipBytes, format: .number).monospacedDigit()
                    } else {
                        Text("Unavailable")
                    }
                }
                GridRow {
                    Text("Average packet size (bytes)").foregroundStyle(.secondary)
                    if let packetTotals, packetTotals.packets > 0 {
                        Text(Double(packetTotals.ipBytes) / Double(packetTotals.packets),
                             format: .number.precision(.fractionLength(1))).monospacedDigit()
                    } else {
                        Text("Unavailable")
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } label: {
            Text("System IP packets · current session").font(.headline).accessibilityAddTraits(.isHeader)
        }
    }

    private func packetProtocol(_ number: String) -> String {
        switch number {
        case "1": "ICMP"
        case "6": "TCP"
        case "17": "UDP"
        case "58": "ICMPv6"
        default: String(localized: "IP protocol \(number)")
        }
    }

    private func packetRows(_ groups: [String: UInt64]) -> [[String]] {
        groups.sorted { $0.value == $1.value ? $0.key < $1.key : $0.value > $1.value }
            .map { [$0.key, String($0.value)] }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                packetSummary
                if let families = packetTotals?.ipFamilies, let protocols = packetTotals?.ipProtocols, !families.isEmpty {
                    ranking("Packets by IP version", rows: packetRows(families), share: true)
                    ranking("Packets by IP protocol", rows: packetRows(protocols).map { [packetProtocol($0[0]), $0[1]] })
                }
                if let activity {
                    let totals = activity.totals.first?.compactMap { Int($0) } ?? []
                    if totals.count == 3 {
                        GroupBox {
                            summary(totals)
                        } label: {
                            Text("Last 24 hours").font(.headline).accessibilityAddTraits(.isHeader)
                        }
                    }
                    let liveEnd = String((Int(activity.liveEnd) ?? 5) - 5)
                    timeline("Live connection rate", detail: "Connections per second · last 5 minutes",
                             points: series(activity.live, last: liveEnd, count: 60, step: 5, divisor: 5), live: true)
                    timeline("Connections per hour", detail: "Current hour and previous 23 hours",
                             points: series(activity.hourly, last: activity.hourStart, count: 24, step: 3600), live: false)
                    let families = activity.ipFamilies ?? []
                    let shares = families.isEmpty ? [] : ["IPv4", "IPv6"].map { family in
                        families.first { $0.first == family } ?? [family, "0"]
                    }
                    ViewThatFits(in: .horizontal) {
                        HStack(alignment: .top, spacing: 12) {
                            ranking("Connections by protocol · 24 hours", rows: activity.protocols ?? []).frame(minWidth: 275)
                            ranking("IPv4 and IPv6 share · 24 hours", rows: shares, share: true).frame(minWidth: 275)
                        }
                        VStack(spacing: 12) {
                            ranking("Connections by protocol · 24 hours", rows: activity.protocols ?? [])
                            ranking("IPv4 and IPv6 share · 24 hours", rows: shares, share: true)
                        }
                    }
                    ViewThatFits(in: .horizontal) {
                        HStack(alignment: .top, spacing: 12) {
                            ranking("Most active apps", rows: activity.apps, apps: true).frame(minWidth: 275)
                            ranking("Top destinations", rows: activity.destinations).frame(minWidth: 275)
                        }
                        VStack(spacing: 12) {
                            ranking("Most active apps", rows: activity.apps, apps: true)
                            ranking("Top destinations", rows: activity.destinations)
                        }
                    }
                } else {
                    Text("No recent connections").foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
        }
    }
}

@main
struct Dashboard: App {
    @StateObject private var model = DashboardModel()

    @ViewBuilder
    private var lockedActions: some View {
        if model.touchIDEnabled {
            Button("Unlock with Touch ID", action: model.unlockWithTouchID)
                .buttonStyle(.borderedProminent)
                .disabled(model.pending)
        }
        Button(model.touchIDEnabled ? String(localized: "Use Vault Password") : model.vaultButtonTitle) {
            if model.passwordState != nil {
                model.passwordError = nil
                model.passwordPresented = true
            } else {
                model.checkPasswordState()
            }
        }
        .buttonStyle(.bordered)
        .disabled(model.pending || model.client == nil)
        if model.canResetVault {
            Button("Forgot Password? Reset Vault…") { model.resetConfirmation = true }
                .disabled(model.pending)
        }
    }

    @ViewBuilder
    private var vaultControls: some View {
        Button(action: model.lockVault) { Label("Lock Vault", systemImage: "lock") }
            .disabled(model.pending)
        Menu {
            Button("Inspection Rules") { model.rulesPresented = true }
            Button("Blocked Domains") { model.activeList = .blockedDomains }
            Button("Inspection Exceptions") { model.activeList = .inspectionExceptions }
            Button("Replacement Rules") { model.activeList = .replacements }
            Divider()
            Button("Update List-KR") { Task { await model.updateDomains() } }
                .disabled(model.updatingDomains)
            if model.touchIDEnabled {
                Button("Disable Touch ID", action: model.disableTouchID)
            }
        } label: { Label("Settings", systemImage: "gearshape") }
            .disabled(model.pending)
        Menu {
            Button("Create Local CA") { Task { await model.manageCertificate(.create) } }
            Button("Export Public Certificate") { Task { await model.manageCertificate(.export) } }
            Button("Manage Local CA…") { model.certificateConfirmation = true }
        } label: { Label("Local Certificate", systemImage: "checkmark.seal") }
            .disabled(model.pending || model.certificateBusy)
    }

    private var unlockedActions: some View {
        ViewThatFits(in: .horizontal) {
            HStack { vaultControls }
                .fixedSize(horizontal: true, vertical: false)
            VStack(alignment: .leading) { vaultControls }
        }
    }

    private func helperBuildDetails(_ title: LocalizedStringKey, version: String?, identifier: String?,
                                    dateTitle: LocalizedStringKey, date: Date?) -> some View
    {
        GroupBox {
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 8) {
                GridRow {
                    Text("Version").foregroundStyle(.secondary)
                    Text(version ?? String(localized: "Unavailable"))
                }
                GridRow {
                    Text("Build ID").foregroundStyle(.secondary)
                    Text(identifier ?? String(localized: "Unavailable"))
                        .font(.system(.callout, design: .monospaced))
                        .fixedSize(horizontal: false, vertical: true)
                }
                GridRow {
                    Text(dateTitle).foregroundStyle(.secondary)
                    if let date {
                        Text(date, format: .dateTime.year().month().day().hour().minute().second())
                    } else {
                        Text("Unavailable")
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } label: {
            Text(title).font(.headline).accessibilityAddTraits(.isHeader)
        }
    }

    private var helperUpdateSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Update Helper").font(.title2).accessibilityAddTraits(.isHeader)
            helperBuildDetails("Installed Helper", version: model.installedHelper?.version,
                               identifier: model.installedHelperIdentifier, dateTitle: "Installed on",
                               date: model.installedHelper?.date)
            helperBuildDetails("New Helper", version: model.bundledHelper.version, identifier: model.bundledHelper.identifier,
                               dateTitle: "Built on", date: model.bundledHelper.date)
            HStack {
                Spacer()
                Button("Cancel") { model.helperUpdatePresented = false }
                    .keyboardShortcut(.cancelAction)
                Button("Install Update") {
                    model.helperUpdatePresented = false
                    model.startMonitoring()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .textSelection(.enabled)
        .padding()
        .frame(minWidth: 440, idealWidth: 560)
    }

    private var monitoringControls: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                if model.monitoringBusy {
                    ProgressView("Connecting monitoring…")
                        .controlSize(.small)
                } else if model.helperUpdateAvailable {
                    Button {
                        model.helperUpdatePresented = true
                    } label: {
                        Label("Update Helper", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .buttonStyle(.borderedProminent)
                } else if model.monitoringActive {
                    Button(action: model.stopMonitoring) {
                        Label("Stop Monitoring", systemImage: "stop.fill")
                    }
                } else {
                    Button(action: model.startMonitoring) {
                        if model.monitoringInstalled {
                            Label("Start Monitoring", systemImage: "play.fill")
                        } else {
                            Label("Set Up Monitoring", systemImage: "gearshape")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }
                if let error = model.monitoringError {
                    VStack(alignment: .leading) {
                        Label("Could not change connection monitoring.", systemImage: "exclamationmark.circle")
                        Text(error)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private var activityIndicators: some View {
        activityIndicator(model.monitoringActive,
                          on: "Connection monitoring is on", off: "Connection monitoring is off")
        if model.unlocked {
            activityIndicator(model.monitoringActive && model.certificateTrust == .trusted && model.inspectionEnabled,
                              on: "HTTPS inspection is enabled", off: "HTTPS inspection is inactive")
        }
    }

    private func activityIndicator(_ active: Bool, on: LocalizedStringKey, off: LocalizedStringKey) -> some View {
        Label {
            Text(active ? on : off)
        } icon: {
            Circle()
                .fill(active ? Color.green : Color.clear)
                .overlay { Circle().strokeBorder(active ? Color.clear : Color.secondary, lineWidth: 1) }
                .frame(width: 11, height: 11)
                .accessibilityHidden(true)
        }
    }

    private var historyTab: some View {
        VStack(alignment: .leading) {
            HStack {
                historyApps
                Button(action: model.load) { Label("Refresh History", systemImage: "arrow.clockwise") }
                    .disabled(model.pending)
                Spacer()
                Button(role: .destructive) {
                    model.clearHistoryConfirmation = true
                } label: {
                    Label("Clear History…", systemImage: "trash")
                }
                .disabled(model.pending || model.snapshot?.recent.isEmpty != false)
            }
            .padding(.horizontal)
            .padding(.top, 8)
            if model.historyRefreshFailed {
                Label("Connection history could not be refreshed.", systemImage: "exclamationmark.circle")
                    .padding(.horizontal)
            }
            if let snapshot = model.snapshot {
                history(snapshot)
            } else if !model.historyRefreshFailed {
                ProgressView("Loading connection history…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .alert("Clear connection history?", isPresented: $model.clearHistoryConfirmation) {
            Button("Cancel", role: .cancel) {}
            Button("Clear History", role: .destructive, action: model.clearHistory)
        } message: {
            Text("This permanently deletes saved connections. Monitoring continues if it is on.")
        }
        .alert("Could not clear history", isPresented: $model.clearHistoryFailed) {
            Button("OK", role: .cancel) {}
        }
    }

    private var historyApps: some View {
        let identifiers = Set(model.snapshot?.recent.map(\.app) ?? [])
        let apps = identifiers.map { (id: $0, name: AppDisplay($0).name) }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        return Menu {
            Button("All Apps") { selectHistoryApp(nil) }
            ForEach(apps, id: \.id) { app in
                Button(app.name) { selectHistoryApp(app.id) }
                    .help(app.id)
            }
        } label: {
            if let selected = model.historyApp {
                AppDisplay(selected).label
            } else {
                Label("All Apps", systemImage: "square.grid.2x2")
            }
        }
        .accessibilityLabel("Filter by app")
    }

    private func selectHistoryApp(_ app: String?) {
        model.historyApp = app
        model.showAllConnections = false
    }

    private func connectionType(_ row: Snapshot.Connection) -> LocalizedStringKey {
        if row.inspected {
            if row.transport == "UDP" {
                return "HTTP/3/UDP · Inspected"
            }
            return "HTTPS/\(row.transport) · Inspected"
        }
        if row.inspectionFailed {
            return "TLS/\(row.transport) · Inspection failed"
        }
        if row.tls {
            return "TLS/\(row.transport)"
        }
        if row.transport == "TCP" {
            return "TCP · Application protocol unknown"
        }
        return LocalizedStringKey(row.transport)
    }

    private func history(_ snapshot: Snapshot) -> some View {
        let rows = snapshot.recent.filter { model.historyApp == nil || $0.app == model.historyApp }
        let visibleCount = model.showAllConnections ? rows.count : min(8, rows.count)
        return List {
            Section("Recent Connections") {
                if rows.isEmpty {
                    Text("No recent connections").foregroundStyle(.secondary)
                }
                ForEach(rows.prefix(visibleCount)) { row in
                    VStack(alignment: .leading, spacing: 4) {
                        AppDisplay(row.app).label.font(.headline).help(row.app)
                        Text(row.host.isEmpty ? row.ip : "\(row.host) (\(row.ip))")
                        Text(connectionType(row)).font(.callout).foregroundStyle(.secondary)
                        if row.tracker {
                            Text("Listed tracker")
                        }
                        if row.blocked {
                            Text("Blocked by domain list")
                        }
                        if row.privacyFlag {
                            Text("Personal data rule matched")
                        }
                        Text(row.date, format: .dateTime.year().month().day().hour().minute().second())
                            .font(.callout).foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 3)
                    .accessibilityElement(children: .combine)
                }
                if rows.count > 8 {
                    Button(model.showAllConnections ? String(localized: "Show Fewer Connections") : String(localized: "Show More Connections")) {
                        model.showAllConnections.toggle()
                    }
                }
            }
            if model.historyApp == nil, !snapshot.stats.isEmpty {
                Section("Connections by IP and Protocol") {
                    ForEach(snapshot.stats, id: \.self) { row in
                        LabeledContent("\(row.ip) · \(row.transport)") {
                            Text(row.count, format: .number)
                        }
                    }
                }
            }
        }
    }

    private var inspectionGuide: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                if !model.hasCertificate || model.certificateTrust == .missing {
                    Button {
                        Task {
                            await model.manageCertificate(model.hasCertificate ? .export : .create, openAfterSaving: true)
                        }
                    } label: {
                        Label(model.hasCertificate ? String(localized: "Install Certificate…") : String(localized: "Set Up Certificate…"),
                              systemImage: "checkmark.seal")
                    }
                    .disabled(model.certificateBusy)
                    .buttonStyle(.borderedProminent)
                } else if model.certificateTrust == .checking {
                    ProgressView("Checking certificate trust…")
                        .controlSize(.small)
                } else if model.certificateTrust == .trusted {
                    Toggle("Enable HTTPS Inspection", isOn: $model.inspectionEnabled)
                        .toggleStyle(.switch)
                        .disabled(model.certificateBusy)
                } else {
                    if model.certificateTrust == .untrusted {
                        Label("Certificate installed. Trust is off.", systemImage: "exclamationmark.shield")
                    } else {
                        Label("Could not check certificate trust.", systemImage: "exclamationmark.shield")
                    }
                    Button("Open Keychain Access") { model.openKeychainAccess() }
                }
                Button {
                    model.activeList = .inspectionExceptions
                } label: {
                    Label("Exclude Apps…", systemImage: "line.3.horizontal.decrease.circle")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
        }
    }

    var body: some Scene {
        WindowGroup("mitm-myself") {
            VStack(alignment: .leading) {
                Text(model.unlocked ? String(localized: "Connection Activity") : String(localized: "Vault"))
                    .font(.title2)
                    .accessibilityAddTraits(.isHeader)
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 16) { activityIndicators }
                        .fixedSize(horizontal: true, vertical: false)
                    VStack(alignment: .leading, spacing: 4) { activityIndicators }
                }
                if model.client == nil {
                    Text("The vault service signing requirement is missing.")
                        .fixedSize(horizontal: false, vertical: true)
                } else if !model.status.isEmpty {
                    Text(model.status)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if model.unlocked || model.monitoringActive || model.monitoringBusy || model.helperUpdateAvailable {
                    monitoringControls
                }
                if model.unlocked {
                    unlockedActions
                } else {
                    lockedActions
                }
                if !model.touchIDStatus.isEmpty {
                    Text(model.touchIDStatus)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !model.domainStatus.isEmpty {
                    Text(model.domainStatus)
                }
                if !model.certificateStatus.isEmpty {
                    Text(model.certificateStatus)
                }
                if model.unlocked {
                    TabView {
                        historyTab
                            .tabItem { Label("History", systemImage: "clock") }
                        ConnectionCharts(activity: model.snapshot?.activity, packetTotals: model.packetTotals)
                            .tabItem { Label("Charts", systemImage: "chart.bar") }
                        inspectionGuide
                            .tabItem { Label("HTTPS Inspection", systemImage: "lock.shield") }
                    }
                }
            }
            .textSelection(.enabled)
            .padding()
            .frame(minWidth: 390, minHeight: 280)
            .task { await model.link?.run() }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                Task { await model.refreshCertificateTrust() }
            }
            .task(id: model.unlocked) {
                guard model.unlocked else { return }
                while !Task.isCancelled {
                    do {
                        try await Task.sleep(for: .seconds(3))
                    } catch {
                        break
                    }
                    model.load()
                    if model.monitoringActive {
                        model.link?.requestPacketTotals()
                    }
                    await model.refreshCertificateTrust()
                }
            }
            .task {
                while !Task.isCancelled {
                    model.refreshMonitoringStatus()
                    do {
                        try await Task.sleep(for: .seconds(1))
                    } catch {
                        break
                    }
                }
            }
            .task {
                if model.passwordState == nil {
                    model.checkPasswordState()
                }
            }
            .alert("Permanently reset the vault?", isPresented: $model.resetConfirmation) {
                Button("Cancel", role: .cancel) {}
                Button("Delete Vault Data", role: .destructive, action: model.resetVault)
            } message: {
                Text("This deletes your connection history, rules, and local CA private key. You’ll need to create a new password. Any separately installed certificate trust must be removed in Keychain Access.")
            }
            .confirmationDialog("Manage Local Certificate", isPresented: $model.certificateConfirmation) {
                Button("Replace Certificate", role: .destructive) {
                    Task { await model.manageCertificate(.rotate) }
                }
                Button("Remove Certificate", role: .destructive) {
                    Task { await model.manageCertificate(.remove) }
                }
            } message: {
                Text("These actions change the vault. Remove any separately installed trust for the old certificate in Keychain Access.")
            }
            .sheet(isPresented: $model.helperUpdatePresented) { helperUpdateSheet }
            .sheet(isPresented: $model.passwordPresented) {
                if let state = model.passwordState {
                    VaultPasswordSheet(state: state, touchIDAvailable: model.touchIDAvailable,
                                       touchIDEnabled: model.touchIDEnabled, pending: model.pending,
                                       error: model.passwordError, submit: model.unlock)
                }
            }
            .sheet(item: $model.activeList) { kind in
                if let client = model.client {
                    ListEditor(client: client, kind: kind) { list in
                        switch kind {
                        case .blockedDomains: model.link?.setBlocked(list)
                        case .inspectionExceptions: model.setInspectionExceptions(list)
                        case .replacements: break
                        }
                    }
                }
            }
            .sheet(isPresented: $model.rulesPresented) {
                if let client = model.client {
                    RulesEditor(client: client)
                }
            }
        }
    }
}
