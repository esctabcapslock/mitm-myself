import AppKit
import Foundation
import Security
import UniformTypeIdentifiers

/// Localized app name without the hidden-extension suffix.
func applicationName(at url: URL) -> String {
    let name = FileManager.default.displayName(atPath: url.path)
    return name.hasSuffix(".app") ? String(name.dropLast(4)) : name
}

enum InspectionTrust: String, Encodable {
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

/// HTTPS inspection state for the egui dashboard.
@MainActor
final class InspectionModel {
    enum Action { case create, export, rotate, remove }

    private let client: VaultClient
    private weak var monitoring: MonitoringModel?
    private var unlocked = false
    private var certificate: Data?
    var hasCertificate: Bool {
        certificate != nil
    }

    private var trust: InspectionTrust = .checking
    private var checkedAt = ContinuousClock.now
    private var exceptions: [String] = []
    private var saved: [String] = []
    private var appURLs: [String: URL] = [:]
    private var busy = false
    private var status = ""

    private(set) var enabled = UserDefaults.standard.bool(forKey: "HTTPSInspectionEnabled")
    private(set) var nodeTrust = UserDefaults.standard.bool(forKey: "NodeTrustEnabled")
    private var nodeResult: NodeTrust.Result = .off
    private var pythonTrust = UserDefaults.standard.bool(forKey: "PythonTrustEnabled")
    private var pythonResult: NodeTrust.Result = .off
    private var uvTrust = UserDefaults.standard.bool(forKey: "UvTrustEnabled")
    private var certifiCheckedAt = ContinuousClock.now
    private lazy var uvResult = uvTrust ? UvTrust.configure(true) : .off

    init(client: VaultClient, monitoring: MonitoringModel) {
        self.client = client
        self.monitoring = monitoring
    }

    func didUnlock(_ result: VaultUnlockResult) {
        unlocked = true
        let bytes = result.publicCertificate.flatMap(Self.certificateBytes)
        if bytes == nil {
            setEnabled(false)
        }
        exceptions = (result.inspectionExceptions ?? "").split(whereSeparator: \.isNewline).map(String.init)
        saved = exceptions
        setCertificate(bytes)
    }

    func didLock() {
        unlocked = false
        certificate = nil
        trust = .checking
        exceptions = []
        saved = []
        status = ""
        apply()
    }

    func didReset() {
        setEnabled(false)
        didLock()
    }

    private func apply() {
        let active = unlocked && trust == .trusted && enabled
        monitoring?.link?.configureInspection(exceptions: active ? saved : nil)
    }

    /// Turns the Node.js setup on or off. While on, it follows certificate changes.
    func setNodeTrust(_ value: Bool) {
        nodeTrust = value
        UserDefaults.standard.set(value, forKey: "NodeTrustEnabled")
        syncNodeTrust()
    }

    /// Turns the Python setup on or off. While on, it follows certificate changes.
    func setPythonTrust(_ value: Bool) {
        pythonTrust = value
        UserDefaults.standard.set(value, forKey: "PythonTrustEnabled")
        syncNodeTrust()
    }

    func setUvTrust(_ enabled: Bool) {
        uvResult = UvTrust.configure(enabled)
        guard enabled || uvResult != .failed else { return }
        uvTrust = enabled
        UserDefaults.standard.set(enabled, forKey: "UvTrustEnabled")
    }

    /// Brings the Node.js and Python setups in line with their switches and the certificate.
    private func syncNodeTrust() {
        if !nodeTrust {
            nodeResult = NodeTrust.disable()
        } else if let bytes = certificate {
            nodeResult = NodeTrust.enable(certificate: bytes)
        } else if unlocked {
            // The certificate is gone, so nothing should point at it.
            nodeResult = NodeTrust.disable()
        }
        if !pythonTrust {
            CertifiLinks.sync(bundle: nil)
            pythonResult = PythonTrust.disable()
        } else if let bytes = certificate {
            pythonResult = PythonTrust.enable(certificate: bytes)
            syncCertifi()
        } else if unlocked {
            CertifiLinks.sync(bundle: nil)
            pythonResult = PythonTrust.disable()
        }
    }

    /// The Python bundle when it is in place, for certifi links to point at.
    private var certifiBundle: URL? {
        guard pythonTrust, certificate != nil,
              FileManager.default.fileExists(atPath: PythonTrust.bundle.path)
        else { return nil }
        return PythonTrust.bundle
    }

    private func syncCertifi() {
        certifiCheckedAt = .now
        CertifiLinks.sync(bundle: certifiBundle)
    }

    /// Adds Python environments whose certifi bundle should be the Python bundle.
    func chooseCertifi() async {
        guard unlocked, !busy else { return }
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.showsHiddenFiles = true
        panel.message = String(localized: "Choose a virtual environment, a project folder with .venv, or uv’s tools folder.")
        let tools = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/share/uv/tools")
        panel.directoryURL = FileManager.default.fileExists(atPath: tools.path)
            ? tools : FileManager.default.homeDirectoryForCurrentUser
        guard await panel.begin() == .OK else { return }
        addCertifi(panel.urls.flatMap { CertifiLinks.locate(in: $0) })
    }

    /// Adds the environment at a pasted path.
    func addCertifi(path: String) {
        guard unlocked, !busy else { return }
        addCertifi(CertifiLinks.locate(path: path))
    }

    private func addCertifi(_ found: [URL]) {
        if found.isEmpty {
            status = String(localized: "No certifi package was found at that location.")
            return
        }
        _ = CertifiLinks.add(found)
        // The bundle may have been removed while no environment needed it.
        if pythonTrust, let bytes = certificate {
            pythonResult = PythonTrust.enable(certificate: bytes)
        }
        syncCertifi()
        status = ""
    }

    func removeCertifi(_ path: String) {
        CertifiLinks.remove(path)
    }

    private func setCertificate(_ bytes: Data?) {
        certificate = bytes
        syncNodeTrust()
        trust = bytes == nil ? .missing : .checking
        apply()
        refreshTrust(force: true)
    }

    func setEnabled(_ value: Bool) {
        enabled = value
        UserDefaults.standard.set(value, forKey: "HTTPSInspectionEnabled")
        apply()
    }

    func refreshTrust(force: Bool = false) {
        guard unlocked, let bytes = certificate, force || ContinuousClock.now - checkedAt > .seconds(3) else { return }
        checkedAt = .now
        Task {
            let state = await Task.detached(priority: .utility) { InspectionTrust.check(bytes) }.value
            guard unlocked, certificate == bytes, trust != state else { return }
            trust = state
            apply()
        }
    }

    /// Adds the certificate to the login keychain if needed, then asks macOS to trust it.
    /// macOS shows its own authentication prompt. If that fails, Keychain Access opens instead.
    func trustCertificate() {
        guard let bytes = certificate, let certificate = SecCertificateCreateWithData(nil, bytes as CFData) else {
            status = String(localized: "No local certificate is available.")
            return
        }
        let added = SecItemAdd([kSecClass: kSecClassCertificate, kSecValueRef: certificate] as CFDictionary, nil)
        guard added == errSecSuccess || added == errSecDuplicateItem else {
            status = String(localized: "Could not add the certificate to your keychain.")
            return openKeychainAccess()
        }
        switch SecTrustSettingsSetTrustSettings(certificate, .user, nil) {
        case errSecSuccess:
            status = String(localized: "macOS now trusts the certificate.")
            refreshTrust(force: true)
        case errAuthorizationCanceled:
            status = String(localized: "Trust was canceled. Nothing changed.")
        default:
            status = String(localized: "Could not set trust. Set it to Always Trust in Keychain Access.")
            openKeychainAccess()
        }
    }

    func openKeychainAccess() {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.keychainaccess"),
              NSWorkspace.shared.open(url)
        else {
            status = String(localized: "Could not open Keychain Access.")
            return
        }
    }

    nonisolated static func certificateBytes(_ encoded: String) -> Data? {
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

    private func request(_ send: (VaultEndpoint, @escaping @Sendable (Data?) -> Void) -> Void) async -> Data? {
        let result = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingNewest(1))
        guard let endpoint = client.endpoint(onError: { _ in result.continuation.finish() }) else { return nil }
        send(endpoint) { data in
            if let data {
                result.continuation.yield(data)
            }
            result.continuation.finish()
        }
        var replies = result.stream.makeAsyncIterator()
        return await replies.next()
    }

    func manageCertificate(_ action: Action, openAfterSaving: Bool) async {
        guard unlocked, !busy else { return }
        busy = true
        status = String(localized: "Waiting for authentication…")
        defer { busy = false }
        guard let response = await request({ endpoint, reply in
            switch action {
            case .create: endpoint.createCertificate(reply: reply)
            case .export: endpoint.certificate(reply: reply)
            case .rotate: endpoint.rotateCertificate(reply: reply)
            case .remove: endpoint.removeCertificate(reply: reply)
            }
        }) else {
            status = String(localized: "The certificate operation could not be completed.")
            return
        }
        if action == .remove {
            setCertificate(nil)
            setEnabled(false)
            status = String(localized: "Local certificate and key removed from the vault.")
            return
        }
        do {
            guard let encoded = try JSONDecoder().decode(String?.self, from: response),
                  let bytes = Self.certificateBytes(encoded)
            else {
                status = String(localized: "No local certificate is available.")
                return
            }
            setCertificate(bytes)
            if action == .rotate {
                setEnabled(false)
            }
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "mitm-myself-local-ca.cer"
            if let type = UTType(filenameExtension: "cer") {
                panel.allowedContentTypes = [type]
            }
            if await panel.begin() == .OK, let url = panel.url {
                try bytes.write(to: url, options: .atomic)
                status = String(localized: "Public certificate exported.")
                if openAfterSaving, !NSWorkspace.shared.open(url) {
                    status = String(localized: "Certificate saved. Could not open it.")
                }
            } else {
                switch action {
                case .create: status = String(localized: "Certificate created and stored in the vault.")
                case .rotate: status = String(localized: "The vault now uses the replacement certificate.")
                case .export, .remove: status = ""
                }
            }
            if action == .rotate {
                // Node.js and similar tools read the CA file only at launch.
                status += " " + String(localized: "Restart apps and command-line tools that are already running so they use the new certificate.")
            }
        } catch {
            status = String(localized: "The public certificate could not be exported.")
        }
    }

    func chooseApps() async {
        guard unlocked, !busy else { return }
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = true
        panel.directoryURL = FileManager.default.urls(for: .applicationDirectory, in: .localDomainMask).first
        guard await panel.begin() == .OK else { return }
        var failed = false
        for url in panel.urls {
            var code: SecStaticCode?
            var information: CFDictionary?
            guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
                  SecCodeCopySigningInformation(code, [], &information) == errSecSuccess,
                  let fields = information as? [String: Any],
                  let identifier = fields[kSecCodeInfoIdentifier as String] as? String
            else {
                failed = true
                continue
            }
            appURLs[identifier] = url
            if !exceptions.contains(identifier) {
                exceptions.append(identifier)
            }
        }
        status = failed ? String(localized: "Some apps could not be added.") : ""
    }

    /// Adds an app to the exceptions and saves right away.
    func excludeApp(_ identifier: String) async {
        guard unlocked, !identifier.isEmpty, !identifier.contains("\n") else { return }
        if !exceptions.contains(identifier) {
            exceptions.append(identifier)
        }
        await saveExceptions()
    }

    func removeApp(_ identifier: String) {
        exceptions.removeAll { $0 == identifier }
    }

    func saveExceptions() async {
        guard unlocked, !busy else { return }
        busy = true
        status = String(localized: "Waiting for authentication…")
        defer { busy = false }
        let source = exceptions.joined(separator: "\n")
        guard source.utf8.count <= 65536,
              let data = await request({ $0.saveInspectionExceptions(source, reply: $1) }),
              let decoded = try? JSONDecoder().decode([String?].self, from: Data("[".utf8) + data + Data("]".utf8)).first
        else {
            status = String(localized: "Could not save the app exceptions.")
            return
        }
        exceptions = (decoded ?? "").split(whereSeparator: \.isNewline).map(String.init)
        saved = exceptions
        apply()
        status = String(localized: "Saved. The network helper applies it to new connections.")
    }

    private func name(_ identifier: String) -> String {
        let url = appURLs[identifier] ?? NSWorkspace.shared.urlForApplication(withBundleIdentifier: identifier)
        return url.map { applicationName(at: $0) } ?? identifier
    }

    func state() -> Data? {
        refreshTrust()
        // A certifi update replaces the link; it is put back within a few seconds.
        if ContinuousClock.now - certifiCheckedAt > .seconds(3) {
            syncCertifi()
        }
        return try? JSONEncoder().encode(State(
            unlocked: unlocked,
            hasCertificate: certificate != nil,
            certificateOutdated: certificate.map(Self.lacksKeyIdentifier) ?? false,
            trust: trust,
            enabled: enabled,
            nodeTrust: nodeTrust,
            nodeState: nodeTrust && certificate == nil ? .off : nodeResult,
            nodeTarget: NodeTrust.target,
            pythonTrust: pythonTrust,
            pythonState: pythonTrust && certificate == nil ? .off : pythonResult,
            pythonTarget: PythonTrust.target,
            uvTrust: uvTrust,
            uvState: uvResult,
            uvTarget: UvTrust.target,
            certifi: CertifiLinks.entries(bundle: certifiBundle),
            busy: busy,
            status: status,
            dirty: exceptions != saved,
            apps: exceptions.map { App(id: $0, name: name($0)) }
        ))
    }

    private struct App: Encodable {
        let id: String
        let name: String
    }

    /// Certificates made before key identifiers were added; strict verifiers reject them.
    private static func lacksKeyIdentifier(_ der: Data) -> Bool {
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else { return false }
        let keys = [kSecOIDSubjectKeyIdentifier] as CFArray
        let values = SecCertificateCopyValues(certificate, keys, nil) as? [String: Any]
        return values?[kSecOIDSubjectKeyIdentifier as String] == nil
    }

    private struct State: Encodable {
        let unlocked: Bool
        let hasCertificate: Bool
        let certificateOutdated: Bool
        let trust: InspectionTrust
        let enabled: Bool
        let nodeTrust: Bool
        let nodeState: NodeTrust.Result
        let nodeTarget: String
        let pythonTrust: Bool
        let pythonState: NodeTrust.Result
        let pythonTarget: String
        let uvTrust: Bool
        let uvState: NodeTrust.Result
        let uvTarget: String
        let certifi: [CertifiLinks.Entry]
        let busy: Bool
        let status: String
        let dirty: Bool
        let apps: [App]
    }
}
