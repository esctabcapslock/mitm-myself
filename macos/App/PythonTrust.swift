import Foundation
import Security

/// Makes Python trust the local certificate. Python reads its own CA file rather than the macOS
/// keychain, so this writes the macOS roots and the local certificate to one bundle and points
/// new shells at it with SSL_CERT_FILE (the ssl module, urllib, httpx) and REQUESTS_CA_BUNDLE
/// (requests). Other OpenSSL-based tools that read SSL_CERT_FILE trust the same bundle.
enum PythonTrust {
    private static let begin = "# >>> mitm-myself python >>>"
    private static let end = "# <<< mitm-myself python <<<"
    private static let fishName = "mitm-myself-python.fish"
    private static let variables = ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"]
    private static let bundleShellPath = "$HOME/Library/Application Support/mitm-myself/python-ca.pem"

    static var bundle: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/mitm-myself/python-ca.pem")
    }

    static var target: String {
        NodeTrust.blockTarget(fishName: fishName)
    }

    /// Writes the bundle and the profile block. Idempotent, so it also follows certificate changes.
    static func enable(certificate der: Data) -> NodeTrust.Result {
        guard NodeTrust.Shell.login != nil else { return .unsupported }
        guard let text = bundleText(certificate: der) else { return .failed }
        do {
            try FileManager.default.createDirectory(at: bundle.deletingLastPathComponent(), withIntermediateDirectories: true)
            if (try? String(contentsOf: bundle, encoding: .utf8)) != text {
                try NodeTrust.save(text, to: bundle)
            }
        } catch {
            return .failed
        }
        let result = configure(true)
        if result != .ready, CertifiLinks.files.isEmpty, !configured {
            // Nothing points at the bundle, so it is not left behind.
            try? FileManager.default.removeItem(at: bundle)
        }
        return result
    }

    /// The macOS roots, so every other site still verifies, then the local certificate.
    static func bundleText(certificate der: Data) -> String? {
        var anchors: CFArray?
        guard SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess,
              let roots = anchors as? [SecCertificate], !roots.isEmpty
        else { return nil }
        return roots
            .filter { SecCertificateCopySubjectSummary($0) as String? != "mitm-myself Local CA" }
            .map { NodeTrust.pemText(SecCertificateCopyData($0) as Data) }
            .joined() + NodeTrust.pemText(der)
    }

    /// A profile still points new shells at the bundle.
    private static var configured: Bool {
        NodeTrust.hasBlock(begin: begin, fishName: fishName)
    }

    /// Removes every block we may have written, then the bundle once nothing points at it.
    static func disable() -> NodeTrust.Result {
        let result = configure(false)
        if configured {
            return .failed
        }
        if FileManager.default.fileExists(atPath: bundle.path) {
            do {
                try FileManager.default.removeItem(at: bundle)
            } catch {
                return .failed
            }
        }
        return result
    }

    private static func configure(_ enabled: Bool) -> NodeTrust.Result {
        NodeTrust.configureBlock(enabled, begin: begin, end: end, fishName: fishName, variables: variables, command: exports)
    }

    /// The block's commands. A value set earlier, such as a company bundle, is kept.
    static func exports(_ shell: NodeTrust.Shell) -> String {
        variables.map { name in
            if shell == .fish {
                "if not set -q \(name)\n    set -gx \(name) \"\(bundleShellPath)\"\nend"
            } else {
                "if [ \"${\(name)+x}\" != x ]; then\n    export \(name)=\"\(bundleShellPath)\"\nfi"
            }
        }.joined(separator: "\n")
    }
}
