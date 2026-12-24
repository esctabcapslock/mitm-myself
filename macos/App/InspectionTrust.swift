import Foundation
import Security

/// Whether macOS trusts the local certificate.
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
