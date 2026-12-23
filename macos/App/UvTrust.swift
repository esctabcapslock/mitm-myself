import Foundation

/// Opts uv into the macOS certificate store for new shell processes.
enum UvTrust {
    private static let fishName = "mitm-myself-uv.fish"

    static var target: String {
        NodeTrust.blockTarget(fishName: fishName)
    }

    static func configure(_ enabled: Bool) -> NodeTrust.Result {
        NodeTrust.configureBlock(
            enabled,
            begin: "# >>> mitm-myself uv >>>",
            end: "# <<< mitm-myself uv <<<",
            fishName: fishName,
            variables: ["UV_SYSTEM_CERTS", "UV_NATIVE_TLS"]
        ) { shell in
            if shell == .fish {
                "if not set -q UV_SYSTEM_CERTS; and not set -q UV_NATIVE_TLS\n    set -gx UV_SYSTEM_CERTS true\nend"
            } else {
                "if [ \"${UV_SYSTEM_CERTS+x}\" != x ] && [ \"${UV_NATIVE_TLS+x}\" != x ]; then\n    export UV_SYSTEM_CERTS=true\nfi"
            }
        }
    }
}
