import Foundation

/// Opts uv into the macOS certificate store for new shell processes.
enum UvTrust {
    private static let begin = "# >>> mitm-myself uv >>>"
    private static let end = "# <<< mitm-myself uv <<<"

    private static func profile(_ shell: NodeTrust.Shell) -> URL {
        guard shell == .fish else { return shell.file }
        return shell.file.deletingLastPathComponent().appendingPathComponent("mitm-myself-uv.fish")
    }

    static var target: String {
        guard NodeTrust.Shell.login == .fish else { return NodeTrust.target }
        return "~/.config/fish/conf.d/mitm-myself-uv.fish"
    }

    static func configure(_ enabled: Bool) -> NodeTrust.Result {
        let login = NodeTrust.Shell.login
        guard !enabled || login != nil else { return .unsupported }
        let files = FileManager.default
        do {
            for shell: NodeTrust.Shell in [.zsh, .bash, .fish] {
                let file = profile(shell)
                let exists = files.fileExists(atPath: file.path)
                let current = exists ? try String(contentsOf: file, encoding: .utf8) : ""
                let markers = current.split(whereSeparator: \.isNewline).filter {
                    $0 == begin || $0 == end
                }
                guard markers.isEmpty || Array(markers) == [Substring(begin), Substring(end)] else {
                    return .failed
                }
                let (outside, found) = NodeTrust.strip(current, begin: begin, end: end)
                guard enabled, shell == login else {
                    if found {
                        try NodeTrust.save(outside, to: file)
                    }
                    continue
                }
                if outside.split(whereSeparator: \.isNewline).contains(where: { row in
                    let line = row.trimmingCharacters(in: .whitespaces)
                    return !line.hasPrefix("#") && (line.contains("UV_SYSTEM_CERTS") || line.contains("UV_NATIVE_TLS"))
                }) {
                    if found {
                        try NodeTrust.save(outside, to: file)
                    }
                    return .conflict
                }
                let command = if shell == .fish {
                    "if not set -q UV_SYSTEM_CERTS; and not set -q UV_NATIVE_TLS\n    set -gx UV_SYSTEM_CERTS true\nend"
                } else {
                    "if [ \"${UV_SYSTEM_CERTS+x}\" != x ] && [ \"${UV_NATIVE_TLS+x}\" != x ]; then\n    export UV_SYSTEM_CERTS=true\nfi"
                }
                let base = outside.isEmpty || outside.hasSuffix("\n") ? outside : outside + "\n"
                let updated = base + "\(begin)\n\(command)\n\(end)\n"
                if updated != current {
                    try files.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try NodeTrust.save(updated, to: file)
                }
            }
            return enabled ? .ready : .off
        } catch {
            return .failed
        }
    }
}
