import Darwin
import Foundation

/// Makes Node.js tools such as Claude Code trust the local certificate.
/// It keeps a PEM copy of the public certificate and one marked block in the login shell's profile.
enum NodeTrust {
    enum Result: String, Encodable {
        case off, ready, conflict, failed, unsupported
    }

    /// Shells whose profile can be written. The login shell comes from the user database,
    /// because apps opened from the Dock do not inherit `SHELL`.
    enum Shell {
        case zsh, bash, fish

        static var login: Self? {
            guard let entry = getpwuid(getuid()), let path = entry.pointee.pw_shell else { return nil }
            switch URL(fileURLWithPath: String(cString: path)).lastPathComponent {
            case "zsh": return .zsh
            case "bash": return .bash
            case "fish": return .fish
            default: return nil
            }
        }

        var file: URL {
            switch self {
            case .zsh: home.appendingPathComponent(".zshenv")
            case .bash: home.appendingPathComponent(".bash_profile")
            case .fish: home.appendingPathComponent(".config/fish/conf.d/mitm-myself.fish")
            }
        }

        var display: String {
            switch self {
            case .zsh: "~/.zshenv"
            case .bash: "~/.bash_profile"
            case .fish: "~/.config/fish/conf.d/mitm-myself.fish"
            }
        }

        var line: String {
            switch self {
            case .zsh, .bash: "export NODE_EXTRA_CA_CERTS=\"\(NodeTrust.pemShellPath)\""
            case .fish: "set -gx NODE_EXTRA_CA_CERTS \"\(NodeTrust.pemShellPath)\""
            }
        }
    }

    private static let begin = "# >>> mitm-myself >>>"
    private static let end = "# <<< mitm-myself <<<"
    private static let pemShellPath = "$HOME/Library/Application Support/mitm-myself/local-ca.pem"

    private static var home: URL {
        FileManager.default.homeDirectoryForCurrentUser
    }

    private static var pem: URL {
        home.appendingPathComponent("Library/Application Support/mitm-myself/local-ca.pem")
    }

    /// Profiles an earlier version or another shell may have written to.
    private static var profiles: [URL] {
        [".zshrc", ".zshenv", ".bash_profile"].map { home.appendingPathComponent($0) }
    }

    /// The file that is written for this user, or the login shell's name if it is not supported.
    static var target: String {
        if let shell = Shell.login {
            return shell.display
        }
        guard let entry = getpwuid(getuid()), let path = entry.pointee.pw_shell else { return "" }
        return URL(fileURLWithPath: String(cString: path)).lastPathComponent
    }

    static func pemText(_ der: Data) -> String {
        "-----BEGIN CERTIFICATE-----\n"
            + der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            + "\n-----END CERTIFICATE-----\n"
    }

    /// Splits the profile into text outside our block and whether the block exists.
    static func strip(_ text: String, begin: String = begin, end: String = end) -> (text: String, found: Bool) {
        var kept: [Substring] = []
        var inside = false
        var found = false
        for row in text.split(separator: "\n", omittingEmptySubsequences: false) {
            if row == begin {
                inside = true
                found = true
            } else if row == end, inside {
                inside = false
            } else if !inside {
                kept.append(row)
            }
        }
        return (kept.joined(separator: "\n"), found)
    }

    private static func removeBlock(from file: URL) throws {
        guard let current = try? String(contentsOf: file, encoding: .utf8) else { return }
        let (outside, found) = strip(current)
        if found {
            try outside.write(to: file, atomically: true, encoding: .utf8)
        }
    }

    /// Writes the PEM and the profile block. Idempotent, so it also serves as the update after a certificate change.
    static func enable(certificate der: Data) -> Result {
        guard let shell = Shell.login else { return .unsupported }
        let fileManager = FileManager.default
        do {
            if shell == .fish {
                // The file is ours alone.
                try fileManager.createDirectory(at: shell.file.deletingLastPathComponent(), withIntermediateDirectories: true)
            } else {
                let current = (try? String(contentsOf: shell.file, encoding: .utf8)) ?? ""
                let (outside, _) = strip(current)
                // Another setting of the same variable, such as a company CA, is left alone.
                if outside.split(separator: "\n").contains(where: {
                    let trimmed = $0.trimmingCharacters(in: .whitespaces)
                    return !trimmed.hasPrefix("#") && trimmed.contains("NODE_EXTRA_CA_CERTS")
                }) {
                    return .conflict
                }
            }
            try fileManager.createDirectory(at: pem.deletingLastPathComponent(), withIntermediateDirectories: true)
            let text = pemText(der)
            if (try? String(contentsOf: pem, encoding: .utf8)) != text {
                try text.write(to: pem, atomically: true, encoding: .utf8)
            }
            let block = "\(begin)\n\(shell.line)\n\(end)\n"
            if shell == .fish {
                if (try? String(contentsOf: shell.file, encoding: .utf8)) != block {
                    try block.write(to: shell.file, atomically: true, encoding: .utf8)
                }
            } else {
                let current = (try? String(contentsOf: shell.file, encoding: .utf8)) ?? ""
                let (outside, _) = strip(current)
                let base = outside.hasSuffix("\n") || outside.isEmpty ? outside : outside + "\n"
                let updated = base + block
                if updated != current {
                    try updated.write(to: shell.file, atomically: true, encoding: .utf8)
                }
            }
            // Earlier versions wrote ~/.zshrc, and the login shell may have changed since.
            for profile in profiles where profile != shell.file {
                try removeBlock(from: profile)
            }
            return .ready
        } catch {
            return .failed
        }
    }

    /// Removes every block we may have written and the PEM copy.
    static func disable() -> Result {
        do {
            for profile in profiles {
                try removeBlock(from: profile)
            }
            let fish = Shell.fish.file
            if FileManager.default.fileExists(atPath: fish.path) {
                try FileManager.default.removeItem(at: fish)
            }
            if FileManager.default.fileExists(atPath: pem.path) {
                try FileManager.default.removeItem(at: pem)
            }
            return .off
        } catch {
            return .failed
        }
    }
}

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
                        try outside.write(to: file, atomically: true, encoding: .utf8)
                    }
                    continue
                }
                if outside.split(whereSeparator: \.isNewline).contains(where: { row in
                    let line = row.trimmingCharacters(in: .whitespaces)
                    return !line.hasPrefix("#") && (line.contains("UV_SYSTEM_CERTS") || line.contains("UV_NATIVE_TLS"))
                }) {
                    if found {
                        try outside.write(to: file, atomically: true, encoding: .utf8)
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
                    try updated.write(to: file, atomically: true, encoding: .utf8)
                }
            }
            return enabled ? .ready : .off
        } catch {
            return .failed
        }
    }
}
