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

        /// The login shell's name, such as `zsh`.
        static var loginName: String? {
            guard let entry = getpwuid(getuid()), let path = entry.pointee.pw_shell else { return nil }
            return URL(fileURLWithPath: String(cString: path)).lastPathComponent
        }

        static var login: Self? {
            switch loginName {
            case "zsh": .zsh
            case "bash": .bash
            case "fish": .fish
            default: nil
            }
        }

        var file: URL {
            switch self {
            case .zsh: home.appendingPathComponent(".zshenv")
            case .bash: NodeTrust.bashProfile
            case .fish: home.appendingPathComponent(".config/fish/conf.d/mitm-myself.fish")
            }
        }

        var display: String {
            switch self {
            case .zsh: "~/.zshenv"
            case .bash: "~/" + NodeTrust.bashProfile.lastPathComponent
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

    /// The file a bash login shell reads first. A new `.bash_profile` would hide `.profile`,
    /// so an existing file is preferred.
    static var bashProfile: URL {
        let names = [".bash_profile", ".bash_login", ".profile"].map { home.appendingPathComponent($0) }
        return names.first { FileManager.default.fileExists(atPath: $0.path) } ?? names[0]
    }

    /// Profiles an earlier version or another shell may have written to.
    private static var profiles: [URL] {
        [".zshrc", ".zshenv", ".bash_profile", ".bash_login", ".profile"].map { home.appendingPathComponent($0) }
    }

    /// Writes a profile atomically without replacing a symbolic link (as dotfile managers
    /// create) and keeps the file's permissions.
    static func save(_ text: String, to file: URL) throws {
        let target = file.resolvingSymlinksInPath()
        let permissions = (try? FileManager.default.attributesOfItem(atPath: target.path))?[.posixPermissions]
        try text.write(to: target, atomically: true, encoding: .utf8)
        if let permissions {
            try FileManager.default.setAttributes([.posixPermissions: permissions], ofItemAtPath: target.path)
        }
    }

    /// The file that is written for this user, or the login shell's name if it is not supported.
    static var target: String {
        if let shell = Shell.login {
            return shell.display
        }
        return Shell.loginName ?? ""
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
            try NodeTrust.save(outside, to: file)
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
                try NodeTrust.save(text, to: pem)
            }
            let block = "\(begin)\n\(shell.line)\n\(end)\n"
            if shell == .fish {
                if (try? String(contentsOf: shell.file, encoding: .utf8)) != block {
                    try NodeTrust.save(block, to: shell.file)
                }
            } else {
                let current = (try? String(contentsOf: shell.file, encoding: .utf8)) ?? ""
                let (outside, _) = strip(current)
                let base = outside.hasSuffix("\n") || outside.isEmpty ? outside : outside + "\n"
                let updated = base + block
                if updated != current {
                    try NodeTrust.save(updated, to: shell.file)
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

    /// Where a marked block lives: the login shell's profile, or its own file for fish.
    static func blockFile(_ shell: Shell, fishName: String) -> URL {
        guard shell == .fish else { return shell.file }
        return shell.file.deletingLastPathComponent().appendingPathComponent(fishName)
    }

    static func blockTarget(fishName: String) -> String {
        guard Shell.login == .fish else { return target }
        return "~/.config/fish/conf.d/" + fishName
    }

    /// Whether any shell's profile holds the marked block. Compares bytes, so a profile that is
    /// not valid UTF-8 is checked too; one that cannot be read counts as holding it.
    static func hasBlock(begin: String, fishName: String) -> Bool {
        [Shell.zsh, .bash, .fish].contains { shell in
            let file = blockFile(shell, fishName: fishName)
            guard FileManager.default.fileExists(atPath: file.path) else { return false }
            guard let current = try? Data(contentsOf: file) else { return true }
            return current.range(of: Data(begin.utf8)) != nil
        }
    }

    /// Writes one marked block to the login shell's profile, or removes it from every shell's.
    /// A setting of the same variables outside the block is left alone and reported as a conflict.
    static func configureBlock(
        _ enabled: Bool,
        begin: String,
        end: String,
        fishName: String,
        variables: [String],
        command: (Shell) -> String
    ) -> Result {
        let login = Shell.login
        guard !enabled || login != nil else { return .unsupported }
        let files = FileManager.default
        do {
            for shell: Shell in [.zsh, .bash, .fish] {
                let file = blockFile(shell, fishName: fishName)
                let exists = files.fileExists(atPath: file.path)
                let current = exists ? try String(contentsOf: file, encoding: .utf8) : ""
                let markers = current.split(whereSeparator: \.isNewline).filter {
                    $0 == begin || $0 == end
                }
                guard markers.isEmpty || Array(markers) == [Substring(begin), Substring(end)] else {
                    return .failed
                }
                let (outside, found) = strip(current, begin: begin, end: end)
                guard enabled, shell == login else {
                    if found {
                        try save(outside, to: file)
                    }
                    continue
                }
                if outside.split(whereSeparator: \.isNewline).contains(where: { row in
                    let line = row.trimmingCharacters(in: .whitespaces)
                    return !line.hasPrefix("#") && variables.contains { line.contains($0) }
                }) {
                    if found {
                        try save(outside, to: file)
                    }
                    return .conflict
                }
                let base = outside.isEmpty || outside.hasSuffix("\n") ? outside : outside + "\n"
                let updated = base + "\(begin)\n\(command(shell))\n\(end)\n"
                if updated != current {
                    try files.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try save(updated, to: file)
                }
            }
            return enabled ? .ready : .off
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
