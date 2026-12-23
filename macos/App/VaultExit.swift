import Foundation

/// Why the vault process ended: a panic it recorded, or the crash report macOS wrote.
enum VaultExit {
    struct Reason: Encodable {
        let reason: String
        /// The crash report, when there is one.
        let report: String?
    }

    /// Where the vault writes the message of a Rust panic before it ends.
    static var panicFile: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/mitm-myself/vault-exit.txt")
    }

    private static var reports: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/DiagnosticReports")
    }

    /// The reason for an exit after `since`. A crash report can take a few seconds to appear.
    static func find(since: Date) async -> Reason {
        var report: URL?
        for _ in 0 ..< 8 {
            report = latestReport(since: since)
            if report != nil {
                break
            }
            try? await Task.sleep(for: .seconds(1))
        }
        var parts: [String] = []
        if let panic = try? String(contentsOf: panicFile, encoding: .utf8) {
            try? FileManager.default.removeItem(at: panicFile)
            parts.append("Rust panic: \(panic.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        if let report, let summary = summary(of: report) {
            parts.append(summary)
        }
        if parts.isEmpty {
            parts.append("No crash report was written. macOS may have stopped the process, for example under memory pressure.")
        }
        return Reason(reason: String(parts.joined(separator: " · ").prefix(600)), report: report?.path)
    }

    private static func latestReport(since: Date) -> URL? {
        let keys: [URLResourceKey] = [.contentModificationDateKey]
        guard let files = try? FileManager.default.contentsOfDirectory(at: reports, includingPropertiesForKeys: keys)
        else { return nil }
        return files
            .filter { $0.lastPathComponent.hasPrefix("Vault") && $0.pathExtension == "ips" }
            .compactMap { file -> (URL, Date)? in
                guard let date = try? file.resourceValues(forKeys: Set(keys)).contentModificationDate, date >= since
                else { return nil }
                return (file, date)
            }
            .max { $0.1 < $1.1 }?.0
    }

    /// Exception, abort message, and the first frame outside system libraries.
    static func summary(of report: URL) -> String? {
        guard let text = try? String(contentsOf: report, encoding: .utf8),
              let newline = text.firstIndex(of: "\n"),
              let body = try? JSONSerialization.jsonObject(with: Data(text[text.index(after: newline)...].utf8))
              as? [String: Any]
        else { return nil }
        var parts: [String] = []
        if let exception = body["exception"] as? [String: Any] {
            let kind = exception["type"] as? String ?? "?"
            let signal = exception["signal"] as? String
            parts.append(signal.map { "\(kind) (\($0))" } ?? kind)
        }
        if let messages = body["asi"] as? [String: [String]] {
            parts += messages.values.flatMap(\.self).prefix(2)
        }
        if let frame = crashedFrame(body) {
            parts.append("in \(frame)")
        }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }

    private static func crashedFrame(_ body: [String: Any]) -> String? {
        guard let index = body["faultingThread"] as? Int,
              let threads = body["threads"] as? [[String: Any]], threads.indices.contains(index),
              let frames = threads[index]["frames"] as? [[String: Any]],
              let images = body["usedImages"] as? [[String: Any]]
        else { return nil }
        let system = ["libsystem", "libdyld", "libc++", "libobjc", "dyld", "libswiftCore", "libdispatch", "Foundation", "CoreFoundation"]
        for frame in frames {
            guard let symbol = frame["symbol"] as? String else { continue }
            let image = (frame["imageIndex"] as? Int).flatMap { images.indices.contains($0) ? images[$0]["name"] as? String : nil } ?? ""
            if !system.contains(where: image.hasPrefix), !symbol.hasPrefix("rust_panic"), !symbol.contains("panic") {
                return image.isEmpty ? symbol : "\(symbol) (\(image))"
            }
        }
        return nil
    }
}
