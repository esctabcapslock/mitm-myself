import Foundation

/// Points the certifi bundle of chosen Python environments at the Python CA bundle. Some tools,
/// such as yt-dlp, read only certifi's file and ignore `SSL_CERT_FILE`.
///
/// The original file is renamed rather than rewritten, because uv shares installed files with
/// its cache through hard links, and writing to one would change every copy.
enum CertifiLinks {
    enum Status: String, Encodable {
        /// The environment uses the bundle.
        case linked
        /// The Python setting is off, so the original file is in place.
        case off
        /// The file could not be replaced, for example in an environment owned by another user.
        case failed
        /// The environment or its certifi package is gone.
        case missing
    }

    struct Entry: Encodable {
        let path: String
        let name: String
        let status: Status
    }

    private static let key = "CertifiBundles"
    private static let suffix = ".mitm-myself-original"

    /// The certifi files chosen so far.
    static var files: [URL] {
        (UserDefaults.standard.stringArray(forKey: key) ?? []).map { URL(fileURLWithPath: $0) }
    }

    private static func save(_ files: [URL]) {
        UserDefaults.standard.set(files.map(\.path), forKey: key)
    }

    /// certifi files in a virtual environment, a project folder with `.venv`, or a folder of
    /// environments such as uv's tools folder.
    static func locate(in folder: URL) -> [URL] {
        let manager = FileManager.default
        var roots = [folder, folder.appendingPathComponent(".venv")]
        if let children = try? manager.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) {
            roots += children
        }
        var found: [URL] = []
        for root in roots {
            let lib = root.appendingPathComponent("lib")
            guard let versions = try? manager.contentsOfDirectory(atPath: lib.path) else { continue }
            for version in versions.sorted() where version.hasPrefix("python") {
                // The folder is resolved, not the file, which may already be a link.
                let file = lib.appendingPathComponent("\(version)/site-packages/certifi")
                    .resolvingSymlinksInPath().appendingPathComponent("cacert.pem")
                if manager.fileExists(atPath: file.path) || isLink(file), !found.contains(file) {
                    found.append(file)
                }
            }
        }
        return found
    }

    /// certifi files for a pasted path: an environment or project folder, a folder of
    /// environments, a python executable, or the file `python -m certifi` prints.
    static func locate(path text: String) -> [URL] {
        var path = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if path.count >= 2, let first = path.first, first == path.last, first == "\"" || first == "'" {
            path = String(path.dropFirst().dropLast())
        }
        path = (path as NSString).expandingTildeInPath
        guard path.hasPrefix("/") else { return [] }
        let url = URL(fileURLWithPath: path).standardizedFileURL
        var isFolder: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isFolder) || isLink(url) else { return [] }
        if isFolder.boolValue {
            if url.lastPathComponent == "certifi" {
                return [url.resolvingSymlinksInPath().appendingPathComponent("cacert.pem")]
            }
            return locate(in: url)
        }
        if url.lastPathComponent == "cacert.pem", url.deletingLastPathComponent().lastPathComponent == "certifi" {
            return [url.deletingLastPathComponent().resolvingSymlinksInPath().appendingPathComponent("cacert.pem")]
        }
        // .../<environment>/bin/python
        let folder = url.deletingLastPathComponent()
        if folder.lastPathComponent == "bin" {
            return locate(in: folder.deletingLastPathComponent())
        }
        return []
    }

    /// Adds environments to the list. Returns how many were new.
    static func add(_ found: [URL]) -> Int {
        var current = files
        let new = found.filter { !current.contains($0) }
        current += new
        save(current)
        return new.count
    }

    /// Takes an environment off the list and puts its original file back.
    static func remove(_ path: String) {
        let file = URL(fileURLWithPath: path)
        restore(file)
        save(files.filter { $0 != file })
    }

    /// Links every listed environment to `bundle`, or restores them all when it is nil.
    /// Idempotent, so it also repairs links that a certifi update replaced.
    static func sync(bundle: URL?) {
        for file in files {
            if let bundle {
                _ = link(file, to: bundle)
            } else {
                restore(file)
            }
        }
    }

    static func entries(bundle: URL?) -> [Entry] {
        files.map { file in
            Entry(path: file.path, name: environmentName(file), status: status(file, bundle: bundle))
        }
    }

    private static func status(_ file: URL, bundle: URL?) -> Status {
        let package = file.deletingLastPathComponent().path
        guard FileManager.default.fileExists(atPath: package) else { return .missing }
        guard let bundle else { return .off }
        return linked(file, to: bundle) ? .linked : .failed
    }

    /// The environment folder, shortened to start at the home folder.
    private static func environmentName(_ file: URL) -> String {
        // .../<environment>/lib/pythonX.Y/site-packages/certifi/cacert.pem
        var root = file
        for _ in 0 ..< 5 {
            root.deleteLastPathComponent()
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return root.path.hasPrefix(home + "/") ? "~" + root.path.dropFirst(home.count) : root.path
    }

    private static func isLink(_ file: URL) -> Bool {
        (try? FileManager.default.destinationOfSymbolicLink(atPath: file.path)) != nil
    }

    private static func linked(_ file: URL, to bundle: URL) -> Bool {
        (try? FileManager.default.destinationOfSymbolicLink(atPath: file.path)) == bundle.path
    }

    /// The file exists, even as a link whose target is gone.
    private static func present(_ file: URL) -> Bool {
        FileManager.default.fileExists(atPath: file.path) || isLink(file)
    }

    private static func backup(_ file: URL) -> URL {
        file.deletingLastPathComponent().appendingPathComponent(file.lastPathComponent + suffix)
    }

    private static func link(_ file: URL, to bundle: URL) -> Bool {
        let manager = FileManager.default
        if linked(file, to: bundle) {
            return true
        }
        guard manager.fileExists(atPath: file.deletingLastPathComponent().path) else { return false }
        do {
            if present(file) {
                // The original, or a new file from a certifi update, becomes the one to restore.
                // It may itself be a link, for example to a shared CA file.
                try? manager.removeItem(at: backup(file))
                try manager.moveItem(at: file, to: backup(file))
            }
            try manager.createSymbolicLink(at: file, withDestinationURL: bundle)
            return true
        } catch {
            // Nothing is left half done: an environment without its file cannot verify anything.
            if !present(file), present(backup(file)) {
                try? manager.moveItem(at: backup(file), to: file)
            }
            return false
        }
    }

    private static func restore(_ file: URL) {
        let manager = FileManager.default
        let original = backup(file)
        guard present(original) else { return }
        if linked(file, to: PythonTrust.bundle) {
            try? manager.removeItem(at: file)
        }
        if present(file) {
            // certifi was reinstalled; its own file stays.
            try? manager.removeItem(at: original)
        } else {
            try? manager.moveItem(at: original, to: file)
        }
    }
}
