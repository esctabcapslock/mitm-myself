import CryptoKit
import Foundation
import Security

enum MonitoringInstaller {
    private static let label = "org.mitmmyself.Helper"
    private static let tool = "/Library/PrivilegedHelperTools/\(label)"
    private static let target = "system/\(label)"
    private static let job = "/Library/LaunchDaemons/\(label).plist"

    struct Build: Equatable {
        let version: String?
        let identifier: String?
        let date: Date?
    }

    struct Installation: Equatable {
        let requirement: String
        let vaultRequirement: String?
        let build: Build
    }

    static var bundledBuild: Build {
        Build(version: Bundle.main.object(forInfoDictionaryKey: "HelperVersion") as? String,
              identifier: Bundle.main.object(forInfoDictionaryKey: "HelperBuildIdentifier") as? String,
              date: Bundle.main.object(forInfoDictionaryKey: "HelperBuiltAt") as? Date)
    }

    static var installation: Installation? {
        guard let data = FileManager.default.contents(atPath: job),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let args = plist["ProgramArguments"] as? [String], args.count == 7 || args.count == 9,
              args[5] == "--client-requirement"
        else { return nil }
        let vaultRequirement = args.count == 9 && args[7] == "--vault-requirement" ? args[8] : nil
        let environment = plist["EnvironmentVariables"] as? [String: String]
        let attributes = try? FileManager.default.attributesOfItem(atPath: job)
        let build = Build(version: environment?["MITMMYSELF_HELPER_VERSION"],
                          identifier: environment?["MITMMYSELF_HELPER_BUILD_ID"],
                          date: attributes?[.modificationDate] as? Date)
        return Installation(requirement: args[6], vaultRequirement: vaultRequirement, build: build)
    }

    static func dashboardRequirement() -> String? {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, [], &info) == errSecSuccess,
              let fields = info as? [String: Any],
              let hash = fields[kSecCodeInfoUnique as String] as? Data
        else { return nil }
        return "cdhash H\"\(hex(hash))\""
    }

    private static func hex(_ bytes: some Sequence<UInt8>) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func quote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func wasBlockedByCodeSigning() -> Bool {
        let command = Process()
        command.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        command.arguments = ["print", target]
        let output = Pipe()
        command.standardOutput = output
        command.standardError = FileHandle.nullDevice
        do {
            try command.run()
            let state = output.fileHandleForReading.readDataToEndOfFile()
            command.waitUntilExit()
            return command.terminationStatus == 0 &&
                String(decoding: state, as: UTF8.self).contains("OS_REASON_CODESIGNING")
        } catch {
            return false
        }
    }

    /// The pinned requirement of the vault service, from the app's Info.plist.
    static var vaultRequirement: String? {
        (Bundle.main.object(forInfoDictionaryKey: "VaultServiceRequirement") as? String)
            .flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0 }
    }

    static func install(requirement: String) -> Bool {
        guard let source = Bundle.main.url(forResource: "mitm-myself-helper", withExtension: nil),
              let binary = try? Data(contentsOf: source)
        else { return false }
        let user = String(getuid())
        let build = bundledBuild
        let plist: [String: Any] = [
            "Label": label,
            "ProgramArguments": [tool, "--managed", "--utun", "--user", user, "--client-requirement", requirement]
                + (vaultRequirement.map { ["--vault-requirement", $0] } ?? []),
            "EnvironmentVariables": [
                "MITMMYSELF_HELPER_VERSION": build.version ?? "",
                "MITMMYSELF_HELPER_BUILD_ID": build.identifier ?? "",
            ],
            "KeepAlive": true,
            "AbandonProcessGroup": true,
        ]
        guard let data = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0),
              let xml = String(data: data, encoding: .utf8)
        else { return false }
        let digest = hex(SHA256.hash(data: binary))
        let command = """
        set -eu
        umask 077
        export PATH=/usr/bin:/bin:/usr/sbin:/sbin
        tool=\(quote(tool))
        job=\(quote(job))
        if [ -f "$job" ]; then
          [ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:4' "$job")" = \(quote(user)) ]
        fi
        stage=$(/usr/bin/mktemp -d /Library/PrivilegedHelperTools/.mitmmyself.XXXXXX)
        trap '/bin/rm -rf -- "$stage"' EXIT
        /bin/cp \(quote(source.path)) "$stage/helper"
        printf '%s  %s\\n' \(quote(digest)) "$stage/helper" | /usr/bin/shasum -a 256 -c
        /usr/bin/codesign --verify --strict "$stage/helper"
        printf '%s' \(quote(xml)) > "$stage/job.plist"
        /usr/sbin/chown root:wheel "$stage/helper" "$stage/job.plist"
        /bin/chmod 0755 "$stage/helper"
        /bin/chmod 0644 "$stage/job.plist"
        if [ -f "$job" ] && [ -f "$tool" ]; then
          /bin/cp -p "$job" "$stage/previous.plist"
          /bin/cp -p "$tool" "$stage/previous-helper"
        fi
        if /bin/launchctl print \(quote(target)) >/dev/null 2>&1; then
          /bin/launchctl bootout \(quote(target))
        fi
        if /bin/mv -f "$stage/helper" "$tool" &&
           /bin/mv -f "$stage/job.plist" "$job" &&
           /bin/launchctl bootstrap system "$job"; then
          exit 0
        fi
        if [ -f "$stage/previous.plist" ]; then
          /bin/mv -f "$stage/previous-helper" "$tool"
          /bin/mv -f "$stage/previous.plist" "$job"
          /bin/launchctl bootstrap system "$job"
        else
          /bin/rm -f "$tool" "$job"
        fi
        exit 1
        """
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = [
            "-e", "on run argv",
            "-e", "do shell script (item 1 of argv) with administrator privileges",
            "-e", "end run",
            command,
        ]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus == 0
        } catch {
            return false
        }
    }
}
