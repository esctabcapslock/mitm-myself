import Foundation

/// Loads pf rules into one anchor under `com.apple/`, which the default ruleset already evaluates.
/// Only the chosen user's TCP port 443 traffic is redirected, so other users and system daemons
/// are untouched.
enum PacketFilter {
    static let anchor = "com.apple/250.MitmMyself"

    static func rules(user: uid_t, port4: UInt16, port6: UInt16) -> String {
        """
        rdr pass on lo0 inet proto tcp from any to ! 127.0.0.0/8 port 443 -> 127.0.0.1 port \(port4)
        rdr pass on lo0 inet6 proto tcp from any to ! ::1 port 443 -> ::1 port \(port6)
        pass out route-to (lo0 127.0.0.1) inet proto tcp from any to ! 127.0.0.0/8 port 443 user \(user) keep state
        pass out route-to (lo0 ::1) inet6 proto tcp from any to ! ::1 port 443 user \(user) keep state

        """
    }

    /// Routes public HTTPS traffic for the monitoring user.
    static func tunnelRules(user: uid_t, interface: String, gateway: String, gateway6: String?) -> String {
        var rules = """
        table <mitm_local> const { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/4 }
        pass out route-to (\(interface) \(gateway)) inet proto { tcp, udp } from any to ! <mitm_local> port 443 user \(user) keep state

        """
        if let gateway6 {
            rules += "pass out route-to (\(interface) \(gateway6)) inet6 proto { tcp, udp } from any to 2000::/3 port 443 user \(user) keep state\n"
        }
        return rules
    }

    @discardableResult
    static func pfctl(_ arguments: [String], input: String? = nil) -> (status: Int32, output: String) {
        run("/sbin/pfctl", arguments, input: input)
    }

    @discardableResult
    static func run(_ path: String, _ arguments: [String], input: String? = nil) -> (status: Int32, output: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        let stdin = Pipe()
        process.standardInput = stdin
        do {
            try process.run()
        } catch {
            return (-1, "")
        }
        if let input {
            stdin.fileHandleForWriting.write(Data(input.utf8))
        }
        try? stdin.fileHandleForWriting.close()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    /// Loads the rules and enables pf. Returns the enable token to release later.
    static func install(_ rules: String) -> String? {
        pfctl(["-a", anchor, "-F", "all"])
        let load = pfctl(["-a", anchor, "-f", "-"], input: rules)
        guard load.status == 0 else {
            reportFailure("load rules", load)
            return nil
        }
        let result = pfctl(["-E"])
        guard result.status == 0 else {
            reportFailure("enable pf", result)
            remove(token: nil)
            return nil
        }
        return result.output.components(separatedBy: "Token :").last?
            .trimmingCharacters(in: .whitespacesAndNewlines).filter(\.isNumber)
    }

    private static func reportFailure(_ operation: String, _ result: (status: Int32, output: String)) {
        FileHandle.standardError.write(Data("pfctl could not \(operation) (status \(result.status))\n\(result.output)".utf8))
    }

    static func remove(token: String?) {
        pfctl(["-a", anchor, "-F", "all"])
        if let token, !token.isEmpty {
            pfctl(["-X", token])
        }
    }

    /// Runs as a separate process so pf is restored even if the helper is killed.
    static func watch(parent: pid_t, token: String) -> Never {
        let queue = kqueue()
        var change = kevent(
            ident: UInt(parent), filter: Int16(EVFILT_PROC), flags: UInt16(EV_ADD | EV_ONESHOT),
            fflags: UInt32(NOTE_EXIT), data: 0, udata: nil
        )
        var event = kevent()
        _ = kevent(queue, &change, 1, &event, 1, nil)
        remove(token: token)
        exit(0)
    }
}
