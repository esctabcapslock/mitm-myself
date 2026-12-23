import Darwin
import Foundation

/// Relays every passed-through connection on one kqueue thread. Like a system connection, an idle
/// one holds only its descriptors: no thread and no buffer until a send cannot finish.
final class Pump: @unchecked Sendable {
    typealias Usage = @Sendable (_ up: UInt64, _ down: UInt64) -> Void
    typealias Announce = @Sendable (String) -> Void

    private struct Direction {
        /// Bytes read but not yet accepted by the other side.
        var pending: [UInt8] = []
        /// The source ended its side.
        var finished = false
        var shut = false
        /// Bytes delivered since the last usage report.
        var bytes: UInt64 = 0

        var wantsRead: Bool {
            !finished && pending.isEmpty
        }

        var wantsWrite: Bool {
            !pending.isEmpty
        }

        var done: Bool {
            finished && pending.isEmpty
        }
    }

    private final class Pair: @unchecked Sendable {
        let client: Int32
        let origin: Int32
        var upload = Direction()
        var download = Direction()
        /// The start of the server's reply, kept until it names the TLS session.
        var hello: [UInt8]?
        let announce: Announce?
        let usage: Usage

        init(client: Int32, origin: Int32, announce: Announce?, usage: @escaping Usage) {
            self.client = client
            self.origin = origin
            self.announce = announce
            self.usage = usage
            hello = announce == nil ? nil : []
        }
    }

    private struct Interest: Equatable {
        var read = false
        var write = false
    }

    private static let wake: UInt = 0
    private static let tick: UInt = 1
    private static let reportMilliseconds = 30000
    /// Reads per wakeup for one direction, so a fast transfer cannot starve the others.
    private static let readsPerStep = 4

    private let queue: Int32
    private let lock = NSLock()
    private var arrivals: [Pair] = []
    /// Owned by the pump thread from here on.
    private var pairs: [Int32: Pair] = [:]
    private var interests: [Int32: Interest] = [:]
    private var scratch = [UInt8](repeating: 0, count: 65536)
    /// Reports leave the pump thread, so a slow reader cannot stall any relay.
    private let reports = DispatchQueue(label: "org.mitmmyself.helper.reports")

    init() {
        queue = kqueue()
        precondition(queue >= 0, "kqueue is unavailable")
        var changes = [
            Self.event(Self.wake, EVFILT_USER, on: EV_ADD | EV_CLEAR),
            Self.event(Self.tick, EVFILT_TIMER, on: EV_ADD, data: Self.reportMilliseconds),
        ]
        precondition(kevent(queue, &changes, Int32(changes.count), nil, 0, nil) == 0, "kqueue rejected its timers")
        Thread.detachNewThread { self.run() }
    }

    /// Takes ownership of both sockets and relays between them until both sides end or one fails.
    func add(client: Int32, origin: Int32, announce: Announce?, usage: @escaping Usage) {
        for fd in [client, origin] {
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        }
        let pair = Pair(client: client, origin: origin, announce: announce, usage: usage)
        lock.withLock { arrivals.append(pair) }
        var trigger = Self.event(Self.wake, EVFILT_USER, on: 0, fflags: UInt32(NOTE_TRIGGER))
        _ = kevent(queue, &trigger, 1, nil, 0, nil)
    }

    private func run() {
        var events = Array(repeating: Self.event(0, 0, on: 0), count: 256)
        while true {
            let count = kevent(queue, nil, 0, &events, Int32(events.count), nil)
            guard count >= 0 else {
                if errno != EINTR {
                    usleep(10000)
                }
                continue
            }
            for event in events.prefix(Int(count)) {
                switch Int32(event.filter) {
                case EVFILT_USER:
                    for pair in lock.withLock({ () -> [Pair] in
                        defer { arrivals.removeAll() }
                        return arrivals
                    }) {
                        pairs[pair.client] = pair
                        pairs[pair.origin] = pair
                        service(pair)
                    }
                case EVFILT_TIMER:
                    // Each pair is listed under both descriptors; its client one counts it once.
                    for (fd, pair) in pairs where fd == pair.client {
                        report(pair)
                    }
                default:
                    // A descriptor closed earlier in this batch has no pair any more.
                    if let pair = pairs[Int32(event.ident)] {
                        service(pair)
                    }
                }
            }
        }
    }

    /// Moves what it can both ways, then waits only for what can make progress.
    private func service(_ pair: Pair) {
        let moved = move(&pair.upload, from: pair.client, to: pair.origin, pair: nil)
            && move(&pair.download, from: pair.origin, to: pair.client, pair: pair)
        guard moved, !(pair.upload.done && pair.download.done) else {
            return finish(pair)
        }
        watch(pair.client, Interest(read: pair.upload.wantsRead, write: pair.download.wantsWrite))
        watch(pair.origin, Interest(read: pair.download.wantsRead, write: pair.upload.wantsWrite))
    }

    /// Returns false when the connection failed.
    private func move(_ direction: inout Direction, from source: Int32, to target: Int32, pair: Pair?) -> Bool {
        if direction.wantsWrite {
            let written = direction.pending.withUnsafeBytes { send(target, $0.baseAddress, $0.count, MSG_DONTWAIT) }
            if written > 0 {
                direction.bytes += UInt64(written)
                direction.pending.removeFirst(written)
            } else if written == 0 || (errno != EAGAIN && errno != EINTR) {
                return false
            }
        }
        var reads = 0
        while direction.wantsRead, reads < Self.readsPerStep {
            reads += 1
            let count = recv(source, &scratch, scratch.count, MSG_DONTWAIT)
            if count == 0 {
                direction.finished = true
                break
            }
            guard count > 0 else {
                if errno == EAGAIN || errno == EINTR {
                    break
                }
                return false
            }
            if let pair {
                noteHello(pair, scratch[..<count])
            }
            let written = scratch.withUnsafeBytes { send(target, $0.baseAddress, count, MSG_DONTWAIT) }
            if written < 0, errno != EAGAIN, errno != EINTR {
                return false
            }
            let sent = max(written, 0)
            direction.bytes += UInt64(sent)
            if sent < count {
                direction.pending = Array(scratch[sent ..< count])
            }
        }
        if direction.done, !direction.shut {
            direction.shut = true
            shutdown(target, SHUT_WR)
        }
        return true
    }

    /// The server's first record can arrive in pieces, so a few reads are collected before giving up.
    private func noteHello(_ pair: Pair, _ bytes: ArraySlice<UInt8>) {
        guard var hello = pair.hello, let announce = pair.announce else { return }
        hello += bytes
        if let detail = ServerHello.describe(hello) {
            pair.hello = nil
            reports.async { announce(detail) }
        } else {
            pair.hello = hello.count >= 4096 ? nil : hello
        }
    }

    private func watch(_ fd: Int32, _ wanted: Interest) {
        let current = interests[fd] ?? Interest()
        guard wanted != current else { return }
        var changes = [(EVFILT_READ, wanted.read, current.read), (EVFILT_WRITE, wanted.write, current.write)]
            .filter { $0.1 != $0.2 }
            .map { Self.event(UInt(fd), $0.0, on: $0.1 ? EV_ADD | EV_ENABLE : EV_DELETE) }
        _ = kevent(queue, &changes, Int32(changes.count), nil, 0, nil)
        interests[fd] = wanted
    }

    private static func event(_ ident: UInt, _ filter: Int32, on flags: Int32, fflags: UInt32 = 0, data: Int = 0) -> kevent {
        kevent(ident: ident, filter: Int16(filter), flags: UInt16(flags), fflags: fflags, data: data, udata: nil)
    }

    private func report(_ pair: Pair) {
        let (up, down) = (pair.upload.bytes, pair.download.bytes)
        guard up + down > 0 else { return }
        pair.upload.bytes = 0
        pair.download.bytes = 0
        let usage = pair.usage
        reports.async { usage(up, down) }
    }

    private func finish(_ pair: Pair) {
        report(pair)
        for fd in [pair.client, pair.origin] {
            pairs[fd] = nil
            interests[fd] = nil
            // Closing also removes the descriptor's filters.
            close(fd)
        }
    }
}
