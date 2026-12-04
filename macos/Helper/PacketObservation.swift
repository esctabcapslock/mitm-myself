import Darwin
import Foundation
import OSLog

/// Keeps aggregate IP counters from the system tap without saving packet contents.
final class PacketObservation: @unchecked Sendable {
    private let lock = NSLock()
    private var totals = TunnelPacketTotals()
    private var stopped = false
    private var available = false

    var snapshot: TunnelPacketTotals? {
        lock.withLock { available ? totals : nil }
    }

    func start() {
        Thread.detachNewThread { self.capture() }
    }

    func stop() {
        lock.withLock { stopped = true }
    }

    private func capture() {
        var error = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
        guard let tap = pcap_open_live("pktap,all", 512, 0, 50, &error) else {
            Logger(subsystem: "org.mitmmyself", category: "helper").error("Could not open the system packet tap")
            return
        }
        defer {
            pcap_close(tap)
            lock.withLock { available = false }
        }
        guard pcap_datalink(tap) == DLT_PKTAP, pcap_setnonblock(tap, 1, &error) == 0 else { return }
        lock.withLock { available = true }
        while !lock.withLock({ stopped }) {
            var batch = TunnelPacketTotals()
            for _ in 0 ..< 256 {
                var header: UnsafeMutablePointer<pcap_pkthdr>?
                var packet: UnsafePointer<UInt8>?
                let result = pcap_next_ex(tap, &header, &packet)
                if result < 0 {
                    return
                }
                guard result == 1, let header, let packet else { break }
                let bytes = UnsafeRawBufferPointer(start: packet, count: Int(header.pointee.caplen))
                if let sample = Self.ipPacket(bytes, wireLength: Int(header.pointee.len)) {
                    batch.packets += 1
                    batch.ipBytes += UInt64(sample.length)
                    batch.ipFamilies?[sample.family, default: 0] += 1
                    batch.ipProtocols?[String(sample.proto), default: 0] += 1
                }
            }
            lock.withLock {
                totals.packets += batch.packets
                totals.ipBytes += batch.ipBytes
                for (family, count) in batch.ipFamilies ?? [:] {
                    totals.ipFamilies?[family, default: 0] += count
                }
                for (proto, count) in batch.ipProtocols ?? [:] {
                    totals.ipProtocols?[proto, default: 0] += count
                }
            }
            if batch.packets == 0 {
                Thread.sleep(forTimeInterval: 0.025)
            }
        }
    }

    static func ipPacket(_ bytes: UnsafeRawBufferPointer, wireLength: Int) -> (family: String, proto: UInt8, length: Int)? {
        // PKTAP v1 fields have native byte order. macOS flags v2 at the same offset.
        guard bytes.count >= 40 else { return nil }
        func field(_ offset: Int) -> Int {
            Int(bytes.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
        }
        let v2 = field(36) & 0x0008_0000 != 0
        let headerLength: Int
        let linkLength: Int
        let family: Int
        if v2 {
            headerLength = Int(bytes[0])
            linkLength = Int(bytes.loadUnaligned(fromByteOffset: 8, as: UInt16.self))
            family = field(16)
            guard headerLength >= 40 else { return nil }
        } else {
            guard bytes.count >= 48, field(4) == 1 else { return nil }
            headerLength = field(0)
            linkLength = field(44)
            family = field(40)
            guard headerLength >= 48 else { return nil }
        }
        let start = headerLength + linkLength
        guard start < bytes.count, start < wireLength else { return nil }
        switch bytes[start] >> 4 {
        case 4:
            guard family == AF_INET, start + 20 <= bytes.count else { return nil }
            let length = Int(bytes[start + 2]) << 8 | Int(bytes[start + 3])
            guard length >= Int(bytes[start] & 15) * 4, length >= 20, length <= wireLength - start else { return nil }
            return ("IPv4", bytes[start + 9], length)
        case 6:
            guard family == AF_INET6, start + 40 <= bytes.count else { return nil }
            let length = 40 + (Int(bytes[start + 4]) << 8 | Int(bytes[start + 5]))
            guard length <= wireLength - start else { return nil }
            return ("IPv6", ipv6Protocol(bytes, start: start, end: min(start + length, bytes.count)), length)
        default:
            return nil
        }
    }

    private static func ipv6Protocol(_ bytes: UnsafeRawBufferPointer, start: Int, end: Int) -> UInt8 {
        var proto = bytes[start + 6]
        var cursor = start + 40
        while cursor + 2 <= end {
            let size: Int
            switch proto {
            case 0, 43, 60: size = (Int(bytes[cursor + 1]) + 1) * 8
            case 44:
                guard cursor + 8 <= end else { return proto }
                let fragmentOffset = Int(bytes[cursor + 2]) << 8 | Int(bytes[cursor + 3])
                if fragmentOffset & 0xFFF8 != 0 {
                    return bytes[cursor]
                }
                size = 8
            case 51: size = (Int(bytes[cursor + 1]) + 2) * 4
            default: return proto
            }
            guard cursor + size <= end else { return proto }
            proto = bytes[cursor]
            cursor += size
        }
        return proto
    }
}
