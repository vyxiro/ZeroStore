import Foundation
import NetworkExtension
import os.log

/// Local loopback `NEPacketTunnelProvider` compatible with SideStore / LocalDevVPN routing.
///
/// Establishes an on-device virtual network (`10.7.0.1/24` with loopback reflection) so
/// `ZeroStoreCore` can communicate with `lockdownd` (62078), `installd`, `misagent`, and
/// `RemoteXPC` services entirely on-device without external VPN servers or internet routing.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let log = OSLog(subsystem: "dev.zerostore.app.TunnelExtension", category: "LoopbackTunnel")
    private var isRunning = false
    private let packetQueue = DispatchQueue(label: "dev.zerostore.tunnel.packets", qos: .userInitiated)

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        os_log("Starting ZeroStore local loopback tunnel (10.7.0.1)", log: log, type: .info)

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = 1500

        // LocalDevVPN-compatible IPv4 loopback subnet. Only route 10.7.0.0/24 so normal
        // internet traffic never touches the tunnel.
        let ipv4 = NEIPv4Settings(addresses: ["10.7.0.2"], subnetMasks: ["255.255.255.0"])
        let loopbackRoute = NEIPv4Route(destinationAddress: "10.7.0.1", subnetMask: "255.255.255.255")
        ipv4.includedRoutes = [loopbackRoute]
        ipv4.excludedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: ["fd00::2"], networkPrefixLengths: [64])
        let v6Loopback = NEIPv6Route(destinationAddress: "fd00::1", networkPrefixLength: 128)
        ipv6.includedRoutes = [v6Loopback]
        settings.ipv6Settings = ipv6

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                os_log("Failed applying tunnel settings: %{public}@", log: self.log, type: .error, error.localizedDescription)
                completionHandler(error)
                return
            }
            self.isRunning = true
            self.persistTunnelStatus(active: true)
            self.pumpLoopbackPackets()
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        os_log("Stopping ZeroStore loopback tunnel (reason: %d)", log: log, type: .info, reason.rawValue)
        isRunning = false
        persistTunnelStatus(active: false)
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        if let command = String(data: messageData, encoding: .utf8), command == "ping" {
            let reply = "{\"status\":\"ok\",\"loopback\":\"10.7.0.1\"}".data(using: .utf8)
            completionHandler?(reply)
            return
        }
        completionHandler?(nil)
    }

    /// Reads packets destined for the virtual loopback endpoint (10.7.0.1 / fd00::1) and
    /// reflects swapped src/dst headers back through the local stack so iOS routes lockdownd
    /// and RemoteXPC loopback traffic without external servers.
    private func pumpLoopbackPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, self.isRunning else { return }

            self.packetQueue.async {
                var outboundPackets: [Data] = []
                var outboundProtocols: [NSNumber] = []

                for (packet, proto) in zip(packets, protocols) {
                    if proto.int32Value == AF_INET, let reflected = Self.reflectIPv4Packet(packet) {
                        outboundPackets.append(reflected)
                        outboundProtocols.append(proto)
                    } else if proto.int32Value == AF_INET6, let reflected = Self.reflectIPv6Packet(packet) {
                        outboundPackets.append(reflected)
                        outboundProtocols.append(proto)
                    }
                }

                if !outboundPackets.isEmpty {
                    self.packetFlow.writePackets(outboundPackets, withProtocols: outboundProtocols)
                }

                if self.isRunning {
                    self.pumpLoopbackPackets()
                }
            }
        }
    }

    private func persistTunnelStatus(active: Bool) {
        let defaults = UserDefaults(suiteName: "group.dev.zerostore.app")
        defaults?.set(active, forKey: "zerostore.tunnel.active")
        defaults?.set(Date().timeIntervalSince1970, forKey: "zerostore.tunnel.updated_at")
    }

    /// Swaps IPv4 src/dst (10.7.0.2 <-> 10.7.0.1) and recomputes IPv4 + TCP/UDP checksums.
    private static func reflectIPv4Packet(_ data: Data) -> Data? {
        guard data.count >= 20 else { return nil }
        let version = data[0] >> 4
        let ihl = Int(data[0] & 0x0F) * 4
        guard version == 4, ihl >= 20, data.count >= ihl else { return nil }

        var out = data
        // Swap 4-byte source (12..16) and destination (16..20)
        let src = Array(out[12..<16])
        let dst = Array(out[16..<20])
        out.replaceSubrange(12..<16, with: dst)
        out.replaceSubrange(16..<20, with: src)

        // Zero and recompute IPv4 header checksum
        out[10] = 0
        out[11] = 0
        let ipSum = onesComplementChecksum(out[0..<ihl])
        out[10] = UInt8(ipSum >> 8)
        out[11] = UInt8(ipSum & 0xFF)

        // Recompute TCP (proto 6) or UDP (proto 17) checksum if present
        let proto = out[9]
        if (proto == 6 && out.count >= ihl + 20) || (proto == 17 && out.count >= ihl + 8) {
            let l4Len = out.count - ihl
            let cksumOffset = proto == 6 ? ihl + 16 : ihl + 6
            out[cksumOffset] = 0
            out[cksumOffset + 1] = 0

            var pseudo = Data()
            pseudo.append(contentsOf: out[12..<20])
            pseudo.append(0)
            pseudo.append(proto)
            pseudo.append(UInt8((l4Len >> 8) & 0xFF))
            pseudo.append(UInt8(l4Len & 0xFF))
            pseudo.append(contentsOf: out[ihl..<out.count])

            let l4Sum = onesComplementChecksum(pseudo)
            out[cksumOffset] = UInt8(l4Sum >> 8)
            out[cksumOffset + 1] = UInt8(l4Sum & 0xFF)
        }

        return out
    }

    private static func reflectIPv6Packet(_ data: Data) -> Data? {
        guard data.count >= 40, (data[0] >> 4) == 6 else { return nil }
        var out = data
        let src = Array(out[8..<24])
        let dst = Array(out[24..<40])
        out.replaceSubrange(8..<24, with: dst)
        out.replaceSubrange(24..<40, with: src)
        return out
    }

    private static func onesComplementChecksum<S: Collection>(_ bytes: S) -> UInt16 where S.Element == UInt8 {
        var sum: UInt32 = 0
        var iter = bytes.makeIterator()
        while let hi = iter.next() {
            let lo = iter.next() ?? 0
            sum += (UInt32(hi) << 8) | UInt32(lo)
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }
}
