import Darwin
import Foundation

/// How ZeroStore reaches lockdownd / RemotePairing on `10.7.0.1`:
///
/// - `wireGuard` runs ZeroStore's built-in pure-Rust WireGuard loopback server
///   on `127.0.0.1:51820` (`boringtun`). Works worldwide with the free official
///   **WireGuard** App Store app — no LocalDevVPN or paid Apple ID required!
/// - `external` uses LocalDevVPN / StosVPN (for users who already have it) and
///   never touches `NETunnelProviderManager`.
/// - `builtIn` uses the nested `TunnelExtension.appex` and requires a paid
///   Apple ID (or another profile that grants the Network Extension entitlement).
enum LoopbackMode: String, CaseIterable, Identifiable, Sendable {
    case wireGuard
    case external
    case builtIn

    var id: String { rawValue }

    var title: String {
        switch self {
        case .wireGuard: return "WireGuard"
        case .external: return "LocalDevVPN"
        case .builtIn: return "Built-in"
        }
    }

    var detail: String {
        switch self {
        case .wireGuard:
            return "Recommended worldwide: install WireGuard from the App Store, export ZeroStore.conf below, and turn it ON. No LocalDevVPN or paid Apple ID needed."
        case .external:
            return "Use LocalDevVPN or StosVPN (if previously downloaded) to route \(LoopbackMode.defaultHost). No Network Extension entitlement required."
        case .builtIn:
            return "Runs TunnelExtension.appex. Requires a paid Apple ID with the Network Extension entitlement."
        }
    }

    var systemImage: String {
        switch self {
        case .wireGuard: return "network.badge.shield.half.filled"
        case .external: return "antenna.radiowaves.left.and.right"
        case .builtIn: return "lock.shield.fill"
        }
    }

    static let defaultHost = "10.7.0.1"

    /// Free Personal Team profiles lose `com.apple.developer.networking.networkextension`,
    /// so default to built-in WireGuard loopback proxy (works worldwide with the free
    /// official WireGuard App Store app) unless a paid profile allows TunnelExtension.
    static func defaultForCurrentBuild() -> LoopbackMode {
        (embeddedProfileAllowsNetworkExtension && isTunnelExtensionBundled)
            ? .builtIn
            : .wireGuard
    }

    static let isTunnelExtensionBundled: Bool = {
        guard let plugins = Bundle.main.builtInPlugInsURL else { return false }
        return FileManager.default.fileExists(
            atPath: plugins.appendingPathComponent("TunnelExtension.appex").path
        )
    }()

    static var availableCases: [LoopbackMode] {
        allCases.filter { $0 != .builtIn || isTunnelExtensionBundled }
    }

    private static var embeddedProfileAllowsNetworkExtension: Bool {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url),
              let xmlStart = data.range(of: Data("<?xml".utf8)),
              let xmlEnd = data.range(of: Data("</plist>".utf8), in: xmlStart.lowerBound..<data.endIndex)
        else {
            return false
        }

        let plistData = Data(data[xmlStart.lowerBound..<xmlEnd.upperBound])
        guard let object = try? PropertyListSerialization.propertyList(
            from: plistData,
            options: [],
            format: nil
        ),
            let plist = object as? [String: Any],
            let entitlements = plist["Entitlements"] as? [String: Any]
        else {
            return false
        }
        return entitlements["com.apple.developer.networking.networkextension"] != nil
    }
}

enum LoopbackStatus: Equatable, Sendable {
    case unknown
    case checking
    case reachable
    case unreachable(String)

    var isReachable: Bool {
        if case .reachable = self { return true }
        return false
    }

    var label: String {
        switch self {
        case .unknown: return "Loopback Unknown"
        case .checking: return "Checking Loopback…"
        case .reachable: return "Loopback Active"
        case .unreachable: return "Loopback Offline"
        }
    }

    var detail: String? {
        if case let .unreachable(message) = self { return message }
        return nil
    }
}

enum LoopbackProbe {
    static let lockdowndPort: UInt16 = 62078

    /// Non-blocking TCP probe against lockdownd. A successful connect means the
    /// selected loopback route actually reaches the device.
    static func tcpReachable(
        host: String,
        port: UInt16 = lockdowndPort,
        timeout: TimeInterval = 2.5
    ) -> Bool {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP

        var resolved: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &resolved) == 0,
              let address = resolved
        else {
            return false
        }
        defer { freeaddrinfo(resolved) }

        let descriptor = socket(
            address.pointee.ai_family,
            address.pointee.ai_socktype,
            address.pointee.ai_protocol
        )
        guard descriptor >= 0 else { return false }
        defer { close(descriptor) }

        let flags = fcntl(descriptor, F_GETFL, 0)
        guard flags >= 0 else { return false }
        _ = fcntl(descriptor, F_SETFL, flags | O_NONBLOCK)

        if connect(descriptor, address.pointee.ai_addr, address.pointee.ai_addrlen) == 0 {
            return true
        }
        guard errno == EINPROGRESS else { return false }

        var descriptorPoll = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
        let milliseconds = Int32(max(0, timeout) * 1000)
        guard poll(&descriptorPoll, 1, milliseconds) > 0 else { return false }

        var socketError: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socketError, &length) == 0 else {
            return false
        }
        return socketError == 0
    }
}
