@preconcurrency import Foundation

/// Discovers the iPhone's live `_remotepairing._tcp` ephemeral port via Bonjour
/// so `ZeroStore` can open a `RemotePairing` + `CDTunnel` + `RSD` session over
/// `10.7.0.1` without touching legacy `lockdownd:62078` (which iOS 17.4–26+
/// resets with `os error 54`).
enum RemotePairingDiscovery {
    static func discoverPort(timeout: TimeInterval = 3.5) async -> UInt16? {
        await withCheckedContinuation { continuation in
            DispatchQueue.main.async {
                let finder = BonjourPortFinder(timeout: timeout) { port in
                    continuation.resume(returning: port)
                }
                finder.start()
            }
        }
    }
}

private final class BonjourPortFinder: NSObject, NetServiceBrowserDelegate, NetServiceDelegate, @unchecked Sendable {
    private let browser = NetServiceBrowser()
    private var resolvingServices: [NetService] = []
    private var timer: Timer?
    private var finished = false
    private let timeout: TimeInterval
    private let completion: (UInt16?) -> Void
    private var selfRetain: BonjourPortFinder?

    init(timeout: TimeInterval, completion: @escaping (UInt16?) -> Void) {
        self.timeout = timeout
        self.completion = completion
        super.init()
        browser.delegate = self
    }

    func start() {
        selfRetain = self
        timer = Timer.scheduledTimer(withTimeInterval: timeout, repeats: false) { [weak self] _ in
            self?.finish(port: nil)
        }
        browser.searchForServices(ofType: "_remotepairing._tcp.", inDomain: "local.")
    }

    private func finish(port: UInt16?) {
        guard !finished else { return }
        finished = true
        timer?.invalidate()
        timer = nil
        browser.stop()
        for service in resolvingServices {
            service.stop()
        }
        resolvingServices.removeAll()
        let cb = completion
        selfRetain = nil
        cb(port)
    }

    func netServiceBrowser(
        _ browser: NetServiceBrowser,
        didFind service: NetService,
        moreComing: Bool
    ) {
        guard !finished else { return }
        service.delegate = self
        resolvingServices.append(service)
        service.resolve(withTimeout: timeout)
    }

    func netServiceBrowser(
        _ browser: NetServiceBrowser,
        didNotSearch errorDict: [String: NSNumber]
    ) {
        finish(port: nil)
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        guard !finished, sender.port > 0, sender.port <= Int(UInt16.max) else { return }
        finish(port: UInt16(sender.port))
    }

    func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
        resolvingServices.removeAll { $0 === sender }
    }
}
