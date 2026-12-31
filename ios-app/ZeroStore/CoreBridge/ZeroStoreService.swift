import Combine
import CryptoKit
import Foundation
import NetworkExtension
import UIKit

@MainActor
final class ZeroStoreService: ObservableObject {
    static let shared = ZeroStoreService()

    static let defaultRemoteConfigURL =
        "https://vyxiro.github.io/ZeroStore/client-config.json"

    private let keychain = KeychainBridge()
    private(set) var engine: ZeroStoreEngine?

    @Published var remoteConfigURL: String {
        didSet {
            UserDefaults.standard.set(remoteConfigURL, forKey: "zerostore.remote_config_url")
            engine?.setRemoteConfigUrl(url: remoteConfigURL.isEmpty ? nil : remoteConfigURL)
        }
    }

    @Published var loopbackIP: String {
        didSet {
            UserDefaults.standard.set(loopbackIP, forKey: "zerostore.loopback_ip")
        }
    }

    @Published private(set) var loopbackMode: LoopbackMode
    @Published private(set) var loopbackStatus: LoopbackStatus = .unknown
    @Published var loopbackHint: String?

    @Published var signerStatusMessage: String?
    @Published var signerErrorMessage: String?

    @Published var activeAppleID: String?
    @Published var savedAccounts: [SavedAccountInfo] = []
    @Published var isAuthenticated = false
    /// When true (default while signed in), Re-Authenticate & Repair Login stay locked
    /// so users never accidentally clear a working session or trigger Apple login lockouts.
    @Published var sessionLocked: Bool {
        didSet {
            UserDefaults.standard.set(sessionLocked, forKey: "zerostore.session_locked")
        }
    }
    @Published var cachedRefreshBundleIDs: Set<String> = []
    @Published var antiLockUntil: Date?
    @Published var requiresTwoFactor = false
    @Published var twoFactorMethod = "trustedDeviceSecondaryAuth"
    @Published var trustedPhoneNumbers: [TrustedPhoneNumber] = []
    @Published var selectedPhoneID: UInt32?
    @Published var developerTeams: [DeveloperTeam] = []
    @Published var selectedTeamID: String?
    @Published var activeAnisetteNode = "win-primary-jkcoxson"
    @Published var anisetteNodes: [AnisetteNodeStatus] = []

    @Published var pairingSummary: PairingSummary?
    @Published var pairingBytes: Data?
    @Published var pairingFileName: String?

    /// The lockdownd half of the pairing material, kept separately from a
    /// RemotePairing (`.rppairing`) record so importing one never clobbers the other.
    @Published private(set) var lockdownPairingBytes: Data?

    /// The RemotePairing (`.rppairing`) record used for CDTunnel + RSD on
    /// iOS 17.4–26+ devices where raw TCP `lockdownd:62078` returns `os error 54`.
    @Published private(set) var remotePairingBytes: Data?

    /// Discovered `_remotepairing._tcp` port when RemotePairing is active.
    private var activeRemotePairingPort: UInt16?

    var hasAnyPairingRecord: Bool {
        lockdownPairingBytes != nil || remotePairingBytes != nil
    }

    var pairingReadyForLockdown: Bool {
        hasAnyPairingRecord
    }

    /// One-line verdict for Setup. `pairingProbe` is filled by the staged check
    /// (auto after import, or via Test Pairing).
    var pairingVerdict: String {
        guard hasAnyPairingRecord else {
            return "No — import a pairing file"
        }
        guard let probe = pairingProbe else { return "Not tested yet" }
        return probe.sessionOk && probe.udidMatches ? "Yes" : "No — pairing rejected"
    }

    /// Last staged check of the pairing record (loopback → lockdownd/RemotePairing →
    /// TLS/RSD session → UDID).
    @Published private(set) var pairingProbe: PairingProbe?
    @Published private(set) var isProbingPairing = false

    var canInstallDirectly: Bool {
        guard isAuthenticated, tunnelConnected, hasAnyPairingRecord else { return false }
        guard let probe = pairingProbe else { return true }
        return probe.sessionOk && probe.udidMatches
    }

    static let lockdownPairingHint =
        "Direct install and 7-day refresh need a pairing file (.mobiledevicepairing or .rppairing). Run ZeroLoader → Bootstrap or import your pairing file in Setup."

    /// Serial of the cached 365-day development certificate (read-only from the
    /// engine), surfaced beside the `.p12` export button so users can verify the
    /// identity they hand to LiveContainer matches the one ZeroStore signs with.
    @Published private(set) var cachedCertSerial: String?
    /// Temporary `.p12` handed to the share sheet; deleted once sharing ends.
    @Published private(set) var p12ShareURL: URL?

    @Published var tunnelConnected = false
    @Published var wireGuardProxyRunning = false
    @Published var wireGuardProxyEndpoint = "127.0.0.1:51820"
    @Published var wireGuardProxyStatus: WireGuardProxyStatus?
    @Published var installedApps: [InstalledAppInfo] = []
    @Published var showingCachedApps = false
    @Published var appIcons: [String: UIImage] = [:]
    @Published var refreshItems: [AppRefreshItem] = []
    @Published var isRefreshingApps = false
    @Published var refreshCompletedSummary: String?
    @Published var isInstallingIPA = false
    @Published var signerCompletedAppName: String?

    @Published var isBusy = false
    @Published var progressPercent: Double = 0
    @Published var progressStage: String = ""
    @Published var statusMessage: String?
    @Published var errorMessage: String?

    private init() {
        self.remoteConfigURL = UserDefaults.standard.string(forKey: "zerostore.remote_config_url")
            ?? Self.defaultRemoteConfigURL
        self.loopbackIP = UserDefaults.standard.string(forKey: "zerostore.loopback_ip")
            ?? LoopbackMode.defaultHost
        if UserDefaults.standard.object(forKey: "zerostore.session_locked") != nil {
            self.sessionLocked = UserDefaults.standard.bool(forKey: "zerostore.session_locked")
        } else {
            self.sessionLocked = true
        }
        self.loopbackMode = {
            let stored = UserDefaults.standard.string(forKey: "zerostore.loopback_mode")
                .flatMap(LoopbackMode.init(rawValue:))
            let resolved = stored ?? LoopbackMode.defaultForCurrentBuild()
            if resolved == .builtIn, !LoopbackMode.isTunnelExtensionBundled {
                return .external
            }
            return resolved
        }()

        do {
            let eng = try ZeroStoreEngine(
                keychain: keychain,
                configUrl: remoteConfigURL.isEmpty ? nil : remoteConfigURL
            )
            self.engine = eng
            self.anisetteNodes = eng.getAnisetteNodeStatuses()
            self.savedAccounts = (try? eng.listSavedAccounts()) ?? []
            if let savedAppleID = try eng.getActiveAppleId() {
                self.activeAppleID = savedAppleID
                self.isAuthenticated = try eng.hasValidCachedSession(appleId: savedAppleID)
            }
            // Pairing-file loading (keychain read + Documents `*.zsbundle` import
            // via Rust FFI) is deferred to `bootstrapOnLaunch()` so `shared`
            // initialization during `App` creation stays cheap and trap-free
            // before the first frame renders.
        } catch {
            self.errorMessage = error.localizedDescription
        }
        loadCachedInstalledApps()
        loadCachedAppIcons()
    }

    private var didLoadPairingState = false

    /// Installed bundle ID of the nested packet-tunnel provider. Derived at
    /// runtime because Free Personal Team signing rewrites bundle IDs
    /// (e.g. `dev.zerostore.app` -> `dev.zerostore.app.<TEAMID>`).
    private var tunnelProviderBundleID: String {
        (Bundle.main.bundleIdentifier ?? "dev.zerostore.app") + ".TunnelExtension"
    }

    // MARK: - Remote Config & Auth

    func bootstrapOnLaunch() async {
        guard let engine else {
            errorMessage = "ZeroStore engine failed to initialize. Reinstall the app."
            return
        }
        if !didLoadPairingState {
            didLoadPairingState = true
            loadPersistedPairingFile()
            scanDocumentsForPairingFiles()
        }
        _ = try? await engine.refreshRemoteConfig()
        refreshCachedArchiveList()
        await ensureSelfArchiveUpToDate(in: refreshCacheDirectory())
        loadCachedAppIcons()
        anisetteNodes = await engine.checkAnisetteNodesHealth()
        if loopbackMode == .wireGuard {
            await startWireGuardProxyIfNeeded()
        }
        if (loopbackMode == .external || loopbackMode == .wireGuard) && hasAnyPairingRecord {
            // Avoid a bare TCP connect+close right before probePairing;
            // loadLibraryIfNeeded will probe lockdownd/RemotePairing and sync loopbackStatus.
            await loadLibraryIfNeeded()
        } else {
            await refreshTunnelStatus()
            await loadLibraryIfNeeded()
        }
    }

    /// Installed bundle ID of this very app (rewritten by the signer to
    /// `dev.zerostore.app.<TEAMID>` on free accounts).
    var selfBundleID: String {
        Bundle.main.bundleIdentifier ?? "dev.zerostore.app"
    }

    /// Builds a My Apps entry for ZeroStore itself from its own embedded
    /// provisioning profile, so a USB-installed ZeroStore shows up alongside
    /// the apps installed through it (like SideStore does).
    private func selfInstalledEntry() -> InstalledAppInfo? {
        guard let profileURL = Bundle.main.url(
            forResource: "embedded",
            withExtension: "mobileprovision"
        ), let profileData = try? Data(contentsOf: profileURL) else {
            return nil
        }

        var profileUUID: String?
        var expiresAt: Date?
        if let xmlStart = profileData.range(of: Data("<?xml".utf8)),
           let xmlEnd = profileData.range(
               of: Data("</plist>".utf8),
               in: xmlStart.lowerBound..<profileData.endIndex
           ) {
            let plistData = Data(profileData[xmlStart.lowerBound..<xmlEnd.upperBound])
            if let plist = try? PropertyListSerialization.propertyList(
                from: plistData,
                options: [],
                format: nil
            ) as? [String: Any] {
                profileUUID = plist["UUID"] as? String
                expiresAt = plist["ExpirationDate"] as? Date
            }
        }

        let version = Bundle.main.object(
            forInfoDictionaryKey: "CFBundleShortVersionString"
        ) as? String ?? "1.0"
        let days = expiresAt.map {
            max(0, Int(ceil($0.timeIntervalSinceNow / 86_400)))
        }

        return InstalledAppInfo(
            bundleId: selfBundleID,
            name: "ZeroStore",
            version: version,
            profileUuid: profileUUID,
            expiresAtEpoch: expiresAt.map { Int64($0.timeIntervalSince1970) },
            daysRemaining: days.map { Int64($0) },
            isSideloaded: true
        )
    }

    /// Merges the self entry into the installed list when the device query
    /// does not already include it.
    private func mergeSelfEntryIfNeeded() {
        guard let selfEntry = selfInstalledEntry() else { return }
        if !installedApps.contains(where: { $0.bundleId == selfEntry.bundleId }) {
            installedApps.append(selfEntry)
        }
    }

    /// Quietly populates My Apps after launch or a tab switch. Does nothing when
    /// there is no pairing file or the loopback route is offline, so it never
    /// replaces the UI with a red error on first launch.
    private var lastLibraryLoad: Date?

    func loadLibraryIfNeeded(force: Bool = false) async {
        guard engine != nil, hasAnyPairingRecord else { return }
        if !force, let last = lastLibraryLoad, Date().timeIntervalSince(last) < 30 {
            return
        }
        if loopbackMode == .external || loopbackMode == .wireGuard {
            if loopbackMode == .wireGuard {
                await startWireGuardProxyIfNeeded()
            }
            guard let probe = await runPairingProbe(showReceipt: false),
                  probe.transportOk,
                  probe.sessionOk,
                  probe.udidMatches,
                  let engine,
                  let conn = await activeDeviceConnection()
            else {
                return
            }
            lastLibraryLoad = Date()
            do {
                let list = try await engine.listInstalledApps(
                    pairingBytes: conn.bytes,
                    loopbackIp: conn.endpoint
                )
                installedApps = list
                showingCachedApps = false
                mergeSelfEntryIfNeeded()
                pruneOrphanedRefreshArchives(installedBundleIDs: Set(list.map(\.bundleId)))
                persistInstalledAppsCache()
                refreshCachedAppIconsFromArchives()
            } catch {
                if force || installedApps.count <= 1 {
                    errorMessage = "Could not load installed apps: \(error.localizedDescription)"
                }
            }
            return
        }
        if !tunnelConnected {
            await refreshTunnelStatus(forceProbe: true)
        }
        guard tunnelConnected, let engine else { return }
        if let probe = await runPairingProbe(showReceipt: false),
           !(probe.sessionOk && probe.udidMatches)
        {
            return
        }
        guard let conn = await activeDeviceConnection() else { return }
        lastLibraryLoad = Date()
        do {
            let list = try await engine.listInstalledApps(
                pairingBytes: conn.bytes,
                loopbackIp: conn.endpoint
            )
            installedApps = list
            showingCachedApps = false
            mergeSelfEntryIfNeeded()
            pruneOrphanedRefreshArchives(installedBundleIDs: Set(list.map(\.bundleId)))
            persistInstalledAppsCache()
            refreshCachedAppIconsFromArchives()
        } catch {
            if force || installedApps.count <= 1 {
                errorMessage = "Could not load installed apps: \(error.localizedDescription)"
            }
        }
    }

    func signIn(appleID: String, password: String, savePassword: Bool = true) async {
        guard let engine else {
            errorMessage = "ZeroStore engine failed to initialize. Reinstall the app."
            return
        }
        let cleanedAppleID = appleID.trimmingCharacters(in: .whitespacesAndNewlines)
        isBusy = true
        errorMessage = nil
        statusMessage = "Connecting via Anisette cluster..."
        defer { isBusy = false }

        do {
            let result = try await engine.signIn(appleId: cleanedAppleID, password: password)
            if savePassword {
                try? engine.saveAccountPassword(appleId: cleanedAppleID, password: password)
            } else {
                try? engine.clearAccountPassword(appleId: cleanedAppleID)
            }
            activeAppleID = result.appleId
            activeAnisetteNode = result.activeAnisetteNode
            anisetteNodes = engine.getAnisetteNodeStatuses()
            refreshSavedAccounts()

            switch result.status {
            case .authenticated:
                isAuthenticated = true
                sessionLocked = true
                requiresTwoFactor = false
                trustedPhoneNumbers = []
                statusMessage = "Signed in via \(result.activeAnisetteNode)"
                errorMessage = nil
                refreshCertSerial()
                await refreshDeveloperTeams()
            case .twoFactorRequired:
                isAuthenticated = false
                requiresTwoFactor = true
                twoFactorMethod = result.twoFactorMethod ?? "trustedDeviceSecondaryAuth"
                trustedPhoneNumbers = result.trustedPhoneNumbers
                selectedPhoneID = result.trustedPhoneNumbers.first?.id
                statusMessage = "Enter 6-digit Apple 2FA verification code"
            }
        } catch {
            statusMessage = nil
            let msg = error.localizedDescription
            updateAntiLockFromErrorMessage(msg)
            errorMessage = msg
        }
    }

    private func updateAntiLockFromErrorMessage(_ message: String) {
        // Parse "(<N>s)" emitted by the Rust Anti-Lock Shield so the Sign In button stays disabled.
        guard let regex = try? NSRegularExpression(pattern: "\\((\\d+)s\\)"),
              let match = regex.firstMatch(
                  in: message,
                  range: NSRange(message.startIndex..., in: message)
              ),
              let range = Range(match.range(at: 1), in: message),
              let secs = TimeInterval(message[range]),
              secs > 0
        else { return }
        antiLockUntil = Date().addingTimeInterval(secs)
    }

    var antiLockRemainingSeconds: Int {
        guard let until = antiLockUntil else { return 0 }
        return max(0, Int(ceil(until.timeIntervalSinceNow)))
    }

    func refreshSavedAccounts() {
        guard let engine else { return }
        savedAccounts = (try? engine.listSavedAccounts()) ?? []
    }

    func savedPassword(for appleID: String) -> String? {
        try? engine?.getAccountPassword(appleId: appleID)
    }

    func switchAccount(appleID: String) async {
        guard let engine else { return }
        do {
            let info = try engine.switchAccount(appleId: appleID)
            activeAppleID = info.appleId
            isAuthenticated = info.hasValidSession
            sessionLocked = info.hasValidSession
            selectedTeamID = info.selectedTeamId
            developerTeams = []
            refreshCertSerial()
            refreshSavedAccounts()
            if info.hasValidSession {
                statusMessage = "Switched to \(info.appleId)"
                errorMessage = nil
                await refreshDeveloperTeams()
            } else {
                statusMessage = "Switched to \(info.appleId) — sign in to refresh tokens"
                errorMessage = nil
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func removeSavedAccount(appleID: String) {
        guard let engine else { return }
        do {
            try engine.removeSavedAccount(appleId: appleID)
            refreshSavedAccounts()
            if let active = try? engine.getActiveAppleId() {
                activeAppleID = active
                isAuthenticated = (try? engine.hasValidCachedSession(appleId: active)) ?? false
                sessionLocked = isAuthenticated
            } else {
                activeAppleID = nil
                isAuthenticated = false
                sessionLocked = false
                developerTeams = []
                selectedTeamID = nil
            }
            refreshCertSerial()
            statusMessage = "Removed \(appleID)"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func submitTwoFactor(code: String, isSMS: Bool, phoneID: UInt32? = nil) async {
        guard let engine else {
            errorMessage = "ZeroStore engine failed to initialize. Reinstall the app."
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let result = try await engine.submitTwoFactorCodeForPhone(
                code: code,
                isSms: isSMS,
                phoneId: phoneID ?? selectedPhoneID
            )
            activeAppleID = result.appleId
            isAuthenticated = result.status == .authenticated
            if isAuthenticated { sessionLocked = true }
            requiresTwoFactor = false
            trustedPhoneNumbers = []
            refreshSavedAccounts()
            statusMessage = "2FA verified via \(result.activeAnisetteNode)"
            errorMessage = nil
            refreshCertSerial()
            await refreshDeveloperTeams()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func requestSMSCode(phoneID: UInt32? = nil) async {
        guard let engine else { return }
        errorMessage = nil
        do {
            try await engine.requestSmsTwoFactorForPhone(phoneId: phoneID ?? selectedPhoneID)
            statusMessage = "SMS verification code requested"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func handlePortalAuthErrorIfNeeded(_ error: Error) {
        if case let ZeroStoreError.Portal(code, _) = error,
           code == 1100 || code == -1100 || code == -401
        {
            isAuthenticated = false
            sessionLocked = false
            developerTeams = []
            refreshSavedAccounts()
            statusMessage = nil
        }
    }

    func refreshDeveloperTeams() async {
        guard let engine, let appleID = activeAppleID else { return }
        do {
            let teams = try await engine.listTeams(appleId: appleID)
            developerTeams = teams
            if let current = teams.first(where: { $0.teamId == selectedTeamID })?.teamId {
                selectedTeamID = current
            } else if let serverSelected = teams.first(where: { $0.selected })?.teamId {
                selectedTeamID = serverSelected
            } else {
                selectedTeamID = teams.first?.teamId
            }
        } catch {
            handlePortalAuthErrorIfNeeded(error)
            errorMessage = error.localizedDescription
        }
    }

    /// Honour the team the user picked in Account, falling back to the first
    /// team only when nothing is selected or the pick vanished.
    private func resolveTeam(from teams: [DeveloperTeam]) -> DeveloperTeam? {
        if let selectedTeamID, let match = teams.first(where: { $0.teamId == selectedTeamID }) {
            return match
        }
        if let serverSelected = teams.first(where: { $0.selected }) {
            return serverSelected
        }
        return teams.first
    }

    func selectDeveloperTeam(teamID: String) async {
        guard let engine, let appleID = activeAppleID else { return }
        do {
            try engine.selectTeam(appleId: appleID, teamId: teamID)
            selectedTeamID = teamID
            await refreshDeveloperTeams()
            statusMessage = "Selected team \(teamID)"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// One-tap session recovery: purges stale GS auth tokens while keeping `adi.pb` and 365-day certs.
    func repairLoginSession() {
        guard let engine, let appleID = activeAppleID else {
            errorMessage = "No active Apple ID session to repair"
            return
        }
        do {
            let adiPreserved = try engine.repairSession(appleId: appleID)
            isAuthenticated = false
            sessionLocked = false
            requiresTwoFactor = false
            anisetteNodes = engine.getAnisetteNodeStatuses()
            statusMessage = adiPreserved
                ? "Session repaired (adi.pb & 365-day cert preserved). Please sign in."
                : "Stale tokens cleared. Please sign in."
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    // MARK: - Signing Certificate (.p12) Export

    /// Adopts an existing development certificate + private key from a `.p12`
    /// (e.g. AltStore/SideStore's `<TEAMID>_certificate.p12`). Clears
    /// `CertOwnedElsewhere` without revoking anything: once the cached serial
    /// matches Apple's live certificate, refresh reuses it.
    @discardableResult
    func importSigningCertificate(from url: URL, password: String) async -> ImportedP12Summary? {
        guard let engine, let appleID = activeAppleID else {
            signerErrorMessage = "Sign in with your Apple ID in Account first."
            return nil
        }
        do {
            let accessed = url.startAccessingSecurityScopedResource()
            let data: Data
            do {
                data = try Data(contentsOf: url)
            } catch {
                if accessed { url.stopAccessingSecurityScopedResource() }
                throw error
            }
            if accessed { url.stopAccessingSecurityScopedResource() }

            let summary = try engine.importSigningP12(
                appleId: appleID,
                p12Bytes: data,
                password: password,
                teamId: nil
            )
            refreshCertSerial()
            statusMessage = "Imported signing cert \(summary.serial) (team \(summary.teamId))"
            signerStatusMessage = statusMessage
            signerErrorMessage = nil
            return summary
        } catch {
            signerErrorMessage = error.localizedDescription
            return nil
        }
    }

    func refreshCertSerial() {
        guard let engine, let appleID = activeAppleID else {
            cachedCertSerial = nil
            return
        }
        cachedCertSerial = (try? engine.cachedCertSerial(appleId: appleID)) ?? nil
    }

    /// Exports the cached development certificate + private key as a
    /// password-protected `.p12` (LiveContainer JIT-less compatible). Never
    /// requests a new CSR or rotates anything. The temp file is removed as soon
    /// as the share sheet completes — see `cleanupExportedP12`.
    @discardableResult
    func exportSigningCertificate(password: String) async -> URL? {
        guard let engine, let appleID = activeAppleID else {
            signerErrorMessage = "Sign in with your Apple ID in Account first."
            return nil
        }
        do {
            let data = try engine.exportActiveP12(appleId: appleID, password: password)
            let serial = (cachedCertSerial ?? "cert")
                .replacingOccurrences(of: "[^A-Za-z0-9]", with: "", options: .regularExpression)
            let url = FileManager.default.temporaryDirectory
                .appendingPathComponent("ZeroStore-\(serial).p12", isDirectory: false)
            try data.write(to: url, options: .atomic)
            p12ShareURL = url
            signerErrorMessage = nil
            signerStatusMessage = "Exported signing certificate \(cachedCertSerial ?? "")"
            return url
        } catch {
            signerErrorMessage = error.localizedDescription
            return nil
        }
    }

    /// Removes the temporary `.p12` once the share sheet finishes so no key
    /// material lingers on disk.
    func cleanupExportedP12(_ url: URL) {
        try? FileManager.default.removeItem(at: url)
        if p12ShareURL == url { p12ShareURL = nil }
    }

    // MARK: - Pairing Files (iLoader / Impactor / Sideloadly / iOS 27+ Wireless)

    func scanDocumentsForPairingFiles() {
        guard let engine,
              let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        else {
            return
        }
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: docs,
            includingPropertiesForKeys: nil
        ) else { return }

        for url in entries where url.pathExtension.lowercased() == "zsbundle" {
            if let data = try? Data(contentsOf: url) {
                let digest = sha256Hex(data)
                if importedBundleHashes.contains(digest) {
                    continue
                }
                if let summary = try? engine.importSessionBundle(bundleBytes: data) {
                    markBundleHashImported(digest)
                    applyImportedSessionSummary(summary)
                }
            }
        }

        let candidates = entries.filter { url in
            let ext = url.pathExtension.lowercased()
            return ext == "mobiledevicepairing" || ext == "rppairing" || ext == "plist"
        }
        // Import both formats independently so RemotePairing can back up lockdownd on iOS 17.4–26+.
        let ordered = candidates.sorted { lhs, rhs in
            let lhsIsRemote = lhs.pathExtension.lowercased() == "rppairing"
            let rhsIsRemote = rhs.pathExtension.lowercased() == "rppairing"
            return !lhsIsRemote && rhsIsRemote
        }

        for url in ordered {
            _ = try? importPairingFile(url: url, triggerProbe: false)
        }
    }

    func importPairingFile(url: URL, triggerProbe: Bool = true) throws {
        guard let engine else { return }
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }

        let data = try Data(contentsOf: url)
        let summary = try engine.inspectPairingFile(pairingBytes: data)

        try keychain.setBytes(key: "zerostore.pairing_file", value: data)
        UserDefaults.standard.set(url.lastPathComponent, forKey: "zerostore.pairing_filename")
        if summary.format == .mobileDevicePairing {
            lockdownPairingBytes = data
            try? keychain.setBytes(key: "zerostore.pairing_file.mobile", value: data)
        } else {
            remotePairingBytes = data
            activeRemotePairingPort = nil
            try? keychain.setBytes(key: "zerostore.pairing_file.remote", value: data)
        }

        pairingBytes = data
        pairingSummary = summary
        pairingFileName = url.lastPathComponent
        statusMessage = summary.format == .remotePairing
            ? "Imported \(url.lastPathComponent) (RemotePairing + RSD ready)"
            : "Imported \(url.lastPathComponent)"
        errorMessage = nil
        if triggerProbe {
            Task { await self.probeAfterImport() }
        }
    }

    /// Installs an IPA via the active connection; if legacy `lockdownd` AFC drops
    /// with a TLS/EOF/reset error and a `.rppairing` record is imported, retries
    /// automatically over RemotePairing + CDTunnel + RSD (`com.apple.afc.shim.remote`)
    /// and remembers the working RSD port for future installs/refreshes.
    private func installIPAWithRSDFallback(
        engine: ZeroStoreEngine,
        conn: (bytes: Data, endpoint: String),
        ipaPath: String,
        callback: InstallProgressCallback?
    ) async throws {
        do {
            try await engine.installIpa(
                pairingBytes: conn.bytes,
                loopbackIp: conn.endpoint,
                ipaPath: ipaPath,
                callback: callback
            )
            return
        } catch {
            guard let rp = remotePairingBytes, conn.bytes != rp else {
                throw error
            }
            let primaryMsg = error.localizedDescription
            let lower = primaryMsg.lowercased()
            let shouldFallbackToRSD =
                lower.contains("unexpected_eof")
                || lower.contains("close_notify")
                || lower.contains("unexpected eof")
                || lower.contains("os error 54")
                || lower.contains("connection reset")
                || lower.contains("broken pipe")
                || lower.contains("service tls handshake")
            guard shouldFallbackToRSD else {
                throw error
            }

            progressStage = "Retrying over RemotePairing + RSD…"
            guard let port = await RemotePairingDiscovery.discoverPort() else {
                throw ZeroStoreError.DeviceInstall(
                    message: "\(primaryMsg) | RSD fallback unavailable: _remotepairing._tcp service not found (keep Wi-Fi on with VPN connected)."
                )
            }
            do {
                try await engine.installIpa(
                    pairingBytes: rp,
                    loopbackIp: "\(loopbackIP):\(port)",
                    ipaPath: ipaPath,
                    callback: callback
                )
                activeRemotePairingPort = port
            } catch {
                throw ZeroStoreError.DeviceInstall(
                    message: "\(primaryMsg) | RSD fallback failed (\(loopbackIP):\(port)): \(error.localizedDescription)"
                )
            }
        }
    }

    private func activeDeviceConnection() async -> (bytes: Data, endpoint: String)? {
        if let port = activeRemotePairingPort, let rp = remotePairingBytes {
            return (rp, "\(loopbackIP):\(port)")
        }
        if let mdp = lockdownPairingBytes {
            return (mdp, loopbackIP)
        }
        if let rp = remotePairingBytes,
           let port = await RemotePairingDiscovery.discoverPort()
        {
            activeRemotePairingPort = port
            return (rp, "\(loopbackIP):\(port)")
        }
        return nil
    }

    /// Stage-by-stage check of the pairing record. Tries RemotePairing + RSD
    /// automatically when `.rppairing` is present and legacy `lockdownd:62078`
    /// resets (`os error 54`) on iOS 17.4–26+.
    @discardableResult
    func runPairingProbe(showReceipt: Bool = true) async -> PairingProbe? {
        guard let engine, hasAnyPairingRecord else {
            pairingProbe = nil
            if showReceipt { errorMessage = Self.lockdownPairingHint }
            return nil
        }
        isProbingPairing = true
        defer { isProbingPairing = false }

        var chosenProbe: PairingProbe?

        if let mdp = lockdownPairingBytes {
            let lockdownProbe = await engine.probePairing(pairingBytes: mdp, loopbackIp: loopbackIP)
            chosenProbe = lockdownProbe
            if lockdownProbe.sessionOk && lockdownProbe.udidMatches {
                activeRemotePairingPort = nil
            }
        }

        // If lockdownd was unavailable or failed (e.g. os error 54 on iOS 26.7.1)
        // and we have a RemotePairing record, try CDTunnel + RSD automatically.
        let lockdownVerified = (chosenProbe?.sessionOk == true && chosenProbe?.udidMatches == true)
        if !lockdownVerified, let rp = remotePairingBytes {
            if let port = await RemotePairingDiscovery.discoverPort() {
                let rpProbe = await engine.probePairing(
                    pairingBytes: rp,
                    loopbackIp: "\(loopbackIP):\(port)"
                )
                if rpProbe.sessionOk && rpProbe.udidMatches {
                    activeRemotePairingPort = port
                    chosenProbe = rpProbe
                } else if chosenProbe == nil {
                    chosenProbe = rpProbe
                }
            } else if chosenProbe == nil {
                chosenProbe = await engine.probePairing(pairingBytes: rp, loopbackIp: loopbackIP)
            }
        }

        guard let probe = chosenProbe else { return nil }
        pairingProbe = probe
        if loopbackMode == .external {
            tunnelConnected = probe.transportOk
            if probe.transportOk {
                loopbackStatus = .reachable
                loopbackHint = nil
            } else {
                loopbackStatus = .unreachable(
                    "No response from \(loopbackIP):\(LoopbackProbe.lockdowndPort)"
                )
                loopbackHint = "Turn on LocalDevVPN (or StosVPN) so it routes \(loopbackIP), then tap Check Connection."
            }
        }
        let verified = probe.sessionOk && probe.udidMatches
        if verified {
            if showReceipt {
                statusMessage = probe.message
                errorMessage = nil
            }
        } else if showReceipt {
            errorMessage = probe.message
        }
        return probe
    }

    /// Probes lockdownd directly in external mode (no bare TCP connect+close
    /// before `probePairing` that could disrupt LocalDevVPN's relay socket).
    private func probeAfterImport(showReceipt: Bool = true) async {
        if loopbackMode == .builtIn {
            if !tunnelConnected {
                await refreshTunnelStatus(forceProbe: true)
            }
            guard tunnelConnected else { return }
        }
        await runPairingProbe(showReceipt: showReceipt)
    }

    /// Probes once when Setup appears so the readiness row isn't stuck on
    /// "Not tested yet". Re-probing is explicit (Test Pairing) to avoid hitting
    /// the device on every tab switch.
    func probePairingIfUntested() async {
        guard hasAnyPairingRecord, pairingProbe == nil, !isProbingPairing else {
            return
        }
        await probeAfterImport(showReceipt: false)
    }

    func pairWirelesslyIOS27(pin: String, hostIP: String = "127.0.0.1", port: UInt16 = 49152) async {
        guard let engine else { return }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let rpBytes = try await engine.pairWirelessPin(
                hostIp: hostIP,
                port: port,
                sendingHost: UIDevice.current.name,
                sixDigitPin: pin
            )
            let summary = try engine.inspectPairingFile(pairingBytes: rpBytes)
            try keychain.setBytes(key: "zerostore.pairing_file", value: rpBytes)
            try? keychain.setBytes(key: "zerostore.pairing_file.remote", value: rpBytes)
            UserDefaults.standard.set("ios27-wireless.rppairing", forKey: "zerostore.pairing_filename")

            remotePairingBytes = rpBytes
            activeRemotePairingPort = port
            pairingBytes = rpBytes
            pairingSummary = summary
            pairingFileName = "ios27-wireless.rppairing"
            statusMessage = "Wireless pairing complete! RemotePairing + RSD ready."
            Task { await self.probeAfterImport() }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func loadPersistedPairingFile() {
        guard let engine else { return }

        if let mobile = try? keychain.getBytes(key: "zerostore.pairing_file.mobile"),
           (try? engine.inspectPairingFile(pairingBytes: mobile))?.format == .mobileDevicePairing
        {
            lockdownPairingBytes = mobile
        }
        if let remote = try? keychain.getBytes(key: "zerostore.pairing_file.remote"),
           (try? engine.inspectPairingFile(pairingBytes: remote))?.format == .remotePairing
        {
            remotePairingBytes = remote
        }

        guard let data = try? keychain.getBytes(key: "zerostore.pairing_file"),
              let summary = try? engine.inspectPairingFile(pairingBytes: data)
        else { return }
        self.pairingBytes = data
        self.pairingSummary = summary
        self.pairingFileName = UserDefaults.standard.string(forKey: "zerostore.pairing_filename")
            ?? "pairing.mobiledevicepairing"

        if summary.format == .mobileDevicePairing, lockdownPairingBytes == nil {
            lockdownPairingBytes = data
            try? keychain.setBytes(key: "zerostore.pairing_file.mobile", value: data)
        } else if summary.format == .remotePairing, remotePairingBytes == nil {
            remotePairingBytes = data
            try? keychain.setBytes(key: "zerostore.pairing_file.remote", value: data)
        }
    }

    // MARK: - Loopback VPN Tunnel

    func setLoopbackMode(_ mode: LoopbackMode) async {
        guard mode != loopbackMode else { return }
        if loopbackMode == .wireGuard && mode != .wireGuard {
            stopWireGuardProxy()
        }
        loopbackMode = mode
        UserDefaults.standard.set(mode.rawValue, forKey: "zerostore.loopback_mode")
        loopbackHint = nil
        if mode == .wireGuard {
            await startWireGuardProxyIfNeeded()
        }
        await refreshTunnelStatus(forceProbe: true)
    }

    func startWireGuardProxyIfNeeded() async {
        guard let engine else { return }
        if engine.isWireguardProxyRunning() {
            wireGuardProxyRunning = true
            refreshWireGuardStatus()
            return
        }
        do {
            let endpoint = try await engine.startWireguardProxy()
            wireGuardProxyEndpoint = endpoint
            wireGuardProxyRunning = true
            refreshWireGuardStatus()
        } catch {
            wireGuardProxyRunning = false
            wireGuardProxyStatus = nil
            loopbackHint = "WireGuard loopback proxy failed to start: \(error.localizedDescription)"
        }
    }

    func refreshWireGuardStatus() {
        guard let engine else {
            wireGuardProxyStatus = nil
            return
        }
        let status = engine.getWireguardProxyStatus()
        wireGuardProxyRunning = status.running
        wireGuardProxyStatus = status
    }

    var wireGuardStatusSummary: String {
        guard let s = wireGuardProxyStatus else {
            return wireGuardProxyRunning ? "Waiting for WireGuard handshake…" : "Proxy stopped"
        }
        if !s.running {
            return s.lastError.map { "Stopped: \($0)" } ?? "Proxy stopped"
        }
        if s.handshakes == 0 && s.rxPackets == 0 {
            return "Listening — waiting for WireGuard handshake…"
        }
        var line = "Handshakes: \(s.handshakes) · RX \(s.rxPackets) / TX \(s.txPackets) · Flows \(s.activeFlows)"
        if let err = s.lastError {
            line += " · \(err)"
        }
        return line
    }

    func stopWireGuardProxy() {
        engine?.stopWireguardProxy()
        wireGuardProxyRunning = false
        wireGuardProxyStatus = nil
    }

    func exportWireGuardConfig() -> URL? {
        guard let engine else {
            errorMessage = "ZeroStore engine failed to initialize. Reinstall the app."
            return nil
        }
        do {
            let text = try engine.getOrCreateWireguardConfig()
            let url = FileManager.default.temporaryDirectory
                .appendingPathComponent("ZeroStore.conf")
            try text.write(to: url, atomically: true, encoding: .utf8)
            statusMessage = "Exported ZeroStore.conf — import it into the WireGuard app and turn it ON."
            return url
        } catch {
            errorMessage = "Could not export WireGuard config: \(error.localizedDescription)"
            return nil
        }
    }

    func cleanupWireGuardConfig(_ url: URL) {
        try? FileManager.default.removeItem(at: url)
    }

    /// Probes the active loopback route (WireGuard EMProxy, LocalDevVPN/StosVPN, or built-in tunnel).
    func refreshTunnelStatus(forceProbe: Bool = false) async {
        switch loopbackMode {
        case .wireGuard:
            await startWireGuardProxyIfNeeded()
            refreshWireGuardStatus()
            guard loopbackStatus != .checking else { return }
            if engine != nil, hasAnyPairingRecord {
                loopbackStatus = .checking
                _ = await runPairingProbe(showReceipt: false)
                refreshWireGuardStatus()
                return
            }
            loopbackStatus = .checking
            let reachable = await Self.probeLoopback(host: loopbackIP)
            tunnelConnected = reachable
            if reachable {
                loopbackStatus = .reachable
                loopbackHint = nil
            } else {
                loopbackStatus = .unreachable(
                    "No response from \(loopbackIP):\(LoopbackProbe.lockdowndPort)"
                )
                loopbackHint = "Export ZeroStore.conf below, import it into the free WireGuard app, turn the tunnel ON, then tap Check Connection."
            }
        case .external:
            guard loopbackStatus != .checking else { return }
            if engine != nil, hasAnyPairingRecord {
                loopbackStatus = .checking
                _ = await runPairingProbe(showReceipt: false)
                return
            }
            loopbackStatus = .checking
            let reachable = await Self.probeLoopback(host: loopbackIP)
            tunnelConnected = reachable
            if reachable {
                loopbackStatus = .reachable
                loopbackHint = nil
            } else {
                loopbackStatus = .unreachable(
                    "No response from \(loopbackIP):\(LoopbackProbe.lockdowndPort)"
                )
                loopbackHint = "Turn on LocalDevVPN (or StosVPN) so it routes \(loopbackIP), then tap Check Connection."
            }
        case .builtIn:
            let managers = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
            let active = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                    == tunnelProviderBundleID
            })
            let connected = active?.connection.status == .connected
            tunnelConnected = connected
            if connected {
                loopbackStatus = .reachable
                loopbackHint = nil
            } else {
                loopbackStatus = .unreachable("Built-in tunnel is not connected")
                loopbackHint = "Connect the built-in tunnel below. Free Apple IDs must use External VPN."
            }
        }
    }

    /// Starts/stops the built-in tunnel. In external mode this falls back to a
    /// connectivity check so the Setup button stays useful.
    func toggleLoopbackTunnel() async {
        guard loopbackMode == .builtIn else {
            await refreshTunnelStatus(forceProbe: true)
            return
        }
        loopbackHint = nil
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            let manager = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                    == tunnelProviderBundleID
            }) ?? NETunnelProviderManager()

            if manager.protocolConfiguration == nil {
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = tunnelProviderBundleID
                proto.serverAddress = "127.0.0.1"
                manager.protocolConfiguration = proto
                manager.localizedDescription = "ZeroStore Loopback (10.7.0.1)"
                manager.isEnabled = true
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            }

            if manager.connection.status == .connected {
                manager.connection.stopVPNTunnel()
                tunnelConnected = false
                loopbackStatus = .unreachable("Built-in tunnel is not connected")
            } else {
                try manager.connection.startVPNTunnel()
                tunnelConnected = true
                loopbackStatus = .reachable
            }
        } catch {
            tunnelConnected = false
            loopbackStatus = .unreachable(error.localizedDescription)
            loopbackHint = "This build can't start the built-in tunnel because free Apple IDs lack the Network Extension entitlement. Switch Loopback Mode to External VPN and enable LocalDevVPN."
        }
    }

    private nonisolated static func probeLoopback(host: String) async -> Bool {
        await Task.detached(priority: .utility) {
            LoopbackProbe.tcpReachable(host: host)
        }.value
    }

    // MARK: - Library, Signing & 7-Day Refresh

    /// Signs with per-extension provisioning profiles when the IPA contains
    /// nested `.appex`/Watch bundles (e.g. `LiveContainer`'s `LiveProcess.appex`
    /// or ZeroStore's own `TunnelExtension.appex`), so each nested bundle gets
    /// its own `embedded.mobileprovision` and entitlement scope. Falls back to
    /// plain `signIpa` when there are none.
    private func signWithExtensionProfiles(
        config: SignConfig,
        appleID: String,
        teamID: String,
        udid: String,
        deviceName: String,
        targetBundleID: String
    ) async throws -> IpaMetadata {
        guard let engine else {
            throw ZeroStoreError.Keychain(message: "ZeroStoreEngine unavailable")
        }
        let extensions = (try? engine.inspectIpaExtensions(
            ipaPath: config.inputIpaPath,
            targetRootBundleId: targetBundleID
        )) ?? []
        guard !extensions.isEmpty else {
            return try await Task.detached(priority: .userInitiated) {
                try engine.signIpa(config: config)
            }.value
        }
        let targets = extensions.map {
            ExtensionTarget(bundleId: $0.bundleId, appName: $0.displayName)
        }
        let profiles = try await engine.prepareExtensionProfiles(
            appleId: appleID,
            teamId: teamID,
            udid: udid,
            deviceName: deviceName,
            extensions: targets
        )
        return try await Task.detached(priority: .userInitiated) {
            try engine.signIpaWithExtensions(config: config, extensionProfiles: profiles)
        }.value
    }

    func refreshInstalledAppsList() async {
        guard let engine, hasAnyPairingRecord else {
            errorMessage = Self.lockdownPairingHint
            return
        }
        if let probe = await runPairingProbe(showReceipt: false),
           !(probe.sessionOk && probe.udidMatches)
        {
            errorMessage = probe.message
            return
        }
        guard let conn = await activeDeviceConnection() else {
            errorMessage = "Could not discover _remotepairing._tcp service port."
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let liveList = try await engine.listInstalledApps(
                pairingBytes: conn.bytes,
                loopbackIp: conn.endpoint
            )
            installedApps = liveList
            showingCachedApps = false
            mergeSelfEntryIfNeeded()
            pruneOrphanedRefreshArchives(installedBundleIDs: Set(liveList.map(\.bundleId)))
            persistInstalledAppsCache()
            refreshCachedAppIconsFromArchives()
            lastLibraryLoad = Date()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func signAndInstallIPA(
        ipaURL: URL,
        customBundleID: String?,
        customDisplayName: String?,
        tweakURLs: [URL]
    ) async {
        // Re-entrancy guard: a second tap while busy must not silently
        // no-op — surface why nothing is happening.
        guard !isInstallingIPA else {
            signerErrorMessage = "Install already in progress — please wait."
            return
        }
        signerStatusMessage = nil
        signerErrorMessage = nil
        signerCompletedAppName = nil
        guard let engine, let appleID = activeAppleID else {
            signerErrorMessage = "Sign in with your Apple ID in Account first."
            return
        }
        guard hasAnyPairingRecord else {
            signerErrorMessage = Self.lockdownPairingHint
            return
        }
        if loopbackMode == .wireGuard {
            await startWireGuardProxyIfNeeded()
        }
        if loopbackMode == .builtIn {
            if !tunnelConnected {
                await refreshTunnelStatus(forceProbe: true)
            }
            guard tunnelConnected else {
                signerErrorMessage = loopbackHint ?? "Loopback is offline. Turn on WireGuard / LocalDevVPN and retry."
                return
            }
        }
        // Show progress IMMEDIATELY (before the probe). Previously the probe
        // ran first and a failure/timeout returned silently with no spinner
        // and no error, so tapping Install looked like "nothing happening".
        isBusy = true
        isInstallingIPA = true
        errorMessage = nil
        progressPercent = 0.03
        progressStage = "Checking pairing…"
        defer {
            isBusy = false
            isInstallingIPA = false
        }
        do {
            if let probe = await runPairingProbe(showReceipt: false),
               !(probe.sessionOk && probe.udidMatches)
            {
                errorMessage = probe.message
                signerErrorMessage = probe.message
                progressStage = "Pairing check failed"
                return
            }
            guard let conn = await activeDeviceConnection() else {
                signerErrorMessage = "No usable pairing route — import a .mobiledevicepairing (USB) or valid .rppairing in Setup, then retry."
                progressStage = "No device route"
                return
            }
            progressPercent = 0.06
            progressStage = "Inspecting IPA..."
            let localIPA = try stageFileInSandbox(ipaURL)
            let stagedTweaks = try tweakURLs.map { try stageFileInSandbox($0) }

            let meta = try engine.inspectIpa(ipaPath: localIPA.path)
            var targetBundleID = (customBundleID?.isEmpty == false ? customBundleID! : meta.bundleId)
            let targetAppName = customDisplayName?.isEmpty == false ? customDisplayName! : meta.appName

            progressPercent = 0.15
            progressStage = "Querying device & developer team..."
            let device = try await engine.queryDevice(pairingBytes: conn.bytes, loopbackIp: conn.endpoint)
            let teams = try await engine.listTeams(appleId: appleID)
            guard let team = resolveTeam(from: teams) else {
                throw ZeroStoreError.Portal(code: -1, message: "No Apple Developer team found for account")
            }

            progressPercent = 0.28
            progressStage = "Preparing provisioning profile (reusing 365-day cert)..."
            let bundle: ProvisioningBundle
            do {
                bundle = try await engine.prepareSigningBundle(
                    appleId: appleID,
                    teamId: team.teamId,
                    udid: device.udid,
                    deviceName: device.deviceName,
                    bundleId: targetBundleID,
                    appName: targetAppName
                )
            } catch let ZeroStoreError.Portal(code, message)
                where !targetBundleID.lowercased().hasSuffix(".\(team.teamId.lowercased())")
                && (code == 9401 || message.lowercased().contains("not available"))
            {
                let suffixed = "\(targetBundleID).\(team.teamId)"
                progressStage = "Bundle ID taken — retrying as \(suffixed)..."
                targetBundleID = suffixed
                bundle = try await engine.prepareSigningBundle(
                    appleId: appleID,
                    teamId: team.teamId,
                    udid: device.udid,
                    deviceName: device.deviceName,
                    bundleId: targetBundleID,
                    appName: targetAppName
                )
            }

            let signedPath = localIPA.deletingLastPathComponent()
                .appendingPathComponent("signed-\(UUID().uuidString).ipa")

            progressPercent = 0.45
            progressStage = "Injecting tweaks & signing Mach-O..."
            let signCfg = SignConfig(
                inputIpaPath: localIPA.path,
                outputIpaPath: signedPath.path,
                customBundleId: targetBundleID,
                customDisplayName: customDisplayName,
                tweakPaths: stagedTweaks.map(\.path),
                mobileprovisionData: bundle.profileData,
                certPem: bundle.certPem,
                keyPem: bundle.keyPem,
                teamId: team.teamId
            )
            let signedMeta = try await signWithExtensionProfiles(
                config: signCfg,
                appleID: appleID,
                teamID: team.teamId,
                udid: device.udid,
                deviceName: device.deviceName,
                targetBundleID: targetBundleID
            )

            // Save signed copy in Documents/SignedApps for 1-tap 7-day refreshes!
            persistArchiveForRefresh(signedIPA: signedPath, bundleID: signedMeta.bundleId)

            let cb = ProgressForwarder { [weak self] pct, stage in
                Task { @MainActor [weak self] in
                    let mapped = 0.60 + (min(1.0, max(0.0, Double(pct) / 100.0)) * 0.39)
                    self?.progressPercent = mapped
                    self?.progressStage = stage
                }
            }
            progressPercent = 0.60
            progressStage = "Installing \(signedMeta.appName)..."
            try await installIPAWithRSDFallback(
                engine: engine,
                conn: conn,
                ipaPath: signedPath.path,
                callback: cb
            )

            progressPercent = 1.0
            progressStage = "Installed \(signedMeta.appName)"
            signerCompletedAppName = signedMeta.appName
            statusMessage = "Successfully installed \(signedMeta.appName) (\(signedMeta.bundleId))"
            signerStatusMessage = statusMessage
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            await refreshInstalledAppsList()
        } catch {
            handlePortalAuthErrorIfNeeded(error)
            errorMessage = error.localizedDescription
            signerErrorMessage = error.localizedDescription
        }
    }

    func refreshAllCachedApps() async -> Int {
        guard let engine else {
            errorMessage = "ZeroStore engine failed to initialize. Reinstall the app."
            return 0
        }
        guard let appleID = activeAppleID, isAuthenticated else {
            errorMessage = "Sign in with your Apple ID in Account before refreshing."
            return 0
        }
        guard hasAnyPairingRecord else {
            errorMessage = Self.lockdownPairingHint
            return 0
        }
        if loopbackMode == .wireGuard {
            await startWireGuardProxyIfNeeded()
        }
        if loopbackMode == .builtIn {
            if !tunnelConnected {
                await refreshTunnelStatus(forceProbe: true)
            }
            guard tunnelConnected else {
                statusMessage = nil
                errorMessage = nil
                if loopbackHint == nil {
                    loopbackHint = "Loopback is offline. Turn on WireGuard (with ZeroStore.conf) or LocalDevVPN and retry."
                }
                return 0
            }
        }
        if let probe = await runPairingProbe(showReceipt: false),
           !(probe.sessionOk && probe.udidMatches)
        {
            errorMessage = probe.message
            return 0
        }
        guard let conn = await activeDeviceConnection() else {
            errorMessage = "Could not discover _remotepairing._tcp service port."
            return 0
        }

        let signedDir = refreshCacheDirectory()
        await ensureSelfArchiveUpToDate(in: signedDir)

        // Query live installed apps ONCE before refreshing so any app the user uninstalled
        // from the Home Screen is skipped and its cached `.ipa` pruned instead of reinstalled!
        let liveInstalledList = try? await engine.listInstalledApps(
            pairingBytes: conn.bytes,
            loopbackIp: conn.endpoint
        )
        if let liveInstalledList, !liveInstalledList.isEmpty {
            installedApps = liveInstalledList
            showingCachedApps = false
            mergeSelfEntryIfNeeded()
            pruneOrphanedRefreshArchives(installedBundleIDs: Set(liveInstalledList.map(\.bundleId)))
            persistInstalledAppsCache()
        }

        let archives = ((try? FileManager.default.contentsOfDirectory(
            at: signedDir,
            includingPropertiesForKeys: nil
        )) ?? []).filter {
            $0.pathExtension.lowercased() == "ipa" && !$0.lastPathComponent.hasPrefix("tmp-")
        }
        refreshCachedArchiveList()

        guard !archives.isEmpty else {
            errorMessage = nil
            statusMessage = "No cached apps to refresh. Install one from the Store or Signer first."
            return 0
        }

        // installd kills the host app when it replaces itself — refresh
        // everything else first and push ZeroStore's own bundle dead last.
        let selfArchiveName = "\(selfBundleID).ipa"
        let orderedArchives = archives.sorted { a, b in
            if a.lastPathComponent == selfArchiveName { return false }
            if b.lastPathComponent == selfArchiveName { return true }
            return a.lastPathComponent.localizedCaseInsensitiveCompare(b.lastPathComponent) == .orderedAscending
        }

        let alreadyBusy = isBusy
        isBusy = true
        isRefreshingApps = true
        refreshCompletedSummary = nil
        progressPercent = 0.04
        progressStage = "Connecting to device & Apple team…"
        errorMessage = nil
        statusMessage = nil

        // Pre-populate per-app checklist so the UI renders live statuses immediately.
        var initialItems: [AppRefreshItem] = orderedArchives.map { url in
            let bundleID = url.deletingPathExtension().lastPathComponent
            let displayName = installedApps.first(where: { $0.bundleId == bundleID })?.name
                ?? (bundleID == selfBundleID ? "ZeroStore" : bundleID.split(separator: ".").last.map(String.init) ?? bundleID)
            return AppRefreshItem(id: bundleID, name: displayName, state: .pending)
        }
        refreshItems = initialItems

        defer {
            isBusy = alreadyBusy
            isRefreshingApps = false
            progressPercent = 1
        }

        // Resolve device info and developer team ONCE for the entire batch (much faster!).
        let device: DeviceDetails
        let team: DeveloperTeam
        do {
            device = try await engine.queryDevice(pairingBytes: conn.bytes, loopbackIp: conn.endpoint)
            let teams = try await engine.listTeams(appleId: appleID)
            guard let resolved = resolveTeam(from: teams) else {
                throw ZeroStoreError.Portal(code: -1, message: "No Apple Developer team found for account")
            }
            team = resolved
        } catch {
            handlePortalAuthErrorIfNeeded(error)
            errorMessage = error.localizedDescription
            return 0
        }

        var refreshedCount = 0
        var lastFailure: String?
        let totalCount = Double(orderedArchives.count)
        for (index, ipa) in orderedArchives.enumerated() {
            let itemName = initialItems[index].name
            initialItems[index].state = .working
            refreshItems = initialItems

            let baseProgress = Double(index) / totalCount
            let sliceWidth = 1.0 / totalCount
            progressStage = ipa.lastPathComponent == selfArchiveName
                ? "Refreshing ZeroStore (last)…"
                : "Refreshing \(itemName) (\(index + 1)/\(orderedArchives.count))…"
            progressPercent = max(0.06, baseProgress + sliceWidth * 0.12)
            do {
                let meta = try engine.inspectIpa(ipaPath: ipa.path)
                let bundle = try await engine.prepareSigningBundle(
                    appleId: appleID,
                    teamId: team.teamId,
                    udid: device.udid,
                    deviceName: device.deviceName,
                    bundleId: meta.bundleId,
                    appName: meta.appName
                )
                progressPercent = baseProgress + sliceWidth * 0.42
                progressStage = "Signing \(meta.appName)…"
                let outURL = FileManager.default.temporaryDirectory
                    .appendingPathComponent("zerostore-refresh-\(UUID().uuidString)-\(ipa.lastPathComponent)")
                defer { try? FileManager.default.removeItem(at: outURL) }
                let cfg = SignConfig(
                    inputIpaPath: ipa.path,
                    outputIpaPath: outURL.path,
                    customBundleId: meta.bundleId,
                    customDisplayName: nil,
                    tweakPaths: [],
                    mobileprovisionData: bundle.profileData,
                    certPem: bundle.certPem,
                    keyPem: bundle.keyPem,
                    teamId: team.teamId
                )
                _ = try await signWithExtensionProfiles(
                    config: cfg,
                    appleID: appleID,
                    teamID: team.teamId,
                    udid: device.udid,
                    deviceName: device.deviceName,
                    targetBundleID: meta.bundleId
                )
                progressPercent = baseProgress + sliceWidth * 0.65
                progressStage = "Installing \(meta.appName)…"
                let installCB = ProgressForwarder { [weak self] pct, stage in
                    Task { @MainActor [weak self] in
                        let frac = min(1.0, max(0.0, Double(pct) / 100.0))
                        self?.progressPercent = baseProgress + sliceWidth * (0.65 + frac * 0.34)
                        if !stage.isEmpty {
                            self?.progressStage = "\(meta.appName): \(stage)"
                        }
                    }
                }
                try await installIPAWithRSDFallback(
                    engine: engine,
                    conn: conn,
                    ipaPath: outURL.path,
                    callback: installCB
                )
                if FileManager.default.fileExists(atPath: outURL.path) {
                    try? FileManager.default.removeItem(at: ipa)
                    if (try? FileManager.default.moveItem(at: outURL, to: ipa)) == nil {
                        try? FileManager.default.copyItem(at: outURL, to: ipa)
                    }
                }
                extractAndCacheIcon(fromIPA: ipa, bundleID: meta.bundleId)
                initialItems[index].state = .done
                refreshItems = initialItems
                refreshedCount += 1
            } catch {
                initialItems[index].state = .failed
                refreshItems = initialItems
                handlePortalAuthErrorIfNeeded(error)
                if case let ZeroStoreError.Portal(code, _) = error,
                   code == 1100 || code == -1100 || code == -401
                {
                    lastFailure = error.localizedDescription
                    errorMessage = lastFailure
                    break
                }
                lastFailure = "Refresh failed for \(itemName): \(error.localizedDescription)"
                errorMessage = lastFailure
            }
        }
        progressStage = refreshedCount > 0
            ? "Refreshed \(refreshedCount) app\(refreshedCount == 1 ? "" : "s")"
            : ""
        if refreshedCount > 0 {
            let summary = "Refreshed \(refreshedCount) app\(refreshedCount == 1 ? "" : "s")!"
            refreshCompletedSummary = summary
            statusMessage = summary
            UINotificationFeedbackGenerator().notificationOccurred(.success)
        }
        refreshCachedArchiveList()
        if let updatedList = try? await engine.listInstalledApps(
            pairingBytes: conn.bytes,
            loopbackIp: conn.endpoint
        ) {
            installedApps = updatedList
            showingCachedApps = false
            mergeSelfEntryIfNeeded()
            pruneOrphanedRefreshArchives(installedBundleIDs: Set(updatedList.map(\.bundleId)))
            persistInstalledAppsCache()
            refreshCachedAppIconsFromArchives()
            lastLibraryLoad = Date()
        }
        if let lastFailure { errorMessage = lastFailure }
        return refreshedCount
    }

    // MARK: - Session Bundle Import & Self-Refresh Cache Helpers

    private var importedBundleHashes: Set<String> {
        Set(UserDefaults.standard.stringArray(forKey: "zerostore.imported_zsbundle_hashes") ?? [])
    }

    private func markBundleHashImported(_ digest: String) {
        var hashes = importedBundleHashes
        hashes.insert(digest)
        UserDefaults.standard.set(Array(hashes), forKey: "zerostore.imported_zsbundle_hashes")
    }

    private func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func applyImportedSessionSummary(_ summary: ImportedSessionSummary) {
        activeAppleID = summary.appleId
        isAuthenticated = summary.hasSessionTokens
        if summary.hasSessionTokens {
            sessionLocked = true
        }
        selectedTeamID = summary.selectedTeamId
        if let mdp = summary.mobiledevicepairingBytes {
            try? keychain.setBytes(key: "zerostore.pairing_file", value: mdp)
            try? keychain.setBytes(key: "zerostore.pairing_file.mobile", value: mdp)
            UserDefaults.standard.set("zerostore.mobiledevicepairing", forKey: "zerostore.pairing_filename")
            pairingBytes = mdp
            lockdownPairingBytes = mdp
            pairingSummary = try? engine?.inspectPairingFile(pairingBytes: mdp)
            pairingFileName = "zerostore.mobiledevicepairing"
        }
        if let rp = summary.rppairingBytes {
            try? keychain.setBytes(key: "zerostore.pairing_file.remote", value: rp)
            remotePairingBytes = rp
            if lockdownPairingBytes == nil {
                try? keychain.setBytes(key: "zerostore.pairing_file", value: rp)
                UserDefaults.standard.set("zerostore.rppairing", forKey: "zerostore.pairing_filename")
                pairingBytes = rp
                pairingSummary = try? engine?.inspectPairingFile(pairingBytes: rp)
                pairingFileName = "zerostore.rppairing"
            }
        }
        refreshSavedAccounts()
        refreshCertSerial()
        statusMessage = "Imported ZeroLoader session bundle for \(summary.appleId)"
        errorMessage = nil
    }

    /// Imports a `.zsbundle` exported from ZeroLoader PC so users can move a live
    /// login + `adi.pb` + `.p12` cert onto the phone without typing a password on-device.
    @discardableResult
    func importSessionBundleFile(from url: URL) -> Bool {
        guard let engine else {
            errorMessage = "ZeroStore engine failed to initialize. Reinstall the app."
            return false
        }
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        do {
            let data = try Data(contentsOf: url)
            let summary = try engine.importSessionBundle(bundleBytes: data)
            markBundleHashImported(sha256Hex(data))
            applyImportedSessionSummary(summary)
            return true
        } catch {
            errorMessage = "Could not import session bundle: \(error.localizedDescription)"
            return false
        }
    }

    func canAutoRefresh(bundleID: String) -> Bool {
        bundleID == selfBundleID || cachedRefreshBundleIDs.contains(bundleID)
    }

    func refreshCachedArchiveList() {
        let dir = refreshCacheDirectory()
        let fm = FileManager.default
        let files = (try? fm.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: nil
        )) ?? []
        var validIDs: Set<String> = []
        for url in files where url.pathExtension.lowercased() == "ipa" {
            if url.lastPathComponent.hasPrefix("tmp-") {
                try? fm.removeItem(at: url)
                continue
            }
            validIDs.insert(url.deletingPathExtension().lastPathComponent)
        }
        cachedRefreshBundleIDs = validIDs
    }

    private static let selfArchiveMarkerKey = "zerostore.self_archive_marker"
    private var selfArchiveTask: Task<Void, Never>?

    /// Fingerprint of the currently running `ZeroStore.app` bundle. Any upgrade
    /// (even with the same marketing version string) changes executable size/mtime
    /// or `Info.plist` mtime, invalidating the cached self-refresh archive so
    /// refreshing never downgrades ZeroStore back to an older build.
    private func currentAppBundleMarker() -> String {
        let info = Bundle.main.infoDictionary ?? [:]
        let shortVersion = (info["CFBundleShortVersionString"] as? String) ?? "unknown"
        let buildVersion = (info["CFBundleVersion"] as? String) ?? "unknown"
        let fm = FileManager.default
        var execSize: Int64 = 0
        var execMtime: Int64 = 0
        if let execURL = Bundle.main.executableURL,
           let attrs = try? fm.attributesOfItem(atPath: execURL.path)
        {
            execSize = (attrs[.size] as? NSNumber)?.int64Value ?? 0
            if let date = attrs[.modificationDate] as? Date {
                execMtime = Int64(date.timeIntervalSince1970)
            }
        }
        var plistMtime: Int64 = 0
        if let plistURL = Bundle.main.url(forResource: "Info", withExtension: "plist"),
           let attrs = try? fm.attributesOfItem(atPath: plistURL.path),
           let date = attrs[.modificationDate] as? Date
        {
            plistMtime = Int64(date.timeIntervalSince1970)
        }
        return "\(selfBundleID)|\(shortVersion)|\(buildVersion)|\(execSize)|\(execMtime)|\(plistMtime)"
    }

    /// Ensures `Documents/SignedApps/<selfBundleID>.ipa` matches the currently
    /// running `ZeroStore.app` bundle. Re-packs whenever missing or stale (e.g.
    /// after upgrading ZeroStore via ZeroLoader or another installer).
    private func ensureSelfArchiveUpToDate(in dir: URL) async {
        if let existing = selfArchiveTask {
            await existing.value
            return
        }
        let selfID = selfBundleID
        let selfArchive = dir.appendingPathComponent("\(selfID).ipa")
        let marker = currentAppBundleMarker()
        let savedMarker = UserDefaults.standard.string(forKey: Self.selfArchiveMarkerKey)
        if FileManager.default.fileExists(atPath: selfArchive.path), savedMarker == marker {
            return
        }

        let appURL = Bundle.main.bundleURL
        let task = Task<Void, Never> { [weak self] in
            let packed = await Task.detached(priority: .utility) { () -> Bool in
                // Remove stale archive first so a failed pack can never downgrade ZeroStore on refresh.
                try? FileManager.default.removeItem(at: selfArchive)
                do {
                    try IPAStaging.packInstalledAppBundle(appURL: appURL, to: selfArchive)
                    return true
                } catch {
                    return false
                }
            }.value
            guard let self else { return }
            if packed {
                UserDefaults.standard.set(marker, forKey: Self.selfArchiveMarkerKey)
                self.refreshSelfAppIcon()
            }
            self.refreshCachedArchiveList()
            self.selfArchiveTask = nil
        }
        selfArchiveTask = task
        await task.value
    }

    private func refreshSelfAppIcon() {
        let dir = appIconsCacheDirectory()
        if let selfData = IPAStaging.extractBundleIcon(fromAppBundle: Bundle.main.bundleURL),
           let img = UIImage(data: selfData)
        {
            appIcons[selfBundleID] = img
            try? selfData.write(to: dir.appendingPathComponent("\(selfBundleID).png"))
        }
    }

    private func stageFileInSandbox(_ source: URL) throws -> URL {
        let accessed = source.startAccessingSecurityScopedResource()
        defer { if accessed { source.stopAccessingSecurityScopedResource() } }
        let stagingDir = FileManager.default.temporaryDirectory.appendingPathComponent("zerostore_staging", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
        let dest = stagingDir.appendingPathComponent("\(UUID().uuidString)-\(source.lastPathComponent)")
        if FileManager.default.fileExists(atPath: dest.path) {
            try FileManager.default.removeItem(at: dest)
        }
        try FileManager.default.copyItem(at: source, to: dest)
        return dest
    }

    private func refreshCacheDirectory() -> URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        let dir = docs.appendingPathComponent("SignedApps", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func persistArchiveForRefresh(signedIPA: URL, bundleID: String) {
        let dest = refreshCacheDirectory().appendingPathComponent("\(bundleID).ipa")
        try? FileManager.default.removeItem(at: dest)
        try? FileManager.default.copyItem(at: signedIPA, to: dest)
        extractAndCacheIcon(fromIPA: dest, bundleID: bundleID)
        refreshCachedArchiveList()
    }

    /// Removes cached `.ipa` archives (and their cached icon PNGs) for apps that the user has
    /// uninstalled from the iPhone, so `Refresh All 7-Day Apps` never silently reinstalls them.
    private func pruneOrphanedRefreshArchives(installedBundleIDs: Set<String>) {
        guard !installedBundleIDs.isEmpty else { return }
        let signedDir = refreshCacheDirectory()
        let iconDir = appIconsCacheDirectory()
        let fm = FileManager.default
        let archives = ((try? fm.contentsOfDirectory(
            at: signedDir,
            includingPropertiesForKeys: nil
        )) ?? []).filter { $0.pathExtension.lowercased() == "ipa" }

        var removedAny = false
        for ipa in archives {
            let bundleID = ipa.deletingPathExtension().lastPathComponent
            if bundleID == selfBundleID { continue }
            if !installedBundleIDs.contains(bundleID) {
                try? fm.removeItem(at: ipa)
                try? fm.removeItem(at: iconDir.appendingPathComponent("\(bundleID).png"))
                appIcons.removeValue(forKey: bundleID)
                removedAny = true
            }
        }
        if removedAny {
            refreshCachedArchiveList()
        }
    }

    // MARK: - Offline Installed Apps Cache & Real App Icons

    private struct CachedInstalledAppRecord: Codable {
        let bundleId: String
        let name: String
        let version: String
        let profileUuid: String?
        let expiresAtEpoch: Int64?
        let daysRemaining: Int64?
        let isSideloaded: Bool?
    }

    private static let cachedAppsKey = "zerostore.cached_installed_apps"

    private func persistInstalledAppsCache() {
        let sideloadedOnly = installedApps.filter {
            $0.isSideloaded
                || $0.profileUuid != nil
                || $0.daysRemaining != nil
                || $0.bundleId == selfBundleID
                || cachedRefreshBundleIDs.contains($0.bundleId)
        }
        let records = sideloadedOnly.map {
            CachedInstalledAppRecord(
                bundleId: $0.bundleId,
                name: $0.name,
                version: $0.version,
                profileUuid: $0.profileUuid,
                expiresAtEpoch: $0.expiresAtEpoch,
                daysRemaining: $0.daysRemaining,
                isSideloaded: $0.isSideloaded
            )
        }
        if let data = try? JSONEncoder().encode(records) {
            UserDefaults.standard.set(data, forKey: Self.cachedAppsKey)
        }
    }

    private func loadCachedInstalledApps() {
        let nowEpoch = Int64(Date().timeIntervalSince1970)
        var restored: [InstalledAppInfo] = []
        if let data = UserDefaults.standard.data(forKey: Self.cachedAppsKey),
           let records = try? JSONDecoder().decode([CachedInstalledAppRecord].self, from: data)
        {
            restored = records.map { rec in
                let computedDays: Int64?
                if let exp = rec.expiresAtEpoch {
                    computedDays = max(0, (exp - nowEpoch) / 86_400)
                } else {
                    computedDays = rec.daysRemaining
                }
                return InstalledAppInfo(
                    bundleId: rec.bundleId,
                    name: rec.name,
                    version: rec.version,
                    profileUuid: rec.profileUuid,
                    expiresAtEpoch: rec.expiresAtEpoch,
                    daysRemaining: computedDays,
                    isSideloaded: rec.isSideloaded ?? true
                )
            }
        }
        if !restored.isEmpty {
            installedApps = restored
            showingCachedApps = true
        }
        mergeSelfEntryIfNeeded()
    }

    private func appIconsCacheDirectory() -> URL {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first!
        let dir = caches.appendingPathComponent("AppIcons", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func loadCachedAppIcons() {
        let dir = appIconsCacheDirectory()
        var loaded: [String: UIImage] = appIcons
        if loaded[selfBundleID] == nil,
           let selfData = IPAStaging.extractBundleIcon(fromAppBundle: Bundle.main.bundleURL),
           let img = UIImage(data: selfData)
        {
            loaded[selfBundleID] = img
            try? selfData.write(to: dir.appendingPathComponent("\(selfBundleID).png"))
        }
        let files = (try? FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: nil
        )) ?? []
        for url in files where url.pathExtension.lowercased() == "png" {
            let id = url.deletingPathExtension().lastPathComponent
            if loaded[id] == nil, let img = UIImage(contentsOfFile: url.path) {
                loaded[id] = img
            }
        }
        appIcons = loaded
        refreshCachedAppIconsFromArchives()
    }

    private func refreshCachedAppIconsFromArchives() {
        let signedDir = refreshCacheDirectory()
        let iconDir = appIconsCacheDirectory()
        let archives = ((try? FileManager.default.contentsOfDirectory(
            at: signedDir,
            includingPropertiesForKeys: nil
        )) ?? []).filter { $0.pathExtension.lowercased() == "ipa" }

        for ipa in archives {
            let bundleID = ipa.deletingPathExtension().lastPathComponent
            if appIcons[bundleID] != nil { continue }
            let cachedPNG = iconDir.appendingPathComponent("\(bundleID).png")
            if let img = UIImage(contentsOfFile: cachedPNG.path) {
                appIcons[bundleID] = img
                continue
            }
            Task.detached(priority: .utility) { [weak self] in
                guard let png = IPAStaging.extractAppIcon(fromIPA: ipa) else { return }
                try? png.write(to: cachedPNG)
                await MainActor.run {
                    if let img = UIImage(data: png) {
                        self?.appIcons[bundleID] = img
                    }
                }
            }
        }
    }

    private func extractAndCacheIcon(fromIPA ipaURL: URL, bundleID: String) {
        let cachedPNG = appIconsCacheDirectory().appendingPathComponent("\(bundleID).png")
        Task.detached(priority: .utility) { [weak self] in
            guard let png = IPAStaging.extractAppIcon(fromIPA: ipaURL) else { return }
            try? png.write(to: cachedPNG)
            await MainActor.run {
                if let img = UIImage(data: png) {
                    self?.appIcons[bundleID] = img
                }
            }
        }
    }
}

enum AppRefreshState: Equatable {
    case pending
    case working
    case done
    case failed
}

struct AppRefreshItem: Identifiable, Equatable {
    let id: String
    let name: String
    var state: AppRefreshState
}

private final class ProgressForwarder: InstallProgressCallback, @unchecked Sendable {
    private let handler: (UInt32, String) -> Void

    init(handler: @escaping (UInt32, String) -> Void) {
        self.handler = handler
    }

    func onProgress(percent: UInt32, stage: String) {
        handler(percent, stage)
    }
}
