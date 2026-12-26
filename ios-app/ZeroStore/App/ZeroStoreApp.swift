import BackgroundTasks
import SwiftUI
import UIKit

/// Registers the `BGAppRefreshTask` launch handler.
///
/// `BGTaskScheduler.register` MUST be called before `application(_:didFinishLaunchingWithOptions:)`
/// returns; registering from a SwiftUI `.task` (which runs after launch) throws
/// `NSInternalInconsistencyException` ("All launch handlers must be registered before
/// application finishes launching") and aborts the app on first appearance.
final class ZeroStoreAppDelegate: NSObject, UIApplicationDelegate, UIGestureRecognizerDelegate {
    private var installedWindows = NSHashTable<UIWindow>.weakObjects()

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        ZeroStoreApp.registerBackgroundRefresh()
        return true
    }

    func installKeyboardDismissTapIfNeeded() {
        for scene in UIApplication.shared.connectedScenes {
            guard let windowScene = scene as? UIWindowScene else { continue }
            for window in windowScene.windows where !installedWindows.contains(window) {
                let tap = UITapGestureRecognizer(target: self, action: #selector(handleBackgroundTap(_:)))
                tap.cancelsTouchesInView = false
                tap.requiresExclusiveTouchType = false
                tap.delegate = self
                window.addGestureRecognizer(tap)
                installedWindows.add(window)
            }
        }
    }

    @objc private func handleBackgroundTap(_ gesture: UITapGestureRecognizer) {
        UIApplication.shared.sendAction(
            #selector(UIResponder.resignFirstResponder),
            to: nil,
            from: nil,
            for: nil
        )
    }

    func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldReceive touch: UITouch) -> Bool {
        var view = touch.view
        while let current = view {
            if current is UITextField || current is UITextView {
                return false
            }
            view = current.superview
        }
        return true
    }

    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
    ) -> Bool {
        true
    }
}

private extension UIApplication {
    func dismissKeyboard() {
        sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    }
}

@main
struct ZeroStoreApp: App {
    @UIApplicationDelegateAdaptor(ZeroStoreAppDelegate.self) private var appDelegate
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var service = ZeroStoreService.shared
    @State private var selectedTab: ZeroStoreTab = .library
    @State private var pendingExternalIPA: URL?

    /// The app's own bundle ID is rewritten during Free Personal Team signing
    /// (e.g. `dev.zerostore.app` -> `dev.zerostore.app.<TEAMID>`), so the BGTask
    /// identifier must be derived from the *installed* bundle ID, never hard-coded.
    /// `core-rust`'s signer rewrites `BGTaskSchedulerPermittedIdentifiers` in
    /// `Info.plist` to match.
    nonisolated static var bgRefreshIdentifier: String {
        (Bundle.main.bundleIdentifier ?? "dev.zerostore.app") + ".refresh"
    }

    var body: some Scene {
        WindowGroup {
            TabView(selection: $selectedTab) {
                LibraryView()
                    .tabItem {
                        Label("My Apps", systemImage: "square.stack.3d.up.fill")
                    }
                    .tag(ZeroStoreTab.library)

                SourcesView(pendingExternalIPA: $pendingExternalIPA, selectedTab: $selectedTab)
                    .tabItem {
                        Label("Store", systemImage: "bag.fill")
                    }
                    .tag(ZeroStoreTab.sources)

                SignerView(preselectedIPA: $pendingExternalIPA)
                    .tabItem {
                        Label("Signer", systemImage: "wand.and.stars")
                    }
                    .tag(ZeroStoreTab.signer)

                AuthView()
                    .tabItem {
                        Label("Account", systemImage: "person.crop.circle.fill")
                    }
                    .tag(ZeroStoreTab.auth)

                OnboardingView()
                    .tabItem {
                        Label("Setup", systemImage: "cable.connector.horizontal")
                    }
                    .tag(ZeroStoreTab.setup)
            }
            .tint(ZeroTheme.accent)
            .preferredColorScheme(.dark)
            .scrollDismissesKeyboard(.interactively)
            .toolbar {
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button("Done") {
                        UIApplication.shared.dismissKeyboard()
                    }
                    .font(.body.weight(.semibold))
                }
            }
            .environmentObject(service)
            .task {
                appDelegate.installKeyboardDismissTapIfNeeded()
                // Registration already happened in `didFinishLaunchingWithOptions`;
                // submitting a request post-launch is allowed.
                Self.scheduleBackgroundRefresh()
                await service.bootstrapOnLaunch()
            }
            .onOpenURL { url in
                handleIncomingFileURL(url)
            }
            .onChange(of: scenePhase) { phase in
                if phase == .active && service.loopbackMode == .wireGuard {
                    Task {
                        await service.startWireGuardProxyIfNeeded()
                    }
                }
            }
        }
    }

    private func handleIncomingFileURL(_ url: URL) {
        let ext = url.pathExtension.lowercased()
        if ext == "mobiledevicepairing" || ext == "rppairing" {
            try? service.importPairingFile(url: url)
            selectedTab = .setup
        } else if ext == "ipa" {
            pendingExternalIPA = url
            selectedTab = .signer
        }
    }

    nonisolated static func registerBackgroundRefresh() {
        let registered = BGTaskScheduler.shared.register(
            forTaskWithIdentifier: bgRefreshIdentifier,
            using: nil
        ) { task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            scheduleBackgroundRefresh()

            nonisolated(unsafe) let bgTask = refreshTask
            let work = Task { @MainActor in
                await ZeroStoreService.shared.bootstrapOnLaunch()
                let refreshed = await ZeroStoreService.shared.refreshAllCachedApps()
                bgTask.setTaskCompleted(success: refreshed >= 0)
            }

            refreshTask.expirationHandler = {
                work.cancel()
                bgTask.setTaskCompleted(success: false)
            }
        }
        // `false` means the identifier is missing from
        // `BGTaskSchedulerPermittedIdentifiers` (stale rewrite) — background
        // refresh is disabled but launch must not crash.
        _ = registered
    }

    nonisolated static func scheduleBackgroundRefresh() {
        let request = BGAppRefreshTaskRequest(identifier: bgRefreshIdentifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 12 * 3600)
        try? BGTaskScheduler.shared.submit(request)
    }
}

enum ZeroStoreTab: Hashable {
    case library
    case sources
    case signer
    case auth
    case setup
}
