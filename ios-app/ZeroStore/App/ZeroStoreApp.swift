import BackgroundTasks
import SwiftUI

@main
struct ZeroStoreApp: App {
    @StateObject private var service = ZeroStoreService.shared
    @State private var selectedTab: ZeroStoreTab = .library
    @State private var pendingExternalIPA: URL?

    static let bgRefreshIdentifier = "dev.zerostore.app.refresh"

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
            .tint(.purple)
            .preferredColorScheme(.dark)
            .environmentObject(service)
            .task {
                registerBackgroundRefresh()
                scheduleBackgroundRefresh()
                await service.bootstrapOnLaunch()
            }
            .onOpenURL { url in
                handleIncomingFileURL(url)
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

    private func registerBackgroundRefresh() {
        BGTaskScheduler.shared.register(
            forTaskWithIdentifier: Self.bgRefreshIdentifier,
            using: nil
        ) { task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            scheduleBackgroundRefresh()

            nonisolated(unsafe) let bgTask = refreshTask
            let work = Task { @MainActor in
                let refreshed = await ZeroStoreService.shared.refreshAllCachedApps()
                bgTask.setTaskCompleted(success: refreshed >= 0)
            }

            refreshTask.expirationHandler = {
                work.cancel()
                bgTask.setTaskCompleted(success: false)
            }
        }
    }

    private func scheduleBackgroundRefresh() {
        let request = BGAppRefreshTaskRequest(identifier: Self.bgRefreshIdentifier)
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
