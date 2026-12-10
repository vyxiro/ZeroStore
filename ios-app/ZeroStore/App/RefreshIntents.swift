import AppIntents
import Foundation

/// Apple Shortcuts intent allowing silent daily 7-day app refreshes (e.g. triggered via
/// Personal Automation when plugged into a charger).
struct RefreshAllAppsIntent: AppIntent {
    static let title: LocalizedStringResource = "Refresh All Sideloaded Apps"
    static let description = IntentDescription(
        "Renews 7-day provisioning profiles and re-signs cached sideloaded apps over the local loopback tunnel."
    )
    static let openAppWhenRun: Bool = false

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let service = ZeroStoreService.shared
        await service.bootstrapOnLaunch()
        let count = await service.refreshAllCachedApps()
        if count > 0 {
            return .result(dialog: "ZeroStore refreshed \(count) app(s) successfully.")
        }
        if let err = service.errorMessage {
            return .result(dialog: "ZeroStore refresh failed: \(err)")
        }
        return .result(dialog: "No cached apps needed refreshing.")
    }
}

struct ZeroStoreShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: RefreshAllAppsIntent(),
            phrases: [
                "Refresh all apps in \(.applicationName)",
                "Refresh sideloaded apps with \(.applicationName)"
            ],
            shortTitle: "Refresh Apps",
            systemImageName: "arrow.triangle.2.circlepath"
        )
    }
}
