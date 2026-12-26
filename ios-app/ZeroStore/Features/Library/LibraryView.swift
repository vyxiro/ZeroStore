import SwiftUI

struct LibraryView: View {
    @EnvironmentObject private var service: ZeroStoreService
    @State private var showAllUserApps = false

    private var sideloadedApps: [InstalledAppInfo] {
        service.installedApps.filter { $0.profileUuid != nil || $0.daysRemaining != nil }
    }

    private var displayedApps: [InstalledAppInfo] {
        showAllUserApps ? service.installedApps : sideloadedApps
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    statusHeaderCard

                    if service.isBusy && service.progressPercent > 0 {
                        VStack(alignment: .leading, spacing: 6) {
                            ProgressView(value: service.progressPercent)
                                .tint(ZeroTheme.accent)
                            Text(service.progressStage)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(14)
                        .background(Color.white.opacity(0.05))
                        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("My Apps")
                                .font(.title3.weight(.bold))
                            Spacer()
                            if !service.installedApps.isEmpty {
                                Button(showAllUserApps ? "Sideloaded Only" : "Show All (\(service.installedApps.count))") {
                                    showAllUserApps.toggle()
                                }
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(ZeroTheme.accent)
                            }
                        }

                        if displayedApps.isEmpty {
                            emptyAppsCard
                        } else {
                            ForEach(displayedApps, id: \.bundleId) { app in
                                appCard(app)
                            }
                        }
                    }

                    if let msg = service.statusMessage {
                        Text(msg)
                            .font(.footnote)
                            .foregroundStyle(.green)
                    }
                    if let err = service.errorMessage {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
                .padding()
            }
            .background(ZeroTheme.background)
            .navigationTitle("ZeroStore")
            .task {
                await service.loadLibraryIfNeeded()
            }
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        Task { await service.refreshInstalledAppsList() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(service.isBusy)
                }
            }
        }
    }

    private var statusHeaderCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label(service.loopbackStatus.label, systemImage: loopbackIcon)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(loopbackColor.opacity(0.16))
                    .foregroundStyle(loopbackColor)
                    .clipShape(Capsule())

                Spacer()

                Text(service.isAuthenticated ? "Signed In" : "Sign In Needed")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(service.isAuthenticated ? .green : .secondary)
            }

            Button {
                Task { _ = await service.refreshAllCachedApps() }
            } label: {
                Label("Refresh All 7-Day Apps", systemImage: "arrow.triangle.2.circlepath")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 4)
            }
            .buttonStyle(PrimaryMonoButtonStyle())
            
            .disabled(service.isBusy || !service.isAuthenticated)

            if !service.isAuthenticated {
                Text("Sign in on the Account tab to install or refresh apps.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if !service.hasAnyPairingRecord {
                Text("Import a .mobiledevicepairing or .rppairing file in Setup before installing or refreshing.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if let hint = service.loopbackHint {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(hint)
                        .font(.caption)
                        .foregroundStyle(.orange)
                    Spacer(minLength: 0)
                    if service.loopbackMode == .external {
                        Button("Check") {
                            Task { await service.refreshTunnelStatus(forceProbe: true) }
                        }
                        .font(.caption.weight(.semibold))
                        .buttonStyle(.bordered)
                        .tint(ZeroTheme.accent)
                    }
                }
            }

            Text("Shortcuts tip: trigger 'Refresh All Sideloaded Apps' automatically when charging.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(16)
        .background(
            LinearGradient(
                colors: [ZeroTheme.surfaceRaised, ZeroTheme.surface],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        )
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .stroke(ZeroTheme.stroke, lineWidth: 1)
        )
    }

    private var loopbackIcon: String {
        switch service.loopbackStatus {
        case .reachable: return "checkmark.shield.fill"
        case .checking: return "arrow.triangle.2.circlepath"
        case .unknown: return "shield"
        case .unreachable: return "shield.slash"
        }
    }

    private var loopbackColor: Color {
        switch service.loopbackStatus {
        case .reachable: return .green
        case .checking, .unknown: return .secondary
        case .unreachable: return .orange
        }
    }

    private var emptyAppsCard: some View {
        VStack(spacing: 10) {
            Image(systemName: "square.stack.3d.up")
                .font(.largeTitle)
                .foregroundStyle(ZeroTheme.accent)
            Text("No Apps Loaded")
                .font(.headline)
            Text("Browse the Store tab to search & install IPAs from repos, or sign an IPA in Signer.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 28)
        .padding(.horizontal, 16)
        .background(Color.white.opacity(0.04))
        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
    }

    private func appCard(_ app: InstalledAppInfo) -> some View {
        HStack(spacing: 12) {
            ZStack {
                LinearGradient(
                    colors: [ZeroTheme.surfaceRaised, ZeroTheme.surface],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
                Text(String(app.name.prefix(1)).uppercased())
                    .font(.title3.weight(.bold))
                    .foregroundStyle(ZeroTheme.accent)
            }
            .frame(width: 48, height: 48)
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

            VStack(alignment: .leading, spacing: 3) {
                Text(app.name)
                    .font(.headline)
                Text("\(app.bundleId) • v\(app.version)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                if app.profileUuid != nil || app.daysRemaining != nil {
                    Text(service.canAutoRefresh(bundleID: app.bundleId)
                        ? (app.bundleId == service.selfBundleID ? "Self-refresh ready" : "Auto-refresh cached")
                        : "Import .ipa in Signer to auto-refresh")
                        .font(.caption2)
                        .foregroundStyle(service.canAutoRefresh(bundleID: app.bundleId) ? Color.green : Color.orange)
                }
            }
            Spacer()
            if let days = app.daysRemaining {
                Text("\(days)d left")
                    .font(.caption.bold())
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(badgeColor(days: days).opacity(0.18))
                    .foregroundStyle(badgeColor(days: days))
                    .clipShape(Capsule())
            }
        }
        .padding(12)
        .background(Color.white.opacity(0.05))
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(Color.white.opacity(0.07), lineWidth: 1)
        )
    }

    private func badgeColor(days: Int64) -> Color {
        if days <= 1 { return .red }
        if days <= 3 { return .orange }
        return .green
    }
}
