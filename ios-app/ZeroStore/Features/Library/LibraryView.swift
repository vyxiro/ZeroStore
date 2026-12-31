import SwiftUI

struct LibraryView: View {
    @EnvironmentObject private var service: ZeroStoreService
    @State private var ringRotation: Double = 0
    @State private var showRefreshSuccess = false

    /// Show strictly sideloaded / ZeroStore-managed apps — never App Store or system apps.
    /// An app counts as managed when it has a matched provisioning profile,
    /// has a cached refresh archive, is ZeroStore itself, OR carries a
    /// non-`com.apple.` bundle ID with an Entitlements/profile hint. The
    /// profile-UUID-only rule hid LiveContainer when misagent parsing missed
    /// its profile, even though the app is installed.
    private var sideloadedApps: [InstalledAppInfo] {
        service.installedApps
            .filter {
                $0.profileUuid != nil
                    || $0.daysRemaining != nil
                    || $0.bundleId == service.selfBundleID
                    || service.cachedRefreshBundleIDs.contains($0.bundleId)
                    || !$0.bundleId.hasPrefix("com.apple.")
            }
            .sorted { lhs, rhs in
                if lhs.bundleId == service.selfBundleID { return false }
                if rhs.bundleId == service.selfBundleID { return true }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    statusHeaderCard

                    if service.isRefreshingApps {
                        RefreshProgressCard(
                            progress: service.progressPercent,
                            stage: service.progressStage,
                            items: service.refreshItems,
                            icons: service.appIcons
                        )
                        .transition(.asymmetric(
                            insertion: .scale(scale: 0.94).combined(with: .opacity),
                            removal: .opacity
                        ))
                    } else if showRefreshSuccess, let summary = service.refreshCompletedSummary {
                        refreshCompleteBanner(summary)
                            .transition(.scale(scale: 0.94).combined(with: .opacity))
                    } else if service.isBusy && service.progressPercent > 0 {
                        compactProgressCard
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        HStack(alignment: .center, spacing: 8) {
                            Text("My Apps")
                                .font(.title3.weight(.bold))
                            if !sideloadedApps.isEmpty {
                                Text("\(sideloadedApps.count)")
                                    .font(.caption.weight(.bold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background(Color.white.opacity(0.10))
                                    .foregroundStyle(.secondary)
                                    .clipShape(Capsule())
                            }
                            Spacer()
                            if service.showingCachedApps && service.loopbackStatus != .reachable {
                                Label("Saved offline", systemImage: "internaldrive")
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(Color.white.opacity(0.08))
                                    .foregroundStyle(.secondary)
                                    .clipShape(Capsule())
                            }
                        }

                        if sideloadedApps.isEmpty {
                            emptyAppsCard
                        } else {
                            ForEach(sideloadedApps, id: \.bundleId) { app in
                                appCard(app)
                            }
                        }
                    }

                    if let msg = service.statusMessage, !showRefreshSuccess {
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
                .animation(.spring(response: 0.38, dampingFraction: 0.82), value: service.isRefreshingApps)
                .animation(.spring(response: 0.38, dampingFraction: 0.82), value: showRefreshSuccess)
            }
            .background(ZeroTheme.background)
            .navigationTitle("ZeroStore")
            .task {
                await service.loadLibraryIfNeeded()
            }
            .onChange(of: service.refreshCompletedSummary) { newValue in
                if newValue != nil {
                    showRefreshSuccess = true
                    Task {
                        try? await Task.sleep(nanoseconds: 3_500_000_000)
                        await MainActor.run {
                            showRefreshSuccess = false
                        }
                    }
                }
            }
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        Task { await service.refreshInstalledAppsList() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .rotationEffect(.degrees(service.isRefreshingApps ? ringRotation : 0))
                    }
                    .disabled(service.isBusy)
                }
            }
            .onChange(of: service.isRefreshingApps) { active in
                if active {
                    ringRotation = 0
                    withAnimation(.linear(duration: 1.0).repeatForever(autoreverses: false)) {
                        ringRotation = 360
                    }
                } else {
                    withAnimation(.easeOut(duration: 0.2)) {
                        ringRotation = 0
                    }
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
                showRefreshSuccess = false
                Task { _ = await service.refreshAllCachedApps() }
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .rotationEffect(.degrees(service.isRefreshingApps ? ringRotation : 0))
                    Text(service.isRefreshingApps ? "Refreshing Apps…" : "Refresh All 7-Day Apps")
                }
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
                    if service.loopbackMode == .external || service.loopbackMode == .wireGuard {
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

    private var compactProgressCard: some View {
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

    private func refreshCompleteBanner(_ text: String) -> some View {
        HStack(spacing: 12) {
            ZStack {
                Circle()
                    .fill(Color.green.opacity(0.20))
                    .frame(width: 34, height: 34)
                Image(systemName: "checkmark")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(.green)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(text)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Text("All signing profiles renewed for 7 days.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(14)
        .background(Color.green.opacity(0.09))
        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .stroke(Color.green.opacity(0.32), lineWidth: 1)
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
            Text("No Sideloaded Apps")
                .font(.headline)
            Text("Browse the Store tab to install IPAs, or sign an IPA in Signer. Apps stay visible here even when LocalDevVPN is off.")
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
            appIconView(for: app)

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

    @ViewBuilder
    private func appIconView(for app: InstalledAppInfo) -> some View {
        if let image = service.appIcons[app.bundleId] {
            Image(uiImage: image)
                .resizable()
                .aspectRatio(contentMode: .fill)
                .frame(width: 48, height: 48)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(Color.white.opacity(0.12), lineWidth: 0.75)
                )
        } else {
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
        }
    }

    private func badgeColor(days: Int64) -> Color {
        if days <= 1 { return .red }
        if days <= 3 { return .orange }
        return .green
    }
}

/// Animated orbital progress ring + live per-app checklist displayed while refreshing.
private struct RefreshProgressCard: View {
    let progress: Double
    let stage: String
    let items: [AppRefreshItem]
    let icons: [String: UIImage]

    @State private var spinAngle: Double = 0
    @State private var pulse = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 14) {
                ZStack {
                    // Ambient outer pulse
                    Circle()
                        .stroke(Color.green.opacity(pulse ? 0.28 : 0.06), lineWidth: 8)
                        .frame(width: 58, height: 58)
                        .scaleEffect(pulse ? 1.12 : 0.96)

                    // Track ring
                    Circle()
                        .stroke(Color.white.opacity(0.10), lineWidth: 4.5)
                        .frame(width: 52, height: 52)

                    // Progress arc
                    Circle()
                        .trim(from: 0, to: max(0.06, min(1.0, progress)))
                        .stroke(
                            AngularGradient(
                                colors: [.cyan, .green, .white, .cyan],
                                center: .center
                            ),
                            style: StrokeStyle(lineWidth: 4.5, lineCap: .round)
                        )
                        .frame(width: 52, height: 52)
                        .rotationEffect(.degrees(-90))
                        .animation(.easeOut(duration: 0.35), value: progress)

                    // Fast subtle orbiting glint
                    Circle()
                        .trim(from: 0, to: 0.16)
                        .stroke(Color.white.opacity(0.75), style: StrokeStyle(lineWidth: 2, lineCap: .round))
                        .frame(width: 58, height: 58)
                        .rotationEffect(.degrees(spinAngle))

                    Text("\(Int(progress * 100))%")
                        .font(.system(size: 13, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Renewing Profiles")
                        .font(.subheadline.weight(.bold))
                    Text(stage.isEmpty ? "Preparing…" : stage)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer()
            }

            if !items.isEmpty {
                VStack(spacing: 8) {
                    ForEach(items) { item in
                        HStack(spacing: 10) {
                            if let img = icons[item.id] {
                                Image(uiImage: img)
                                    .resizable()
                                    .aspectRatio(contentMode: .fill)
                                    .frame(width: 22, height: 22)
                                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                            } else {
                                Circle()
                                    .fill(Color.white.opacity(0.12))
                                    .frame(width: 22, height: 22)
                            }
                            Text(item.name)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(item.state == .pending ? .secondary : .primary)
                            Spacer()
                            itemStatusBadge(item.state)
                        }
                    }
                }
                .padding(.top, 2)
            }
        }
        .padding(16)
        .background(
            LinearGradient(
                colors: [Color.white.opacity(0.08), Color.white.opacity(0.04)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        )
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .stroke(
                    LinearGradient(
                        colors: [Color.cyan.opacity(0.35), Color.green.opacity(0.28), Color.white.opacity(0.08)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 1
                )
        )
        .onAppear {
            withAnimation(.linear(duration: 1.4).repeatForever(autoreverses: false)) {
                spinAngle = 360
            }
            withAnimation(.easeInOut(duration: 1.1).repeatForever(autoreverses: true)) {
                pulse = true
            }
        }
    }

    @ViewBuilder
    private func itemStatusBadge(_ state: AppRefreshState) -> some View {
        switch state {
        case .pending:
            Text("Queued")
                .font(.caption2)
                .foregroundStyle(.secondary)
        case .working:
            HStack(spacing: 4) {
                ProgressView()
                    .scaleEffect(0.65)
                Text("Refreshing")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.cyan)
            }
        case .done:
            Label("Renewed", systemImage: "checkmark.circle.fill")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.green)
                .transition(.scale.combined(with: .opacity))
        case .failed:
            Label("Failed", systemImage: "exclamationmark.circle.fill")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.red)
        }
    }
}
