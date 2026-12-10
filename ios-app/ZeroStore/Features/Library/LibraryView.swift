import SwiftUI

struct LibraryView: View {
    @EnvironmentObject private var service: ZeroStoreService

    var body: some View {
        NavigationStack {
            List {
                if service.isBusy && service.progressPercent > 0 {
                    Section("Active Operation") {
                        ProgressView(value: service.progressPercent) {
                            Text(service.progressStage)
                                .font(.subheadline)
                        }
                    }
                }

                Section("Sideloaded Apps") {
                    if service.installedApps.isEmpty {
                        VStack(spacing: 8) {
                            Image(systemName: "square.stack.3d.up")
                                .font(.largeTitle)
                                .foregroundStyle(.secondary)
                            Text("No Apps Loaded")
                                .font(.headline)
                            Text("Connect the loopback tunnel in Setup and tap Refresh List, or sign an IPA in the Signer tab.")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 20)
                    } else {
                        ForEach(service.installedApps, id: \.bundleId) { app in
                            HStack {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(app.name)
                                        .font(.headline)
                                    Text("\(app.bundleId) • v\(app.version)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if let days = app.daysRemaining {
                                    Text("\(days)d left")
                                        .font(.caption.bold())
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 4)
                                        .background(badgeColor(days: days).opacity(0.18))
                                        .foregroundStyle(badgeColor(days: days))
                                        .clipShape(Capsule())
                                }
                            }
                        }
                    }
                }

                Section("7-Day Auto-Refresh") {
                    Button {
                        Task { _ = await service.refreshAllCachedApps() }
                    } label: {
                        Label("Refresh All Cached Apps Now", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .disabled(service.isBusy || !service.isAuthenticated)

                    Text("Tip: In Apple Shortcuts, create a Personal Automation ('When Charger Is Connected' -> 'Refresh All Sideloaded Apps') for zero-effort daily 7-day renewals.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                if let err = service.errorMessage {
                    Section("Error") {
                        Text(err).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("ZeroStore")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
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

    private func badgeColor(days: Int64) -> Color {
        if days <= 1 { return .red }
        if days <= 3 { return .orange }
        return .green
    }
}
