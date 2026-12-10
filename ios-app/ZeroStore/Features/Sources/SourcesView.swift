import SwiftUI
import UniformTypeIdentifiers

struct RepoSourceManifest: Codable, Identifiable, Hashable {
    var id: String { sourceURL ?? identifier ?? name }
    let name: String
    let identifier: String?
    let subtitle: String?
    let description: String?
    let iconURL: String?
    let website: String?
    var sourceURL: String?
    var apps: [RepoAppEntry]
}

struct RepoAppVersion: Codable, Hashable, Identifiable {
    var id: String { "\(version)::\(downloadURL ?? "")" }
    let version: String
    let date: String?
    let localizedDescription: String?
    let downloadURL: String?
    let size: Int64?
}

struct RepoAppEntry: Codable, Identifiable, Hashable {
    var id: String { "\(bundleIdentifier)::\(effectiveVersion)" }
    let name: String
    let bundleIdentifier: String
    let developerName: String?
    let subtitle: String?
    let localizedDescription: String?
    let iconURL: String?
    let tintColor: String?
    let category: String?
    let version: String?
    let versionDescription: String?
    let downloadURL: String?
    let size: Int64?
    let screenshotURLs: [String]?
    let versions: [RepoAppVersion]?

    var effectiveVersion: String {
        if let version, !version.isEmpty { return version }
        return versions?.first?.version ?? "1.0"
    }

    var effectiveDownloadURL: String? {
        if let downloadURL, !downloadURL.isEmpty { return downloadURL }
        return versions?.first?.downloadURL
    }

    var effectiveSizeBytes: Int64? {
        size ?? versions?.first?.size
    }

    var formattedSize: String? {
        guard let bytes = effectiveSizeBytes, bytes > 0 else { return nil }
        return ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }

    var allVersions: [RepoAppVersion] {
        if let versions, !versions.isEmpty { return versions }
        return [
            RepoAppVersion(
                version: effectiveVersion,
                date: nil,
                localizedDescription: versionDescription,
                downloadURL: effectiveDownloadURL,
                size: effectiveSizeBytes
            )
        ]
    }
}

@MainActor
final class RepoStoreManager: ObservableObject {
    static let defaultFeedURL = "https://vyxiro.github.io/ZeroStore/source.json"
    private static let savedURLsKey = "zerostore.saved_repo_urls"
    private static let uploadedManifestsKey = "zerostore.uploaded_repo_manifests"

    @Published var repos: [RepoSourceManifest] = []
    @Published var savedURLs: [String] = []
    @Published var isRefreshing = false
    @Published var downloadingAppID: String?
    @Published var statusMessage: String?

    private var uploadedRepos: [RepoSourceManifest] = []

    init() {
        let stored = UserDefaults.standard.stringArray(forKey: Self.savedURLsKey)
        self.savedURLs = (stored?.isEmpty == false) ? stored! : [Self.defaultFeedURL]
        if let data = UserDefaults.standard.data(forKey: Self.uploadedManifestsKey),
           let decoded = try? JSONDecoder().decode([RepoSourceManifest].self, from: data)
        {
            self.uploadedRepos = decoded
            self.repos = decoded
        }
    }

    func refreshAll() async {
        isRefreshing = true
        defer { isRefreshing = false }

        var loaded: [RepoSourceManifest] = uploadedRepos
        for rawURL in savedURLs {
            guard let url = URL(string: rawURL) else { continue }
            do {
                let (data, _) = try await URLSession.shared.data(from: url)
                var manifest = try JSONDecoder().decode(RepoSourceManifest.self, from: data)
                manifest.sourceURL = rawURL
                loaded.append(manifest)
            } catch {
                statusMessage = "Could not load repo \(url.host ?? rawURL): \(error.localizedDescription)"
            }
        }
        repos = loaded
    }

    func addRepoURL(_ raw: String) async throws {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), url.scheme?.hasPrefix("http") == true else {
            throw NSError(domain: "ZeroStoreRepo", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Enter a valid https:// source.json URL"
            ])
        }
        let (data, _) = try await URLSession.shared.data(from: url)
        var manifest = try JSONDecoder().decode(RepoSourceManifest.self, from: data)
        manifest.sourceURL = trimmed

        if !savedURLs.contains(trimmed) {
            savedURLs.append(trimmed)
            UserDefaults.standard.set(savedURLs, forKey: Self.savedURLsKey)
        }
        repos.removeAll { $0.sourceURL == trimmed }
        repos.insert(manifest, at: 0)
        statusMessage = "Added '\(manifest.name)' (\(manifest.apps.count) apps)"
    }

    func importUploadedRepoFile(url: URL) throws {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        let data = try Data(contentsOf: url)
        var manifest = try JSONDecoder().decode(RepoSourceManifest.self, from: data)
        manifest.sourceURL = "uploaded://\(url.lastPathComponent)"
        uploadedRepos.removeAll { $0.id == manifest.id }
        uploadedRepos.insert(manifest, at: 0)
        if let encoded = try? JSONEncoder().encode(uploadedRepos) {
            UserDefaults.standard.set(encoded, forKey: Self.uploadedManifestsKey)
        }
        repos.removeAll { $0.id == manifest.id }
        repos.insert(manifest, at: 0)
        statusMessage = "Uploaded '\(manifest.name)' (\(manifest.apps.count) apps)"
    }

    func removeRepo(_ repo: RepoSourceManifest) {
        if let src = repo.sourceURL, src.hasPrefix("uploaded://") {
            uploadedRepos.removeAll { $0.id == repo.id }
            if let encoded = try? JSONEncoder().encode(uploadedRepos) {
                UserDefaults.standard.set(encoded, forKey: Self.uploadedManifestsKey)
            }
        } else if let src = repo.sourceURL {
            savedURLs.removeAll { $0 == src }
            UserDefaults.standard.set(savedURLs, forKey: Self.savedURLsKey)
        }
        repos.removeAll { $0.id == repo.id }
    }

    func downloadIPA(for app: RepoAppEntry, specificURL: String? = nil, versionLabel: String? = nil) async throws -> URL {
        let urlStr = specificURL ?? app.effectiveDownloadURL
        guard let urlStr, let remoteURL = URL(string: urlStr) else {
            throw NSError(domain: "ZeroStoreRepo", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "App entry is missing a valid downloadURL"
            ])
        }
        downloadingAppID = app.id
        defer { downloadingAppID = nil }

        let (tempURL, _) = try await URLSession.shared.download(from: remoteURL)
        let safeName = app.name
            .replacingOccurrences(of: "/", with: "-")
            .replacingOccurrences(of: " ", with: "_")
        let ver = versionLabel ?? app.effectiveVersion
        let dest = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(safeName)-\(ver).ipa")
        try? FileManager.default.removeItem(at: dest)
        try FileManager.default.moveItem(at: tempURL, to: dest)
        return dest
    }
}

struct SourcesView: View {
    @EnvironmentObject private var service: ZeroStoreService
    @Binding var pendingExternalIPA: URL?
    @Binding var selectedTab: ZeroStoreTab

    @StateObject private var store = RepoStoreManager()
    @State private var searchQuery = ""
    @State private var selectedRepoFilter: String? = nil
    @State private var showAddRepoSheet = false
    @State private var showManageReposSheet = false
    @State private var newRepoURL = ""
    @State private var showRepoFileImporter = false
    @State private var selectedApp: RepoAppEntry?
    @State private var chosenVersion: RepoAppVersion?
    @State private var actionError: String?

    private var allApps: [(repoName: String, app: RepoAppEntry)] {
        store.repos
            .filter { selectedRepoFilter == nil || $0.id == selectedRepoFilter }
            .flatMap { repo in repo.apps.map { (repo.name, $0) } }
            .filter { pair in
                let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if q.isEmpty { return true }
                return pair.app.name.lowercased().contains(q)
                    || pair.app.bundleIdentifier.lowercased().contains(q)
                    || (pair.app.developerName?.lowercased().contains(q) ?? false)
                    || (pair.app.subtitle?.lowercased().contains(q) ?? false)
                    || (pair.app.category?.lowercased().contains(q) ?? false)
                    || pair.repoName.lowercased().contains(q)
            }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    repoQuickBar

                    if let featured = allApps.first, searchQuery.isEmpty {
                        featuredHeroCard(repoName: featured.repoName, app: featured.app)
                    }

                    if allApps.isEmpty {
                        emptyStateView
                    } else {
                        VStack(alignment: .leading, spacing: 10) {
                            Text(searchQuery.isEmpty ? "All Apps" : "Results (\(allApps.count))")
                                .font(.title3.weight(.bold))
                                .padding(.horizontal, 2)

                            ForEach(allApps, id: \.app.id) { pair in
                                appStoreRow(repoName: pair.repoName, app: pair.app)
                            }
                        }
                    }

                    if let status = store.statusMessage {
                        Text(status)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding()
            }
            .background(Color(red: 0.03, green: 0.04, blue: 0.06))
            .navigationTitle("Store")
            .searchable(text: $searchQuery, prompt: "Search apps, repos, or Bundle IDs")
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button {
                        showRepoFileImporter = true
                    } label: {
                        Label("Upload Repo", systemImage: "doc.badge.plus")
                    }
                    Menu {
                        Button {
                            showAddRepoSheet = true
                        } label: {
                            Label("Add Repo URL", systemImage: "link.badge.plus")
                        }
                        Button {
                            showRepoFileImporter = true
                        } label: {
                            Label("Upload source.json File", systemImage: "doc.badge.plus")
                        }
                        Button {
                            showManageReposSheet = true
                        } label: {
                            Label("Manage Repos (\(store.repos.count))", systemImage: "tray.full")
                        }
                    } label: {
                        Label("Repos", systemImage: "plus.circle.fill")
                    }
                }
            }
            .refreshable {
                await store.refreshAll()
            }
            .task {
                if store.repos.isEmpty {
                    await store.refreshAll()
                }
            }
            .fileImporter(
                isPresented: $showRepoFileImporter,
                allowedContentTypes: [.json],
                allowsMultipleSelection: false
            ) { result in
                if case let .success(urls) = result, let url = urls.first {
                    do {
                        try store.importUploadedRepoFile(url: url)
                    } catch {
                        actionError = error.localizedDescription
                    }
                }
            }
            .sheet(isPresented: $showAddRepoSheet) {
                addRepoSheet
            }
            .sheet(isPresented: $showManageReposSheet) {
                manageReposSheet
            }
            .sheet(item: $selectedApp) { app in
                appDetailSheet(app)
            }
            .alert("Repo Error", isPresented: Binding(
                get: { actionError != nil },
                set: { if !$0 { actionError = nil } }
            )) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(actionError ?? "")
            }
        }
    }

    private var repoQuickBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                chipButton(title: "All (\(store.repos.count))", active: selectedRepoFilter == nil) {
                    selectedRepoFilter = nil
                }
                ForEach(store.repos) { repo in
                    chipButton(title: repo.name, active: selectedRepoFilter == repo.id) {
                        selectedRepoFilter = (selectedRepoFilter == repo.id) ? nil : repo.id
                    }
                }
            }
        }
    }

    private func chipButton(title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.subheadline.weight(.semibold))
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(active ? Color.purple.opacity(0.28) : Color.white.opacity(0.06))
                .foregroundStyle(active ? Color.purple : Color.primary)
                .clipShape(Capsule())
                .overlay(
                    Capsule().stroke(active ? Color.purple.opacity(0.7) : Color.white.opacity(0.08), lineWidth: 1)
                )
        }
    }

    private func featuredHeroCard(repoName: String, app: RepoAppEntry) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("FEATURED • \(repoName.uppercased())")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.purple)
                Spacer()
                if let cat = app.category, !cat.isEmpty {
                    Text(cat.uppercased())
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.white.opacity(0.08))
                        .clipShape(Capsule())
                }
            }

            HStack(spacing: 14) {
                appIcon(urlString: app.iconURL, size: 64)
                VStack(alignment: .leading, spacing: 4) {
                    Text(app.name)
                        .font(.title3.weight(.bold))
                    Text(app.subtitle ?? app.developerName ?? app.bundleIdentifier)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer()
                getInstallButton(for: app)
            }
        }
        .padding(16)
        .background(
            LinearGradient(
                colors: [Color.purple.opacity(0.24), Color.indigo.opacity(0.10), Color.white.opacity(0.04)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        )
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .stroke(Color.purple.opacity(0.35), lineWidth: 1)
        )
        .onTapGesture {
            chosenVersion = app.allVersions.first
            selectedApp = app
        }
    }

    private func appStoreRow(repoName: String, app: RepoAppEntry) -> some View {
        HStack(spacing: 12) {
            appIcon(urlString: app.iconURL, size: 54)
            VStack(alignment: .leading, spacing: 3) {
                Text(app.name)
                    .font(.headline)
                Text(app.subtitle ?? app.developerName ?? repoName)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                HStack(spacing: 6) {
                    Text("v\(app.effectiveVersion)")
                    if let sz = app.formattedSize {
                        Text("• \(sz)")
                    }
                    Text("• \(repoName)")
                }
                .font(.caption2)
                .foregroundStyle(.tertiary)
            }
            Spacer()
            getInstallButton(for: app)
        }
        .padding(12)
        .background(Color.white.opacity(0.05))
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(Color.white.opacity(0.07), lineWidth: 1)
        )
        .contentShape(Rectangle())
        .onTapGesture {
            chosenVersion = app.allVersions.first
            selectedApp = app
        }
    }

    private func getInstallButton(for app: RepoAppEntry) -> some View {
        Button {
            Task { await handleGetAction(app, version: nil, installImmediately: service.isAuthenticated && service.tunnelConnected) }
        } label: {
            if store.downloadingAppID == app.id {
                ProgressView()
                    .padding(.horizontal, 14)
                    .padding(.vertical, 6)
            } else {
                Text("GET")
                    .font(.subheadline.weight(.bold))
                    .padding(.horizontal, 18)
                    .padding(.vertical, 7)
                    .background(Color.purple)
                    .foregroundStyle(.white)
                    .clipShape(Capsule())
            }
        }
        .disabled(store.downloadingAppID != nil || app.effectiveDownloadURL == nil)
    }

    private func appIcon(urlString: String?, size: CGFloat) -> some View {
        Group {
            if let urlString, let url = URL(string: urlString) {
                AsyncImage(url: url) { phase in
                    switch phase {
                    case .success(let image):
                        image.resizable().scaledToFill()
                    default:
                        fallbackIcon
                    }
                }
            } else {
                fallbackIcon
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.24, style: .continuous))
    }

    private var fallbackIcon: some View {
        ZStack {
            Color.purple.opacity(0.22)
            Image(systemName: "app.dashed")
                .font(.title2)
                .foregroundStyle(.purple)
        }
    }

    private var emptyStateView: some View {
        VStack(spacing: 14) {
            Image(systemName: "bag.badge.plus")
                .font(.system(size: 38))
                .foregroundStyle(.purple)
            Text("Add a Repo to Browse Apps")
                .font(.headline)
            Text("Paste any AltStore / SideStore / ZeroStore source.json URL or upload a local .json repo file.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            HStack(spacing: 12) {
                Button("Upload source.json") { showRepoFileImporter = true }
                    .buttonStyle(.bordered)
                Button("Add Repo URL") { showAddRepoSheet = true }
                    .buttonStyle(.borderedProminent)
                    .tint(.purple)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 36)
    }

    private var addRepoSheet: some View {
        NavigationStack {
            Form {
                Section("Repository Manifest URL") {
                    TextField("https://example.com/source.json", text: $newRepoURL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                Section {
                    Button("Add & Fetch Repository") {
                        Task {
                            do {
                                try await store.addRepoURL(newRepoURL)
                                newRepoURL = ""
                                showAddRepoSheet = false
                            } catch {
                                actionError = error.localizedDescription
                            }
                        }
                    }
                    .disabled(newRepoURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .navigationTitle("Add Source Repo")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { showAddRepoSheet = false }
                }
            }
        }
    }

    private var manageReposSheet: some View {
        NavigationStack {
            List {
                ForEach(store.repos) { repo in
                    HStack {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(repo.name).font(.headline)
                            Text(repo.sourceURL ?? repo.identifier ?? "")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        Spacer()
                        Text("\(repo.apps.count) apps")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.purple)
                    }
                }
                .onDelete { offsets in
                    for idx in offsets {
                        store.removeRepo(store.repos[idx])
                    }
                }
            }
            .navigationTitle("Connected Repos")
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Upload JSON") {
                        showManageReposSheet = false
                        showRepoFileImporter = true
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { showManageReposSheet = false }
                }
            }
        }
    }

    private func appDetailSheet(_ app: RepoAppEntry) -> some View {
        let activeVer = chosenVersion ?? app.allVersions.first
        return NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(spacing: 16) {
                        appIcon(urlString: app.iconURL, size: 78)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(app.name).font(.title2.weight(.bold))
                            Text(app.developerName ?? app.bundleIdentifier)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 8) {
                                Text("v\(activeVer?.version ?? app.effectiveVersion)")
                                if let sz = app.formattedSize { Text("• \(sz)") }
                            }
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }

                    HStack(spacing: 10) {
                        Button {
                            Task { await handleGetAction(app, version: activeVer, installImmediately: service.isAuthenticated && service.tunnelConnected) }
                        } label: {
                            Label(
                                service.isAuthenticated && service.tunnelConnected ? "Install Now" : "Download & Sign",
                                systemImage: "arrow.down.circle.fill"
                            )
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.purple)
                        .disabled(store.downloadingAppID != nil)

                        Button {
                            Task { await handleGetAction(app, version: activeVer, installImmediately: false) }
                        } label: {
                            Label("Customize", systemImage: "wand.and.stars")
                        }
                        .buttonStyle(.bordered)
                        .disabled(store.downloadingAppID != nil)
                    }

                    if app.allVersions.count > 1 {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Version History").font(.headline)
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 8) {
                                    ForEach(app.allVersions) { ver in
                                        let isSel = activeVer?.id == ver.id
                                        Button {
                                            chosenVersion = ver
                                        } label: {
                                            Text("v\(ver.version)")
                                                .font(.caption.weight(.semibold))
                                                .padding(.horizontal, 12)
                                                .padding(.vertical, 6)
                                                .background(isSel ? Color.purple.opacity(0.28) : Color.white.opacity(0.06))
                                                .foregroundStyle(isSel ? .purple : .primary)
                                                .clipShape(Capsule())
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let desc = app.localizedDescription, !desc.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("About").font(.headline)
                            Text(desc).font(.body).foregroundStyle(.secondary)
                        }
                    }

                    if let notes = activeVer?.localizedDescription ?? app.versionDescription,
                       !notes.isEmpty
                    {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("What's New").font(.headline)
                            Text(notes).font(.callout).foregroundStyle(.secondary)
                        }
                    }

                    if let shots = app.screenshotURLs, !shots.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 12) {
                                ForEach(shots, id: \.self) { shot in
                                    if let url = URL(string: shot) {
                                        AsyncImage(url: url) { phase in
                                            if case .success(let img) = phase {
                                                img.resizable().scaledToFit()
                                            }
                                        }
                                        .frame(height: 280)
                                        .clipShape(RoundedRectangle(cornerRadius: 14))
                                    }
                                }
                            }
                        }
                    }
                }
                .padding()
            }
            .navigationTitle(app.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { selectedApp = nil }
                }
            }
        }
    }

    private func handleGetAction(
        _ app: RepoAppEntry,
        version: RepoAppVersion?,
        installImmediately: Bool
    ) async {
        do {
            let localURL = try await store.downloadIPA(
                for: app,
                specificURL: version?.downloadURL,
                versionLabel: version?.version
            )
            selectedApp = nil
            if installImmediately {
                selectedTab = .library
                await service.signAndInstallIPA(
                    ipaURL: localURL,
                    customBundleID: nil,
                    customDisplayName: nil,
                    tweakURLs: []
                )
            } else {
                pendingExternalIPA = localURL
                selectedTab = .signer
            }
        } catch {
            actionError = error.localizedDescription
        }
    }
}
