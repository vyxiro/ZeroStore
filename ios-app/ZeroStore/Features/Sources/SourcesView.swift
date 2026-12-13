import Foundation
import RepoCore
import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct BulkRepoImportItem: Identifiable, Equatable {
    enum Status: Equatable {
        case pending
        case validating
        case added(name: String, appCount: Int)
        case duplicate
        case failed(reason: String)
    }

    let id = UUID()
    let input: String
    var status: Status = .pending

    var isFinished: Bool {
        switch status {
        case .pending, .validating: return false
        default: return true
        }
    }
}

private enum RepoFetchOutcome: Sendable {
    case success(RepoSourceManifest)
    case failure(String)
}

/// Feeds real download fractions to the Store's App Store-style progress ring.
private final class DownloadProgressObserver: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let handler: (Double) -> Void

    init(handler: @escaping (Double) -> Void) {
        self.handler = handler
    }

    func urlSession(
        _ session: URLSession,
        downloadTask: URLSessionDownloadTask,
        didWriteData bytesWritten: Int64,
        totalBytesWritten: Int64,
        totalBytesExpectedToWrite: Int64
    ) {
        guard totalBytesExpectedToWrite > 0 else { return }
        handler(min(1, max(0, Double(totalBytesWritten) / Double(totalBytesExpectedToWrite))))
    }
}

private struct CatalogItem: Identifiable {
    let id: String
    let repoID: String
    let repoName: String
    let app: RepoAppEntry
}

private enum RepoEndpoints {
    static let officialFeed = "https://vyxiro.github.io/ZeroStore/source.json"
    static let defaultCatalog = "https://vyxiro.github.io/ZeroStore/default-repos.json"
    static let fallbackDefaults = [officialFeed]
}

@MainActor
final class RepoStoreManager: ObservableObject {
    private static let savedURLsKey = "zerostore.saved_repo_urls"
    private static let disabledURLsKey = "zerostore.disabled_repo_urls"
    private static let uploadedManifestsKey = "zerostore.uploaded_repo_manifests"
    private static let defaultCatalogCacheKey = "zerostore.default_repo_catalog"
    // v3: adds LiveContainer's official AltSource to the defaults; bumping the
    // key re-seeds defaults for existing installs (merge-only, so a default the
    // user deleted comes back — that is the price of shipping new must-haves).
    private static let defaultsSeededKey = "zerostore.default_repos_seeded_v3"

    @Published var repos: [RepoSourceManifest] = []
    @Published var savedURLs: [String] = []
    @Published var disabledURLs: Set<String> = []
    @Published var defaultURLs: Set<String> = []
    @Published var isRefreshing = false
    @Published var downloadingAppID: String?
    @Published var downloadProgress: Double = 0
    @Published var installingAppID: String?
    @Published var statusMessage: String?
    @Published var bulkItems: [BulkRepoImportItem] = []
    @Published var isBulkImporting = false
    @Published private(set) var lastRefresh: Date?

    private var uploadedRepos: [RepoSourceManifest] = []
    private var hasSeededDefaults = false

    init() {
        self.savedURLs = UserDefaults.standard.stringArray(forKey: Self.savedURLsKey) ?? []
        self.disabledURLs = Set(
            UserDefaults.standard.stringArray(forKey: Self.disabledURLsKey) ?? []
        )
        self.hasSeededDefaults = UserDefaults.standard.bool(forKey: Self.defaultsSeededKey)
        self.defaultURLs = Set(
            UserDefaults.standard.stringArray(forKey: Self.defaultCatalogCacheKey) ?? []
        )

        if let data = UserDefaults.standard.data(forKey: Self.uploadedManifestsKey),
           let decoded = try? JSONDecoder().decode([RepoSourceManifest].self, from: data)
        {
            self.uploadedRepos = decoded
            self.repos = decoded
        }
    }

    // MARK: - Default catalog

    /// Seed the bundled starter list exactly once per install. Removing a
    /// default later only clears it from `savedURLs`; because the seeded flag
    /// persists, it never comes back on the next launch.
    func bootstrapDefaultsIfNeeded() async {
        guard !hasSeededDefaults else { return }
        hasSeededDefaults = true
        UserDefaults.standard.set(true, forKey: Self.defaultsSeededKey)

        var catalogue = await Self.fetchDefaultCatalog()
        if catalogue.isEmpty {
            catalogue = RepoEndpoints.fallbackDefaults.map {
                DefaultRepo(name: "ZeroStore Official Repo", url: $0)
            }
        }
        let urls = catalogue.compactMap { RepoURLTools.normalizedURLKey($0.url) }
        defaultURLs = Set(urls)
        UserDefaults.standard.set(urls, forKey: Self.defaultCatalogCacheKey)
        mergeSavedURLs(urls)
    }

    private nonisolated static func fetchDefaultCatalog() async -> [DefaultRepo] {
        guard let url = URL(string: RepoEndpoints.defaultCatalog) else { return [] }
        var request = URLRequest(url: url, timeoutInterval: 6)
        request.cachePolicy = .reloadRevalidatingCacheData
        do {
            let (data, response) = try await session().data(for: request)
            if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                return []
            }
            return DefaultRepoCatalog.parse(data: data)
        } catch {
            return []
        }
    }

    // MARK: - Refresh

    func refreshAll() async {
        guard !isRefreshing else { return }
        isRefreshing = true
        defer {
            isRefreshing = false
            lastRefresh = Date()
        }

        await bootstrapDefaultsIfNeeded()

        let activeURLs = savedURLs.filter { !disabledURLs.contains($0) }
        var loaded: [Int: RepoSourceManifest] = [:]

        await withTaskGroup(of: (Int, RepoFetchOutcome).self) { group in
            for (index, rawURL) in activeURLs.enumerated() {
                group.addTask {
                    (index, await Self.fetchManifest(rawURL))
                }
            }
            for await (index, outcome) in group {
                if case let .success(manifest) = outcome {
                    loaded[index] = manifest
                }
            }
        }

        var manifests = uploadedRepos
        var failures = 0
        for (index, _) in activeURLs.enumerated() {
            if let manifest = loaded[index] {
                manifests.append(manifest)
            } else {
                failures += 1
            }
        }
        repos = manifests

        if failures > 0 {
            statusMessage = "\(failures) repo\(failures == 1 ? "" : "s") could not be loaded"
        } else if !activeURLs.isEmpty {
            statusMessage = "Loaded \(manifests.count) repo\(manifests.count == 1 ? "" : "s")"
        }
    }

    // MARK: - Bulk import

    func importBulk(text: String) async {
        let urls = RepoURLTools.extractURLs(from: text)
        guard !urls.isEmpty else {
            statusMessage = "No valid http(s) repository URLs found."
            bulkItems = []
            return
        }

        isBulkImporting = true
        defer { isBulkImporting = false }

        bulkItems = urls.map { BulkRepoImportItem(input: $0) }

        let existing = Set(savedURLs)
            .union(uploadedRepos.compactMap(\.sourceURL))
        for index in bulkItems.indices where existing.contains(bulkItems[index].input) {
            bulkItems[index].status = .duplicate
        }

        let pending = bulkItems.indices.filter {
            if case .pending = bulkItems[$0].status { return true }
            return false
        }

        var start = 0
        while start < pending.count {
            let end = min(start + 4, pending.count)
            let chunk = Array(pending[start..<end])

            await withTaskGroup(of: (Int, RepoFetchOutcome).self) { group in
                for index in chunk {
                    let rawURL = bulkItems[index].input
                    bulkItems[index].status = .validating
                    group.addTask {
                        (index, await Self.fetchManifest(rawURL))
                    }
                }
                for await (index, outcome) in group {
                    switch outcome {
                    case let .success(manifest):
                        bulkItems[index].status = .added(
                            name: manifest.name,
                            appCount: manifest.apps.count
                        )
                        addLoadedManifest(manifest, url: bulkItems[index].input)
                    case let .failure(reason):
                        bulkItems[index].status = .failed(reason: reason)
                    }
                }
            }

            start = end
        }

        persistSavedURLs()

        let addedCount = bulkItems.filter {
            if case .added = $0.status { return true }
            return false
        }.count
        let duplicateCount = bulkItems.filter { $0.status == .duplicate }.count
        let failedCount = bulkItems.filter {
            if case .failed = $0.status { return true }
            return false
        }.count

        statusMessage = "Bulk import: \(addedCount) added, \(duplicateCount) duplicate, \(failedCount) failed"
    }

    private func addLoadedManifest(_ manifest: RepoSourceManifest, url: String) {
        disabledURLs.remove(url)
        persistDisabledURLs()

        if !savedURLs.contains(url) {
            savedURLs.append(url)
        }
        repos.removeAll { $0.sourceURL == url }
        repos.insert(manifest, at: 0)
    }

    // MARK: - Uploaded manifests

    func importUploadedRepoFile(url: URL) throws {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        let data = try Data(contentsOf: url)
        var manifest = try RepoFeedParser.parse(
            data: data,
            sourceURL: "uploaded://\(url.lastPathComponent)"
        )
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

    // MARK: - Manage repos

    func removeRepo(_ repo: RepoSourceManifest) {
        if let src = repo.sourceURL, src.hasPrefix("uploaded://") {
            uploadedRepos.removeAll { $0.id == repo.id }
            if let encoded = try? JSONEncoder().encode(uploadedRepos) {
                UserDefaults.standard.set(encoded, forKey: Self.uploadedManifestsKey)
            }
        } else if let src = repo.sourceURL {
            savedURLs.removeAll { $0 == src }
            disabledURLs.remove(src)
            persistSavedURLs()
            persistDisabledURLs()
        }
        repos.removeAll { $0.id == repo.id }
    }

    func removeSavedURL(_ url: String) {
        savedURLs.removeAll { $0 == url }
        disabledURLs.remove(url)
        persistSavedURLs()
        persistDisabledURLs()
        repos.removeAll { $0.sourceURL == url }
    }

    func setRepoEnabled(_ repo: RepoSourceManifest, enabled: Bool) {
        guard let src = repo.sourceURL, !src.hasPrefix("uploaded://") else { return }
        if enabled {
            disabledURLs.remove(src)
        } else {
            disabledURLs.insert(src)
        }
        persistDisabledURLs()
    }

    func isEnabled(_ repo: RepoSourceManifest) -> Bool {
        guard let src = repo.sourceURL, !src.hasPrefix("uploaded://") else { return true }
        return !disabledURLs.contains(src)
    }

    func isDefault(_ repo: RepoSourceManifest) -> Bool {
        guard let src = repo.sourceURL else { return false }
        return defaultURLs.contains(src)
    }

    // MARK: - Download

    func downloadIPA(
        for app: RepoAppEntry,
        specificURL: String? = nil,
        versionLabel: String? = nil
    ) async throws -> URL {
        let urlStr = specificURL ?? app.effectiveDownloadURL
        guard let urlStr, let remoteURL = URL(string: urlStr) else {
            throw NSError(domain: "ZeroStoreRepo", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "App entry is missing a valid downloadURL"
            ])
        }
        downloadingAppID = app.id
        downloadProgress = 0
        statusMessage = "Downloading \(app.name)…"
        defer {
            downloadingAppID = nil
            downloadProgress = 0
            statusMessage = nil
        }

        var request = URLRequest(url: remoteURL)
        request.timeoutInterval = 60
        request.setValue("ZeroStore/1.0 (iOS)", forHTTPHeaderField: "User-Agent")
        let observer = DownloadProgressObserver { [weak self] fraction in
            Task { @MainActor [weak self] in
                self?.downloadProgress = fraction
            }
        }

        let (tempURL, response) = try await URLSession.shared.download(
            for: request,
            delegate: observer
        )
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw NSError(domain: "ZeroStoreRepo", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "Download failed (HTTP \(http.statusCode)) for \(app.name)"
            ])
        }

        // Reject HTML error pages / redirect stubs before they reach the signer.
        let handle = try FileHandle(forReadingFrom: tempURL)
        let magic = (try? handle.read(upToCount: 4)) ?? Data()
        try? handle.close()
        guard magic == Data([0x50, 0x4B, 0x03, 0x04]) else {
            throw NSError(domain: "ZeroStoreRepo", code: 4, userInfo: [
                NSLocalizedDescriptionKey: "\(app.name) did not download as a .ipa (not a ZIP archive)"
            ])
        }

        let safeName = app.name
            .replacingOccurrences(of: "/", with: "-")
            .replacingOccurrences(of: " ", with: "_")
        let ver = versionLabel ?? app.effectiveVersion
        let dest = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(safeName)-\(ver).ipa")
        try? FileManager.default.removeItem(at: dest)
        try FileManager.default.moveItem(at: tempURL, to: dest)
        downloadProgress = 1
        return dest
    }

    // MARK: - Persistence

    private func mergeSavedURLs(_ urls: [String]) {
        for url in urls where !savedURLs.contains(url) {
            savedURLs.append(url)
        }
        persistSavedURLs()
    }

    private func persistSavedURLs() {
        UserDefaults.standard.set(savedURLs, forKey: Self.savedURLsKey)
    }

    private func persistDisabledURLs() {
        UserDefaults.standard.set(Array(disabledURLs), forKey: Self.disabledURLsKey)
    }

    // MARK: - Networking

    private nonisolated static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 6
        configuration.timeoutIntervalForResource = 10
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: configuration)
    }

    private nonisolated static func fetchManifest(_ rawURL: String) async -> RepoFetchOutcome {
        var lastError = "Unreachable"
        for candidate in RepoURLTools.fetchCandidates(for: rawURL) {
            do {
                var request = URLRequest(url: candidate, timeoutInterval: 6)
                request.cachePolicy = .reloadIgnoringLocalCacheData
                let (data, response) = try await session().data(for: request)
                if let http = response as? HTTPURLResponse,
                   !(200..<300).contains(http.statusCode)
                {
                    lastError = "HTTP \(http.statusCode)"
                    continue
                }
                // HTML pages (repo index pages, Wayback snapshots, shortener
                // interstitials) are common in pasted lists — name them.
                let contentType = (response as? HTTPURLResponse)?
                    .value(forHTTPHeaderField: "Content-Type")?.lowercased() ?? ""
                let head = String(decoding: data.prefix(200), as: UTF8.self).lowercased()
                if contentType.contains("text/html")
                    || head.contains("<!doctype html")
                    || head.contains("<html")
                {
                    lastError = "Not repo JSON (got an HTML page)"
                    continue
                }
                var manifest = try RepoFeedParser.parse(data: data, sourceURL: rawURL)
                manifest.sourceURL = rawURL
                return .success(manifest)
            } catch {
                lastError = describe(error)
            }
        }
        return .failure(lastError)
    }

    private nonisolated static func describe(_ error: Error) -> String {
        let nsError = error as NSError
        guard nsError.domain == NSURLErrorDomain else {
            return error.localizedDescription
        }
        switch nsError.code {
        case NSURLErrorTimedOut:
            return "Timed out"
        case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed:
            return "Host not found"
        case NSURLErrorCannotConnectToHost:
            return "Connection refused"
        case NSURLErrorNotConnectedToInternet:
            return "No internet connection"
        case NSURLErrorSecureConnectionFailed, NSURLErrorServerCertificateUntrusted:
            return "TLS error"
        default:
            return error.localizedDescription
        }
    }
}

struct SourcesView: View {
    @EnvironmentObject private var service: ZeroStoreService
    @Binding var pendingExternalIPA: URL?
    @Binding var selectedTab: ZeroStoreTab

    @StateObject private var store = RepoStoreManager()
    @State private var searchQuery = ""
    @State private var selectedRepoFilter: String? = nil
    @State private var selectedCategory: String? = nil
    @State private var showAddRepoSheet = false
    @State private var showManageReposSheet = false
    @State private var bulkText = ""
    @State private var showRepoFileImporter = false
    @State private var selectedApp: RepoAppEntry?
    @State private var selectedRepoName: String?
    @State private var chosenVersion: RepoAppVersion?
    @State private var actionError: String?

    private var enabledPairs: [CatalogItem] {
        store.repos
            .filter { store.isEnabled($0) }
            .filter { selectedRepoFilter == nil || $0.id == selectedRepoFilter }
            .flatMap { repo in
                repo.apps.map {
                    CatalogItem(
                        id: "\(repo.id)::\($0.id)",
                        repoID: repo.id,
                        repoName: repo.name,
                        app: $0
                    )
                }
            }
    }

    private var unavailableURLs: [String] {
        let loaded = Set(store.repos.compactMap(\.sourceURL))
        return store.savedURLs.filter { !loaded.contains($0) }
    }

    private var categories: [String] {
        var seen = Set<String>()
        var result: [String] = []
        for item in enabledPairs {
            guard let raw = item.app.category?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !raw.isEmpty,
                  seen.insert(raw.lowercased()).inserted
            else { continue }
            result.append(raw)
        }
        return result.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    private var allApps: [CatalogItem] {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return enabledPairs.filter { item in
            if let selectedCategory,
               item.app.category?.lowercased() != selectedCategory.lowercased()
            {
                return false
            }
            if query.isEmpty { return true }
            return item.app.name.lowercased().contains(query)
                || item.app.bundleIdentifier.lowercased().contains(query)
                || (item.app.developerName?.lowercased().contains(query) ?? false)
                || (item.app.subtitle?.lowercased().contains(query) ?? false)
                || (item.app.category?.lowercased().contains(query) ?? false)
                || item.repoName.lowercased().contains(query)
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    repoQuickBar

                    if !categories.isEmpty {
                        categoryQuickBar
                    }

                    // Don't repeat the same single app as both a hero and the
                    // only row in "All Apps"; it reads as an empty catalog.
                    if allApps.count > 1, searchQuery.isEmpty, let featured = allApps.first {
                        featuredHeroCard(item: featured)
                    }

                    if allApps.isEmpty {
                        if store.isRefreshing {
                            HStack(spacing: 12) {
                                ProgressView().tint(ZeroTheme.accent)
                                Text("Loading repos…")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 40)
                        } else {
                            emptyStateView
                        }
                    } else {
                        VStack(alignment: .leading, spacing: 10) {
                            Text(searchQuery.isEmpty ? "All Apps" : "Results (\(allApps.count))")
                                .font(.title3.weight(.bold))
                                .padding(.horizontal, 2)

                            ForEach(allApps) { item in
                                appStoreRow(item: item)
                            }
                        }
                    }

                    if let status = store.statusMessage {
                        Text(
                            store.downloadingAppID != nil
                                ? "\(status) \(Int(store.downloadProgress * 100))%"
                                : status
                        )
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    }
                }
                .padding()
            }
            .background(ZeroTheme.background)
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
                            bulkText = ""
                            store.bulkItems = []
                            showAddRepoSheet = true
                        } label: {
                            Label("Add Repos (Bulk Paste)", systemImage: "link.badge.plus")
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
                if store.lastRefresh == nil {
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
                let enabledRepos = store.repos.filter { store.isEnabled($0) }
                chipButton(title: "All (\(enabledRepos.count))", active: selectedRepoFilter == nil) {
                    selectedRepoFilter = nil
                }
                ForEach(enabledRepos) { repo in
                    chipButton(title: repo.name, active: selectedRepoFilter == repo.id) {
                        selectedRepoFilter = (selectedRepoFilter == repo.id) ? nil : repo.id
                    }
                }
            }
        }
    }

    private var categoryQuickBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                chipButton(title: "All Categories", active: selectedCategory == nil) {
                    selectedCategory = nil
                }
                ForEach(categories, id: \.self) { category in
                    chipButton(
                        title: category.capitalized,
                        active: selectedCategory?.lowercased() == category.lowercased()
                    ) {
                        selectedCategory = (selectedCategory?.lowercased() == category.lowercased())
                            ? nil
                            : category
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
                .background(active ? ZeroTheme.accentSoft : ZeroTheme.surface)
                .foregroundStyle(active ? ZeroTheme.accent : Color.primary)
                .clipShape(Capsule())
                .overlay(
                    Capsule().stroke(
                        active ? ZeroTheme.accent.opacity(0.6) : ZeroTheme.stroke,
                        lineWidth: 1
                    )
                )
        }
    }

    private func featuredHeroCard(item: CatalogItem) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("FEATURED • \(item.repoName.uppercased())")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(ZeroTheme.muted)
                    .lineLimit(1)
                Spacer()
                if let cat = item.app.category, !cat.isEmpty {
                    Text(cat.uppercased())
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.white.opacity(0.08))
                        .clipShape(Capsule())
                }
            }

            HStack(spacing: 14) {
                appIcon(urlString: item.app.iconURL, size: 64)
                VStack(alignment: .leading, spacing: 4) {
                    Text(item.app.name)
                        .font(.title3.weight(.bold))
                    Text(item.app.subtitle ?? item.app.developerName ?? item.app.bundleIdentifier)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer()
                getInstallButton(for: item.app)
            }
        }
        .padding(16)
        .background(
            LinearGradient(
                colors: [ZeroTheme.surfaceRaised, ZeroTheme.surface, Color.clear],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        )
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .stroke(ZeroTheme.stroke, lineWidth: 1)
        )
        .contentShape(Rectangle())
        .onTapGesture {
            openDetails(for: item)
        }
    }

    private func appStoreRow(item: CatalogItem) -> some View {
        HStack(spacing: 12) {
            appIcon(urlString: item.app.iconURL, size: 54)
            VStack(alignment: .leading, spacing: 3) {
                Text(item.app.name)
                    .font(.headline)
                    .lineLimit(1)
                Text(item.app.subtitle ?? item.app.developerName ?? item.repoName)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Text(versionAndSize(for: item.app))
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
                Text(item.repoName)
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(ZeroTheme.accentSoft)
                    .foregroundStyle(ZeroTheme.accent)
                    .clipShape(Capsule())
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            Spacer()
            getInstallButton(for: item.app)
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
            openDetails(for: item)
        }
    }

    private func versionAndSize(for app: RepoAppEntry) -> String {
        if let size = app.formattedSize {
            return "v\(app.effectiveVersion) · \(size)"
        }
        return "v\(app.effectiveVersion)"
    }

    private func openDetails(for item: CatalogItem) {
        chosenVersion = item.app.allVersions.first
        selectedRepoName = item.repoName
        selectedApp = item.app
    }

    private func getInstallButton(for app: RepoAppEntry) -> some View {
        Button {
            Task {
                await handleGetAction(
                    app,
                    version: nil,
                    installImmediately: service.canInstallDirectly
                )
            }
        } label: {
            if store.downloadingAppID == app.id {
                ZStack {
                    Circle()
                        .stroke(ZeroTheme.stroke, lineWidth: 3)
                    Circle()
                        .trim(from: 0, to: max(0.04, store.downloadProgress))
                        .stroke(
                            ZeroTheme.accent,
                            style: StrokeStyle(lineWidth: 3, lineCap: .round)
                        )
                        .rotationEffect(.degrees(-90))
                        .animation(.easeOut(duration: 0.2), value: store.downloadProgress)
                    Image(systemName: "arrow.down")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(ZeroTheme.accent)
                }
                .frame(width: 30, height: 30)
                .padding(.horizontal, 6)
                .padding(.vertical, 3)
                .accessibilityLabel("Downloading \(Int(store.downloadProgress * 100)) percent")
            } else if store.installingAppID == app.id {
                ZStack {
                    Circle()
                        .stroke(ZeroTheme.stroke, lineWidth: 3)
                    Circle()
                        .trim(from: 0, to: max(0.04, service.progressPercent))
                        .stroke(
                            ZeroTheme.accent,
                            style: StrokeStyle(lineWidth: 3, lineCap: .round)
                        )
                        .rotationEffect(.degrees(-90))
                        .animation(.easeOut(duration: 0.2), value: service.progressPercent)
                    Image(systemName: "hammer.fill")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(ZeroTheme.accent)
                }
                .frame(width: 30, height: 30)
                .padding(.horizontal, 6)
                .padding(.vertical, 3)
                .accessibilityLabel("Installing")
            } else {
                Text("GET")
                    .font(.subheadline.weight(.bold))
                    .padding(.horizontal, 18)
                    .padding(.vertical, 7)
                    .background(ZeroTheme.accent)
                    .foregroundStyle(ZeroTheme.onAccent)
                    .clipShape(Capsule())
            }
        }
        .disabled(
            store.downloadingAppID != nil
                || store.installingAppID != nil
                || app.effectiveDownloadURL == nil
        )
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
            ZeroTheme.surface
            Image(systemName: "app.dashed")
                .font(.title2)
                .foregroundStyle(ZeroTheme.muted)
        }
    }

    private var emptyStateView: some View {
        VStack(spacing: 14) {
            Image(systemName: "bag.badge.plus")
                .font(.system(size: 38))
                .foregroundStyle(ZeroTheme.muted)
            Text("Add a Repo to Browse Apps")
                .font(.headline)
            Text("Paste any AltStore / SideStore / Scarlet / KSign source URL, or bulk-paste a whole list at once.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            HStack(spacing: 12) {
                Button("Upload source.json") { showRepoFileImporter = true }
                    .buttonStyle(.bordered)
                Button("Add Repo URLs") {
                    bulkText = ""
                    store.bulkItems = []
                    showAddRepoSheet = true
                }
                .buttonStyle(PrimaryMonoButtonStyle())
                
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 36)
    }

    private var addRepoSheet: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Paste one or many repo URLs. Newlines, commas, and spaces all work.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    ZStack(alignment: .topLeading) {
                        if bulkText.isEmpty {
                            Text("https://example.com/source.json\nhttps://another.example.com/repo.json")
                                .font(.body)
                                .foregroundStyle(.tertiary)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 10)
                        }
                        TextEditor(text: $bulkText)
                            .frame(minHeight: 170)
                            .scrollContentBackground(.hidden)
                            .padding(4)
                    }
                    .background(Color.white.opacity(0.05))
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .stroke(Color.white.opacity(0.08), lineWidth: 1)
                    )

                    HStack(spacing: 12) {
                        Button {
                            if let pasted = UIPasteboard.general.string {
                                bulkText = pasted
                            }
                        } label: {
                            Label("Paste", systemImage: "doc.on.clipboard")
                        }
                        .buttonStyle(.bordered)

                        Button {
                            Task { await store.importBulk(text: bulkText) }
                        } label: {
                            if store.isBulkImporting {
                                ProgressView()
                                    .padding(.horizontal, 10)
                            } else {
                                Label("Import \(RepoURLTools.extractURLs(from: bulkText).count) URL(s)", systemImage: "arrow.down.circle")
                            }
                        }
                        .buttonStyle(PrimaryMonoButtonStyle())
                        
                        .disabled(store.isBulkImporting || RepoURLTools.extractURLs(from: bulkText).isEmpty)
                    }

                    if !store.bulkItems.isEmpty {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Results")
                                .font(.headline)
                            ForEach(store.bulkItems) { item in
                                bulkResultRow(item)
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
            .background(ZeroTheme.background)
            .navigationTitle("Add Repos")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { showAddRepoSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { showAddRepoSheet = false }
                        .disabled(store.isBulkImporting)
                }
            }
        }
    }

    private func bulkResultRow(_ item: BulkRepoImportItem) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: bulkIcon(item.status))
                .foregroundStyle(bulkColor(item.status))
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.input)
                    .font(.caption)
                    .lineLimit(1)
                    .foregroundStyle(.secondary)
                Text(bulkText(item.status))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(bulkColor(item.status))
            }
            Spacer()
        }
        .padding(10)
        .background(Color.white.opacity(0.04))
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private func bulkIcon(_ status: BulkRepoImportItem.Status) -> String {
        switch status {
        case .pending: return "clock"
        case .validating: return "arrow.triangle.2.circlepath"
        case .added: return "checkmark.circle.fill"
        case .duplicate: return "equal.circle"
        case .failed: return "xmark.octagon.fill"
        }
    }

    private func bulkColor(_ status: BulkRepoImportItem.Status) -> Color {
        switch status {
        case .pending, .validating: return .secondary
        case .added: return .green
        case .duplicate: return .orange
        case .failed: return .red
        }
    }

    private func bulkText(_ status: BulkRepoImportItem.Status) -> String {
        switch status {
        case .pending: return "Queued"
        case .validating: return "Checking…"
        case let .added(name, count): return "Added \(name) (\(count) apps)"
        case .duplicate: return "Already added"
        case let .failed(reason): return "Failed: \(reason)"
        }
    }

    private var manageReposSheet: some View {
        NavigationStack {
            List {
                Section("Repos") {
                    ForEach(store.repos) { repo in
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(repo.name).font(.headline)
                                    if store.isDefault(repo) {
                                        Text("DEFAULT")
                                            .font(.caption2.weight(.bold))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(ZeroTheme.accentSoft)
                                            .foregroundStyle(ZeroTheme.accent)
                                            .clipShape(Capsule())
                                    }
                                }
                                Text(repo.sourceURL ?? repo.identifier ?? "")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Text("\(repo.apps.count) apps")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(ZeroTheme.muted)
                            Toggle(
                                "",
                                isOn: Binding(
                                    get: { store.isEnabled(repo) },
                                    set: { store.setRepoEnabled(repo, enabled: $0) }
                                )
                            )
                            .labelsHidden()
                            .disabled(repo.sourceURL?.hasPrefix("uploaded://") == true)
                        }
                    }
                    .onDelete { offsets in
                        for index in offsets {
                            store.removeRepo(store.repos[index])
                        }
                    }
                }

                if !unavailableURLs.isEmpty {
                    Section("Unavailable") {
                        ForEach(unavailableURLs, id: \.self) { url in
                            HStack {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.orange)
                                Text(url)
                                    .font(.caption)
                                    .lineLimit(1)
                            }
                        }
                        .onDelete { offsets in
                            for index in offsets {
                                store.removeSavedURL(unavailableURLs[index])
                            }
                        }
                    }
                }

                Section {
                    Text("Defaults are seeded once and cached locally. Turn one off or delete it and it will not come back on the next launch.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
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
                                if let size = app.formattedSize { Text("• \(size)") }
                            }
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }

                    HStack(spacing: 10) {
                        Button {
                            Task {
                                await handleGetAction(
                                    app,
                                    version: activeVer,
                                    installImmediately: service.canInstallDirectly
                                )
                            }
                        } label: {
                            Label(
                                service.canInstallDirectly
                                    ? "Install Now"
                                    : "Download & Sign",
                                systemImage: "arrow.down.circle.fill"
                            )
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(PrimaryMonoButtonStyle())
                        
                        .disabled(store.downloadingAppID != nil || store.installingAppID != nil)

                        Button {
                            Task {
                                await handleGetAction(
                                    app,
                                    version: activeVer,
                                    installImmediately: false
                                )
                            }
                        } label: {
                            Label("Open in Signer", systemImage: "wand.and.stars")
                        }
                        .buttonStyle(.bordered)
                        .disabled(store.downloadingAppID != nil || store.installingAppID != nil)
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        LabeledContent("Bundle ID", value: app.bundleIdentifier)
                        LabeledContent("Version", value: activeVer?.version ?? app.effectiveVersion)
                        if let size = app.formattedSize {
                            LabeledContent("Size", value: size)
                        }
                        if let minOS = activeVer?.minOSVersion ?? app.effectiveMinOSVersion {
                            LabeledContent("Minimum iOS", value: minOS)
                        }
                        if let selectedRepoName {
                            LabeledContent("Source", value: selectedRepoName)
                        }
                    }
                    .font(.callout)
                    .padding(14)
                    .background(Color.white.opacity(0.05))
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))

                    if app.allVersions.count > 1 {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Version History").font(.headline)
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 8) {
                                    ForEach(app.allVersions) { ver in
                                        let isSelected = activeVer?.id == ver.id
                                        Button {
                                            chosenVersion = ver
                                        } label: {
                                            Text("v\(ver.version)")
                                                .font(.caption.weight(.semibold))
                                                .padding(.horizontal, 12)
                                                .padding(.vertical, 6)
                                                .background(
                                                    isSelected
                                                        ? ZeroTheme.accentSoft
                                                        : ZeroTheme.surface
                                                )
                                                .foregroundStyle(isSelected ? ZeroTheme.accent : Color.primary)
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
                                            if case let .success(image) = phase {
                                                image.resizable().scaledToFit()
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
        service.signerErrorMessage = nil
        do {
            let localURL = try await store.downloadIPA(
                for: app,
                specificURL: version?.downloadURL,
                versionLabel: version?.version
            )
            selectedApp = nil
            if installImmediately {
                store.installingAppID = app.id
                selectedTab = .library
                await service.signAndInstallIPA(
                    ipaURL: localURL,
                    customBundleID: nil,
                    customDisplayName: nil,
                    tweakURLs: []
                )
                store.installingAppID = nil
            } else {
                pendingExternalIPA = localURL
                selectedTab = .signer
            }
        } catch {
            store.installingAppID = nil
            actionError = error.localizedDescription
        }
    }
}
