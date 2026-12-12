import Foundation

// MARK: - Coding helpers

struct AnyCodingKey: CodingKey {
    var stringValue: String
    var intValue: Int?

    init(_ string: String) {
        self.stringValue = string
        self.intValue = nil
    }

    init?(stringValue: String) {
        self.stringValue = stringValue
        self.intValue = nil
    }

    init?(intValue: Int) {
        self.stringValue = String(intValue)
        self.intValue = intValue
    }
}

private struct Failable<Value: Decodable>: Decodable {
    let value: Value?

    init(from decoder: Decoder) throws {
        value = try? Value(from: decoder)
    }
}

private extension KeyedDecodingContainer where Key == AnyCodingKey {
    func firstString(_ names: String...) -> String? {
        for name in names {
            let decoded: String? = try? decodeIfPresent(String.self, forKey: AnyCodingKey(name))
            if let value = decoded?.trimmingCharacters(in: .whitespacesAndNewlines),
               !value.isEmpty
            {
                return value
            }
        }
        return nil
    }

    func firstInt64(_ names: String...) -> Int64? {
        for name in names {
            let key = AnyCodingKey(name)
            if let value: Int64 = try? decodeIfPresent(Int64.self, forKey: key) {
                return value
            }
            if let value: Int = try? decodeIfPresent(Int.self, forKey: key) {
                return Int64(value)
            }
            if let value: Double = try? decodeIfPresent(Double.self, forKey: key) {
                return Int64(value)
            }
            if let raw: String = try? decodeIfPresent(String.self, forKey: key),
               let parsed = RepoByteCount.parse(raw)
            {
                return parsed
            }
        }
        return nil
    }

    func lossyArray<Value: Decodable>(_ type: Value.Type, keys: [String]) -> [Value]? {
        for key in keys {
            let wrapped: [Failable<Value>]? = try? decodeIfPresent(
                [Failable<Value>].self,
                forKey: AnyCodingKey(key)
            )
            if let wrapped {
                return wrapped.compactMap(\.value)
            }
        }
        return nil
    }
}

enum RepoByteCount {
    static func parse(_ raw: String) -> Int64? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let pattern = #"([0-9]+(?:[.,][0-9]+)?)\s*([kmgt]?i?b)?"#
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]),
              let match = regex.firstMatch(in: trimmed, range: NSRange(trimmed.startIndex..., in: trimmed)),
              let numberRange = Range(match.range(at: 1), in: trimmed)
        else {
            return Int64(trimmed)
        }

        let numberText = String(trimmed[numberRange]).replacingOccurrences(of: ",", with: ".")
        guard let number = Double(numberText) else { return nil }

        var unit = "b"
        if match.range(at: 2).location != NSNotFound,
           let unitRange = Range(match.range(at: 2), in: trimmed)
        {
            unit = String(trimmed[unitRange]).lowercased()
        }

        let multiplier: Double
        switch unit {
        case "kb", "kib": multiplier = 1024
        case "mb", "mib": multiplier = 1024 * 1024
        case "gb", "gib": multiplier = 1024 * 1024 * 1024
        case "tb", "tib": multiplier = 1024 * 1024 * 1024 * 1024
        default: multiplier = 1
        }

        return Int64(number * multiplier)
    }
}

// MARK: - Feed model

public struct RepoSourceManifest: Codable, Identifiable, Hashable, Sendable {
    public var id: String { sourceURL ?? identifier ?? name }

    public let name: String
    public let identifier: String?
    public let subtitle: String?
    public let description: String?
    public let iconURL: String?
    public let headerURL: String?
    public let website: String?
    public let tintColor: String?
    public var sourceURL: String?
    public let apps: [RepoAppEntry]

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: AnyCodingKey.self)

        let identifier = container.firstString("identifier", "id", "repoIdentifier")
        self.identifier = identifier
        self.name = container.firstString("name", "title")
            ?? identifier
            ?? "Untitled Repo"
        self.subtitle = container.firstString("subtitle", "summary")
        self.description = container.firstString("description", "localizedDescription")
        self.iconURL = container.firstString("iconURL", "iconUrl", "icon")
        self.headerURL = container.firstString("headerURL", "headerUrl", "banner")
        self.website = container.firstString("website", "homepage")
        self.tintColor = container.firstString("tintColor")
        self.sourceURL = container.firstString("sourceURL", "sourceUrl", "url")

        var apps = container.lossyArray(RepoAppEntry.self, keys: ["apps", "tweaks", "items"]) ?? []
        if apps.isEmpty,
           let nested = try? container.nestedContainer(keyedBy: AnyCodingKey.self, forKey: AnyCodingKey("data"))
        {
            apps = nested.lossyArray(RepoAppEntry.self, keys: ["apps", "tweaks", "items"]) ?? []
        }
        self.apps = apps
    }
}

public struct RepoAppVersion: Codable, Hashable, Identifiable, Sendable {
    public var id: String { "\(version)::\(downloadURL ?? "")" }

    public let version: String
    public let date: String?
    public let localizedDescription: String?
    public let downloadURL: String?
    public let size: Int64?
    public let minOSVersion: String?
    public let sha256: String?

    public init(
        version: String,
        date: String? = nil,
        localizedDescription: String? = nil,
        downloadURL: String? = nil,
        size: Int64? = nil,
        minOSVersion: String? = nil,
        sha256: String? = nil
    ) {
        self.version = version
        self.date = date
        self.localizedDescription = localizedDescription
        self.downloadURL = downloadURL
        self.size = size
        self.minOSVersion = minOSVersion
        self.sha256 = sha256
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: AnyCodingKey.self)
        guard let version = container.firstString("version", "versionString", "buildVersion") else {
            throw DecodingError.dataCorrupted(.init(
                codingPath: decoder.codingPath,
                debugDescription: "Version entry is missing a version string"
            ))
        }
        self.version = version
        self.date = container.firstString("date", "versionDate", "releasedAt")
        self.localizedDescription = container.firstString(
            "localizedDescription",
            "description",
            "versionDescription",
            "notes"
        )
        self.downloadURL = container.firstString("downloadURL", "downloadUrl", "download", "down", "url")
        self.size = container.firstInt64("size", "fileSize")
        self.minOSVersion = container.firstString("minOSVersion", "minimumOSVersion", "minOS")
        self.sha256 = container.firstString("sha256", "hash")
    }
}

public struct RepoAppEntry: Codable, Identifiable, Hashable, Sendable {
    public var id: String { "\(bundleIdentifier)::\(effectiveVersion)" }

    public let name: String
    public let bundleIdentifier: String
    public let developerName: String?
    public let subtitle: String?
    public let localizedDescription: String?
    public let iconURL: String?
    public let tintColor: String?
    public let category: String?
    public let version: String?
    public let versionDescription: String?
    public let downloadURL: String?
    public let size: Int64?
    public let screenshotURLs: [String]?
    public let versions: [RepoAppVersion]?

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: AnyCodingKey.self)
        guard let name = container.firstString("name", "title", "displayName"),
              let bundleIdentifier = container.firstString(
                  "bundleIdentifier",
                  "bundleID",
                  "bundleId",
                  "CFBundleIdentifier",
                  "packageIdentifier"
              )
        else {
            throw DecodingError.dataCorrupted(.init(
                codingPath: decoder.codingPath,
                debugDescription: "App entry is missing a name or bundle identifier"
            ))
        }

        self.name = name
        self.bundleIdentifier = bundleIdentifier
        self.developerName = container.firstString("developerName", "developer", "author")
        self.subtitle = container.firstString("subtitle", "summary", "tagline")
        self.localizedDescription = container.firstString(
            "localizedDescription",
            "description",
            "fullDescription"
        )
        self.iconURL = container.firstString("iconURL", "iconUrl", "icon", "image")
        self.tintColor = container.firstString("tintColor")
        self.category = container.firstString("category", "section")
        self.version = container.firstString("version", "versionString")
        self.versionDescription = container.firstString("versionDescription", "releaseNotes", "notes")
        self.downloadURL = container.firstString("downloadURL", "downloadUrl", "download", "down", "url")
        self.size = container.firstInt64("size", "fileSize")

        var shots: [String]?
        if let raw = try? container.decodeIfPresent([String].self, forKey: AnyCodingKey("screenshots")) {
            shots = raw
        } else if let raw = try? container.decodeIfPresent([String].self, forKey: AnyCodingKey("screenshotURLs")) {
            shots = raw
        }
        self.screenshotURLs = shots

        let decodedVersions = container.lossyArray(
            RepoAppVersion.self,
            keys: ["versions", "releases", "builds"]
        )
        self.versions = (decodedVersions?.isEmpty == false) ? decodedVersions : nil
    }

    public var effectiveVersion: String {
        if let version, !version.isEmpty { return version }
        return versions?.first?.version ?? "1.0"
    }

    public var effectiveDownloadURL: String? {
        if let downloadURL, !downloadURL.isEmpty { return downloadURL }
        return versions?.first?.downloadURL
    }

    public var effectiveSizeBytes: Int64? {
        size ?? versions?.first?.size
    }

    public var effectiveMinOSVersion: String? {
        versions?.first?.minOSVersion
    }

    public var formattedSize: String? {
        guard let bytes = effectiveSizeBytes, bytes > 0 else { return nil }
        let formatter = ByteCountFormatter()
        formatter.countStyle = .file
        return formatter.string(fromByteCount: bytes)
    }

    public var allVersions: [RepoAppVersion] {
        if let versions, !versions.isEmpty { return versions }
        return [
            RepoAppVersion(
                version: effectiveVersion,
                date: nil,
                localizedDescription: versionDescription,
                downloadURL: effectiveDownloadURL,
                size: effectiveSizeBytes,
                minOSVersion: nil,
                sha256: nil
            )
        ]
    }
}

// MARK: - Feed parser

public enum RepoFeedParser {
    public static func parse(data: Data, sourceURL: String? = nil) throws -> RepoSourceManifest {
        if var manifest = try? JSONDecoder().decode(RepoSourceManifest.self, from: data),
           !manifest.apps.isEmpty
        {
            if let sourceURL { manifest.sourceURL = sourceURL }
            return manifest
        }

        if var manifest = try? PropertyListDecoder().decode(RepoSourceManifest.self, from: data),
           !manifest.apps.isEmpty
        {
            if let sourceURL { manifest.sourceURL = sourceURL }
            return manifest
        }

        // Bare arrays of app objects are used by some Scarlet/KSign feeds.
        let jsonApps = (try? JSONDecoder().decode([Failable<RepoAppEntry>].self, from: data))?
            .compactMap(\.value)
        let plistApps = (try? PropertyListDecoder().decode([Failable<RepoAppEntry>].self, from: data))?
            .compactMap(\.value)
        let apps = (jsonApps?.isEmpty == false) ? jsonApps! : (plistApps ?? [])

        guard !apps.isEmpty else {
            throw DecodingError.dataCorrupted(.init(
                codingPath: [],
                debugDescription: "Not a recognized repo feed"
            ))
        }

        let host = sourceURL.flatMap(URL.init(string:))?.host
        return RepoSourceManifest.fallback(name: host ?? "Pasted Repo", apps: apps, sourceURL: sourceURL)
    }
}

public extension RepoSourceManifest {
    static func fallback(name: String, apps: [RepoAppEntry], sourceURL: String?) -> RepoSourceManifest {
        RepoSourceManifest(
            name: name,
            identifier: nil,
            subtitle: nil,
            description: nil,
            iconURL: nil,
            headerURL: nil,
            website: nil,
            tintColor: nil,
            sourceURL: sourceURL,
            apps: apps
        )
    }

    init(
        name: String,
        identifier: String?,
        subtitle: String?,
        description: String?,
        iconURL: String?,
        headerURL: String?,
        website: String?,
        tintColor: String?,
        sourceURL: String?,
        apps: [RepoAppEntry]
    ) {
        self.name = name
        self.identifier = identifier
        self.subtitle = subtitle
        self.description = description
        self.iconURL = iconURL
        self.headerURL = headerURL
        self.website = website
        self.tintColor = tintColor
        self.sourceURL = sourceURL
        self.apps = apps
    }
}

// MARK: - Default repo catalog

public struct DefaultRepo: Codable, Identifiable, Hashable, Sendable {
    public var id: String { url }
    public let name: String?
    public let url: String

    public init(name: String? = nil, url: String) {
        self.name = name
        self.url = url
    }
}

public enum DefaultRepoCatalog {
    public static func parse(data: Data) -> [DefaultRepo] {
        guard let object = try? JSONSerialization.jsonObject(with: data) else { return [] }

        if let array = object as? [Any] {
            return normalize(array)
        }
        if let dict = object as? [String: Any] {
            for key in ["repos", "feeds", "sources", "defaults"] {
                if let array = dict[key] as? [Any] {
                    return normalize(array)
                }
            }
        }
        return []
    }

    private static func normalize(_ array: [Any]) -> [DefaultRepo] {
        var seen = Set<String>()
        var result: [DefaultRepo] = []
        for item in array {
            let name: String?
            let rawURL: String?
            if let string = item as? String {
                name = nil
                rawURL = string
            } else if let dict = item as? [String: Any] {
                name = (dict["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                rawURL = (dict["url"] as? String) ?? (dict["source"] as? String)
            } else {
                continue
            }
            guard let rawURL,
                  let key = RepoURLTools.normalizedURLKey(rawURL),
                  seen.insert(key).inserted
            else {
                continue
            }
            result.append(DefaultRepo(name: name?.isEmpty == false ? name : nil, url: key))
        }
        return result
    }
}

// MARK: - URL extraction

public enum RepoURLTools {
    private static let trailingPunctuation = CharacterSet(charactersIn: ".,;:!?)]}>'\"`")

    /// Extracts every HTTP(S) URL from free-form pasted text. Accepts newlines,
    /// commas, semicolons and whitespace as separators, strips trailing
    /// punctuation, and removes duplicates while preserving input order.
    public static func extractURLs(from text: String) -> [String] {
        let pattern = #"https?://[^\s,;<>"'`]+"#
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
            return []
        }

        let nsText = text as NSString
        let matches = regex.matches(in: text, range: NSRange(location: 0, length: nsText.length))

        var seen = Set<String>()
        var result: [String] = []
        for match in matches {
            var raw = nsText.substring(with: match.range)
            while let last = raw.unicodeScalars.last, trailingPunctuation.contains(last) {
                raw.removeLast()
            }
            guard let key = normalizedURLKey(raw), seen.insert(key).inserted else { continue }
            result.append(key)
        }
        return result
    }

    /// Canonical key used to detect duplicates: lowercased scheme/host, no
    /// trailing slash, no fragment.
    public static func normalizedURLKey(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              var components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host,
              !host.isEmpty
        else {
            return nil
        }

        components.scheme = scheme
        components.host = host.lowercased()
        components.fragment = nil

        guard var value = components.string else { return nil }
        while value.hasSuffix("/") {
            value.removeLast()
        }
        return value
    }

    /// Candidate URLs to try when fetching. Plain-HTTP sources are upgraded to
    /// HTTPS first and fall back to the original URL only when that fails.
    public static func fetchCandidates(for url: String) -> [URL] {
        guard let primary = URL(string: url) else { return [] }
        guard primary.scheme?.lowercased() == "http",
              var components = URLComponents(url: primary, resolvingAgainstBaseURL: false)
        else {
            return [primary]
        }
        components.scheme = "https"
        guard let upgraded = components.url, upgraded != primary else { return [primary] }
        return [upgraded, primary]
    }
}
