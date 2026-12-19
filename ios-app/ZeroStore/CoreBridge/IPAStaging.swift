import Foundation

/// Materializes picked/downloaded IPAs and rejects placeholders or non-ZIP
/// responses before any signing work starts.
enum IPAStaging {
    enum ValidationError: LocalizedError {
        case unreadable(String)
        case tooSmall(Int)
        case invalidZipHeader

        var errorDescription: String? {
            switch self {
            case let .unreadable(reason):
                return "IPA could not be read: \(reason)"
            case let .tooSmall(size):
                return "IPA is only \(size) bytes (likely an iCloud placeholder or empty download)."
            case .invalidZipHeader:
                return "Downloaded file is not an IPA/ZIP (missing PK header; the server may have returned HTML)."
            }
        }
    }

    /// Copies an IPA into ZeroStore's staging directory while a security-scoped
    /// URL is still accessible. Coordinated reads force ubiquitous (iCloud Drive)
    /// documents to materialize instead of returning a dataless placeholder.
    static func stageIPA(
        at source: URL,
        to directory: URL? = nil,
        fileName: String? = nil
    ) throws -> URL {
        let accessed = source.startAccessingSecurityScopedResource()
        defer { if accessed { source.stopAccessingSecurityScopedResource() } }

        let values = try? source.resourceValues(forKeys: [.isUbiquitousItemKey])
        if values?.isUbiquitousItem == true {
            try? FileManager.default.startDownloadingUbiquitousItem(at: source)
        }

        let destinationDirectory = directory ?? FileManager.default.temporaryDirectory
            .appendingPathComponent("zerostore_staging", isDirectory: true)
        try FileManager.default.createDirectory(
            at: destinationDirectory,
            withIntermediateDirectories: true
        )

        var coordinatorError: NSError?
        var outcome: Result<URL, Error>?
        NSFileCoordinator().coordinate(
            readingItemAt: source,
            options: [],
            error: &coordinatorError
        ) { coordinatedURL in
            outcome = Result {
                try copyValidatedIPA(
                    from: coordinatedURL,
                    to: destinationDirectory,
                    fileName: fileName ?? source.lastPathComponent
                )
            }
        }
        if let coordinatorError { throw coordinatorError }
        return try (outcome ?? .failure(ValidationError.unreadable("coordinated read failed"))).get()
    }

    static func validateIPA(at url: URL) throws {
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        let size = (attributes[.size] as? NSNumber)?.intValue ?? 0
        guard size >= 128 else { throw ValidationError.tooSmall(size) }

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let header = try handle.read(upToCount: 4) ?? Data()
        guard header.count == 4, header == Data([0x50, 0x4B, 0x03, 0x04]) else {
            throw ValidationError.invalidZipHeader
        }
    }

    private static func copyValidatedIPA(
        from source: URL,
        to directory: URL,
        fileName: String
    ) throws -> URL {
        let safeName = fileName.replacingOccurrences(of: "/", with: "-")
        let destination = directory.appendingPathComponent(
            "\(UUID().uuidString)-\(safeName)",
            isDirectory: false
        )
        try FileManager.default.copyItem(at: source, to: destination)
        do {
            try validateIPA(at: destination)
            return destination
        } catch {
            try? FileManager.default.removeItem(at: destination)
            throw error
        }
    }
}
