import Compression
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

    /// Packs a running `.app` bundle (e.g. `Bundle.main.bundleURL`) into a valid
    /// uncompressed `.ipa` (`Payload/<App>.app/...`) preserving POSIX permissions
    /// so ZeroStore can refresh itself even if it was bootstrapped over USB
    /// without a pre-cached copy in `Documents/SignedApps/`.
    static func packInstalledAppBundle(appURL: URL, to destinationURL: URL) throws {
        let fm = FileManager.default
        let parent = destinationURL.deletingLastPathComponent()
        try fm.createDirectory(at: parent, withIntermediateDirectories: true)

        let tmpURL = parent.appendingPathComponent("tmp-self-\(UUID().uuidString).ipa")
        try? fm.removeItem(at: tmpURL)
        guard fm.createFile(atPath: tmpURL.path, contents: nil) else {
            throw ValidationError.unreadable("could not create temporary archive")
        }

        let outHandle: FileHandle
        do {
            outHandle = try FileHandle(forWritingTo: tmpURL)
        } catch {
            try? fm.removeItem(at: tmpURL)
            throw error
        }

        do {
            let appName = appURL.lastPathComponent
            let rootPath = appURL.standardizedFileURL.path
            guard let enumerator = fm.enumerator(
                at: appURL,
                includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey],
                options: []
            ) else {
                throw ValidationError.unreadable("could not enumerate \(appURL.path)")
            }

            var centralRecords: [(nameData: Data, crc: UInt32, size: UInt32, offset: UInt32, externalAttr: UInt32)] = []
            var offset: UInt64 = 0

            func writeLE16(_ value: UInt16, to data: inout Data) {
                var v = value.littleEndian
                withUnsafeBytes(of: &v) { data.append(contentsOf: $0) }
            }

            func writeLE32(_ value: UInt32, to data: inout Data) {
                var v = value.littleEndian
                withUnsafeBytes(of: &v) { data.append(contentsOf: $0) }
            }

            func appendBytes(_ data: Data) throws {
                try outHandle.write(contentsOf: data)
                offset += UInt64(data.count)
            }

            for case let itemURL as URL in enumerator {
                let stdPath = itemURL.standardizedFileURL.path
                guard stdPath.hasPrefix(rootPath + "/") else { continue }
                let relPath = String(stdPath.dropFirst(rootPath.count + 1))

                // Skip stale signature directory; `apple-codesign` re-signs cleanly.
                if relPath == "_CodeSignature" || relPath.hasPrefix("_CodeSignature/") {
                    enumerator.skipDescendants()
                    continue
                }

                let values = try itemURL.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey])
                if values.isSymbolicLink == true {
                    continue
                }
                if values.isDirectory == true {
                    continue
                }
                guard values.isRegularFile == true else {
                    continue
                }

                if offset > UInt64(UInt32.max - 1024) {
                    throw ValidationError.unreadable("bundle exceeds 4 GiB ZIP32 limit")
                }

                let zipEntryName = "Payload/\(appName)/\(relPath)"
                let nameData = Data(zipEntryName.utf8)
                let attrs = try? fm.attributesOfItem(atPath: itemURL.path)
                let posixPerm = (attrs?[.posixPermissions] as? NSNumber)?.uint16Value ?? 0o644
                let externalAttr = UInt32(0o100000 | (posixPerm & 0o777)) << 16

                let fileData: Data = try autoreleasepool {
                    try Data(contentsOf: itemURL, options: .mappedIfSafe)
                }
                let crc = crc32IEEE(fileData)
                let fileSize = UInt32(fileData.count)
                let localHeaderOffset = UInt32(offset)

                var lfh = Data(capacity: 30 + nameData.count)
                writeLE32(0x0403_4B50, to: &lfh)
                writeLE16(20, to: &lfh)          // version needed
                writeLE16(0x0800, to: &lfh)      // UTF-8 filename flag
                writeLE16(0, to: &lfh)           // compression: STORE
                writeLE16(0, to: &lfh)           // mod time
                writeLE16(0x5821, to: &lfh)      // mod date
                writeLE32(crc, to: &lfh)
                writeLE32(fileSize, to: &lfh)
                writeLE32(fileSize, to: &lfh)
                writeLE16(UInt16(nameData.count), to: &lfh)
                writeLE16(0, to: &lfh)           // extra length
                lfh.append(nameData)

                try appendBytes(lfh)
                try appendBytes(fileData)

                centralRecords.append((nameData, crc, fileSize, localHeaderOffset, externalAttr))
            }

            let cdStart = UInt32(offset)
            var cdData = Data()
            for rec in centralRecords {
                writeLE32(0x0201_4B50, to: &cdData)
                writeLE16(0x0314, to: &cdData)   // Unix + v2.0
                writeLE16(20, to: &cdData)       // version needed
                writeLE16(0x0800, to: &cdData)   // UTF-8 flag
                writeLE16(0, to: &cdData)        // STORE
                writeLE16(0, to: &cdData)        // mod time
                writeLE16(0x5821, to: &cdData)   // mod date
                writeLE32(rec.crc, to: &cdData)
                writeLE32(rec.size, to: &cdData)
                writeLE32(rec.size, to: &cdData)
                writeLE16(UInt16(rec.nameData.count), to: &cdData)
                writeLE16(0, to: &cdData)        // extra length
                writeLE16(0, to: &cdData)        // comment length
                writeLE16(0, to: &cdData)        // disk start
                writeLE16(0, to: &cdData)        // internal attrs
                writeLE32(rec.externalAttr, to: &cdData)
                writeLE32(rec.offset, to: &cdData)
                cdData.append(rec.nameData)
            }
            let cdSize = UInt32(cdData.count)
            try appendBytes(cdData)

            var eocd = Data(capacity: 22)
            writeLE32(0x0605_4B50, to: &eocd)
            writeLE16(0, to: &eocd)
            writeLE16(0, to: &eocd)
            let count16 = UInt16(min(centralRecords.count, Int(UInt16.max)))
            writeLE16(count16, to: &eocd)
            writeLE16(count16, to: &eocd)
            writeLE32(cdSize, to: &eocd)
            writeLE32(cdStart, to: &eocd)
            writeLE16(0, to: &eocd)
            try appendBytes(eocd)

            try outHandle.close()
            try validateIPA(at: tmpURL)
            try? fm.removeItem(at: destinationURL)
            try fm.moveItem(at: tmpURL, to: destinationURL)
        } catch {
            try? outHandle.close()
            try? fm.removeItem(at: tmpURL)
            throw error
        }
    }

    /// Extracts the largest primary app icon PNG (`AppIcon*.png` / `Icon*.png`) from an `.app`
    /// bundle on disk (e.g. `Bundle.main.bundleURL`). Returns raw PNG bytes ready for `UIImage`.
    static func extractBundleIcon(fromAppBundle appURL: URL) -> Data? {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: appURL,
            includingPropertiesForKeys: [.fileSizeKey, .isRegularFileKey],
            options: [.skipsHiddenFiles]
        ) else { return nil }

        let ranked = entries
            .filter { url in
                let name = url.lastPathComponent.lowercased()
                return name.hasSuffix(".png") && (name.contains("appicon") || name.hasPrefix("icon"))
            }
            .sorted { lhs, rhs in
                let lScore = iconNameScore(lhs.lastPathComponent)
                let rScore = iconNameScore(rhs.lastPathComponent)
                if lScore != rScore { return lScore > rScore }
                let lSize = (try? lhs.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                let rSize = (try? rhs.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                return lSize > rSize
            }

        for url in ranked {
            if let data = try? Data(contentsOf: url), !data.isEmpty {
                return data
            }
        }
        return nil
    }

    /// Extracts the largest primary app icon PNG directly from an `.ipa` ZIP archive
    /// (supports both STORE and DEFLATE entries via Apple's `Compression` framework).
    static func extractAppIcon(fromIPA ipaURL: URL) -> Data? {
        guard let handle = try? FileHandle(forReadingFrom: ipaURL) else { return nil }
        defer { try? handle.close() }

        guard let fileSize = try? handle.seekToEnd(), fileSize >= 22 else { return nil }
        let searchLen = UInt64(min(fileSize, 65_557))
        let searchStart = fileSize - searchLen
        guard (try? handle.seek(toOffset: searchStart)) != nil,
              let tail = try? handle.read(upToCount: Int(searchLen)),
              tail.count >= 22 else { return nil }

        // Locate End of Central Directory (EOCD) signature 0x06054B50 from the back.
        var eocdPos: Int?
        var idx = tail.count - 22
        while idx >= 0 {
            if tail[idx] == 0x50 && tail[idx + 1] == 0x4B
                && tail[idx + 2] == 0x05 && tail[idx + 3] == 0x06
            {
                eocdPos = idx
                break
            }
            idx -= 1
        }
        guard let eocd = eocdPos else { return nil }

        func readLE16(_ data: Data, _ offset: Int) -> UInt16 {
            UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
        }
        func readLE32(_ data: Data, _ offset: Int) -> UInt32 {
            UInt32(data[offset])
                | (UInt32(data[offset + 1]) << 8)
                | (UInt32(data[offset + 2]) << 16)
                | (UInt32(data[offset + 3]) << 24)
        }

        let cdCount = Int(readLE16(tail, eocd + 10))
        let cdSize = Int(readLE32(tail, eocd + 12))
        let cdOffset = UInt64(readLE32(tail, eocd + 16))
        guard cdOffset + UInt64(cdSize) <= fileSize, cdSize > 0, cdCount > 0 else { return nil }

        guard (try? handle.seek(toOffset: cdOffset)) != nil,
              let cdData = try? handle.read(upToCount: cdSize),
              cdData.count == cdSize else { return nil }

        struct IconCandidate {
            let name: String
            let method: UInt16
            let compressedSize: Int
            let uncompressedSize: Int
            let localHeaderOffset: UInt64
            let score: Int
        }

        var candidates: [IconCandidate] = []
        var cursor = 0
        for _ in 0..<cdCount {
            guard cursor + 46 <= cdData.count,
                  readLE32(cdData, cursor) == 0x0201_4B50 else { break }

            let method = readLE16(cdData, cursor + 10)
            let compSize = Int(readLE32(cdData, cursor + 20))
            let uncompSize = Int(readLE32(cdData, cursor + 24))
            let nameLen = Int(readLE16(cdData, cursor + 28))
            let extraLen = Int(readLE16(cdData, cursor + 30))
            let commentLen = Int(readLE16(cdData, cursor + 32))
            let lfhOffset = UInt64(readLE32(cdData, cursor + 42))

            let nameStart = cursor + 46
            let nameEnd = nameStart + nameLen
            guard nameEnd <= cdData.count else { break }
            let entryName = String(data: cdData[nameStart..<nameEnd], encoding: .utf8) ?? ""
            cursor = nameEnd + extraLen + commentLen

            // Only inspect top-level PNGs directly inside Payload/<App>.app/.
            let parts = entryName.split(separator: "/")
            guard parts.count == 3,
                  parts[0] == "Payload",
                  parts[1].hasSuffix(".app") else { continue }
            let fileName = String(parts[2])
            let lower = fileName.lowercased()
            guard lower.hasSuffix(".png"),
                  lower.contains("appicon") || lower.hasPrefix("icon"),
                  (method == 0 || method == 8),
                  compSize > 0, compSize < 12 * 1024 * 1024,
                  uncompSize > 0, uncompSize < 16 * 1024 * 1024 else { continue }

            candidates.append(IconCandidate(
                name: fileName,
                method: method,
                compressedSize: compSize,
                uncompressedSize: uncompSize,
                localHeaderOffset: lfhOffset,
                score: iconNameScore(fileName)
            ))
        }

        candidates.sort {
            if $0.score != $1.score { return $0.score > $1.score }
            return $0.uncompressedSize > $1.uncompressedSize
        }

        for cand in candidates {
            guard cand.localHeaderOffset + 30 <= fileSize,
                  (try? handle.seek(toOffset: cand.localHeaderOffset)) != nil,
                  let lfh = try? handle.read(upToCount: 30),
                  lfh.count == 30,
                  readLE32(lfh, 0) == 0x0403_4B50 else { continue }

            let nameLen = Int(readLE16(lfh, 26))
            let extraLen = Int(readLE16(lfh, 28))
            let dataStart = cand.localHeaderOffset + UInt64(30 + nameLen + extraLen)
            guard dataStart + UInt64(cand.compressedSize) <= fileSize,
                  (try? handle.seek(toOffset: dataStart)) != nil,
                  let compData = try? handle.read(upToCount: cand.compressedSize),
                  compData.count == cand.compressedSize else { continue }

            if cand.method == 0 {
                return compData
            }
            if cand.method == 8, let inflated = inflateRawDeflate(compData, expectedSize: cand.uncompressedSize) {
                return inflated
            }
        }
        return nil
    }

    private static func iconNameScore(_ name: String) -> Int {
        let lower = name.lowercased()
        var score = 0
        if lower.contains("appicon") { score += 100 }
        if lower.contains("60x60") { score += 50 }
        if lower.contains("76x76") { score += 40 }
        if lower.contains("@3x") { score += 30 }
        if lower.contains("@2x") { score += 20 }
        if lower.contains("1024") || lower.contains("marketing") { score += 10 }
        return score
    }

    private static func inflateRawDeflate(_ data: Data, expectedSize: Int) -> Data? {
        let outCap = max(expectedSize, 1024)
        var output = Data(count: outCap)
        let decodedCount = output.withUnsafeMutableBytes { dstBuf in
            data.withUnsafeBytes { srcBuf -> Int in
                guard let dst = dstBuf.bindMemory(to: UInt8.self).baseAddress,
                      let src = srcBuf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                return compression_decode_buffer(
                    dst, outCap,
                    src, data.count,
                    nil,
                    COMPRESSION_ZLIB
                )
            }
        }
        guard decodedCount > 0 else { return nil }
        output.count = decodedCount
        return output
    }

    private static let crc32Table: [UInt32] = (0..<256).map { i in
        var c = UInt32(i)
        for _ in 0..<8 {
            c = (c & 1) != 0 ? (0xEDB8_8320 ^ (c >> 1)) : (c >> 1)
        }
        return c
    }

    private static func crc32IEEE(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        data.withUnsafeBytes { raw in
            for byte in raw {
                let idx = Int((crc ^ UInt32(byte)) & 0xFF)
                crc = crc32Table[idx] ^ (crc >> 8)
            }
        }
        return crc ^ 0xFFFF_FFFF
    }
}
