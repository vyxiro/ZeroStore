import Foundation
import XCTest
@testable import RepoCore

final class RepoCoreTests: XCTestCase {
    func testExtractsURLsFromMessyBulkPaste() {
        let text = """
        https://repo.example.com/source.json,
        https://second.example.com/repo.json; http://third.example.com/feed.json
        https://repo.example.com/source.json
        (https://fourth.example.com/source.json)
        """
        XCTAssertEqual(
            RepoURLTools.extractURLs(from: text),
            [
                "https://repo.example.com/source.json",
                "https://second.example.com/repo.json",
                "http://third.example.com/feed.json",
                "https://fourth.example.com/source.json",
            ]
        )
    }

    func testIgnoresNonHTTPTextAndDeduplicatesCaseAndTrailingSlash() {
        let text = "hello world ftp://example.com/x.json HTTPS://Example.COM/source.json/ https://example.com/source.json"
        XCTAssertEqual(RepoURLTools.extractURLs(from: text), ["https://example.com/source.json"])
    }

    func testUpgradesHTTPToHTTPSFirst() {
        let candidates = RepoURLTools.fetchCandidates(for: "http://example.com/source.json")
        XCTAssertEqual(candidates.first?.absoluteString, "https://example.com/source.json")
        XCTAssertEqual(candidates.last?.absoluteString, "http://example.com/source.json")
    }

    func testParsesAltStoreFeedAndSkipsMalformedApps() throws {
        let json = """
        {
          "name": "AltStore Repo",
          "identifier": "com.example.repo",
          "apps": [
            {
              "name": "Example App",
              "bundleIdentifier": "com.example.app",
              "developerName": "Example Dev",
              "subtitle": "A test app",
              "category": "utilities",
              "versions": [
                {
                  "version": "2.1.0",
                  "downloadURL": "https://example.com/app.ipa",
                  "size": 6200000,
                  "minOSVersion": "16.0"
                }
              ]
            },
            {
              "name": "Broken App"
            }
          ]
        }
        """

        let manifest = try RepoFeedParser.parse(data: Data(json.utf8), sourceURL: "https://example.com/source.json")
        XCTAssertEqual(manifest.name, "AltStore Repo")
        XCTAssertEqual(manifest.apps.count, 1)
        let app = try XCTUnwrap(manifest.apps.first)
        XCTAssertEqual(app.bundleIdentifier, "com.example.app")
        XCTAssertEqual(app.effectiveVersion, "2.1.0")
        XCTAssertEqual(app.effectiveDownloadURL, "https://example.com/app.ipa")
        XCTAssertEqual(app.effectiveSizeBytes, 6_200_000)
        XCTAssertEqual(app.effectiveMinOSVersion, "16.0")
    }

    func testParsesKSignAndScarletAliases() throws {
        let json = """
        {
          "name": "Mixed Repo",
          "apps": [
            {
              "title": "Scarlet Style",
              "bundleID": "com.example.scarlet",
              "icon": "https://example.com/icon.png",
              "version": "1.4",
              "down": "https://example.com/scarlet.ipa",
              "size": "5.9 MB"
            },
            {
              "name": "Single Version",
              "bundleId": "com.example.single",
              "url": "https://example.com/single.ipa"
            }
          ]
        }
        """

        let manifest = try RepoFeedParser.parse(data: Data(json.utf8))
        XCTAssertEqual(manifest.apps.count, 2)
        XCTAssertEqual(manifest.apps[0].name, "Scarlet Style")
        XCTAssertEqual(manifest.apps[0].bundleIdentifier, "com.example.scarlet")
        XCTAssertEqual(manifest.apps[0].effectiveVersion, "1.4")
        XCTAssertEqual(manifest.apps[0].effectiveDownloadURL, "https://example.com/scarlet.ipa")
        XCTAssertEqual(manifest.apps[0].effectiveSizeBytes, Int64(5.9 * 1024 * 1024))
        XCTAssertEqual(manifest.apps[1].bundleIdentifier, "com.example.single")
        XCTAssertEqual(manifest.apps[1].effectiveDownloadURL, "https://example.com/single.ipa")
    }

    func testParsesBareAppArrayFeed() throws {
        let json = """
        [
          {
            "name": "Bare App",
            "bundleIdentifier": "com.example.bare",
            "version": "3.0",
            "downloadURL": "https://example.com/bare.ipa"
          }
        ]
        """
        let manifest = try RepoFeedParser.parse(data: Data(json.utf8), sourceURL: "https://bare.example.com/feed.json")
        XCTAssertEqual(manifest.name, "bare.example.com")
        XCTAssertEqual(manifest.apps.count, 1)
        XCTAssertEqual(manifest.apps[0].bundleIdentifier, "com.example.bare")
    }

    func testRejectsNonRepoJSON() {
        let json = """
        { "error": "not found" }
        """
        XCTAssertThrowsError(try RepoFeedParser.parse(data: Data(json.utf8)))
    }

    func testParsesDefaultRepoCatalog() {
        let json = """
        {
          "repos": [
            "https://one.example.com/source.json",
            { "name": "Two", "url": "https://two.example.com/source.json/" },
            { "url": "https://one.example.com/source.json" }
          ]
        }
        """
        let repos = DefaultRepoCatalog.parse(data: Data(json.utf8))
        XCTAssertEqual(repos.count, 2)
        XCTAssertEqual(repos[0].url, "https://one.example.com/source.json")
        XCTAssertEqual(repos[1].name, "Two")
        XCTAssertEqual(repos[1].url, "https://two.example.com/source.json")
    }
}
