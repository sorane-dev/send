// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
import XCTest
@testable import SendKit

private final class KnowledgePackURLProtocol: URLProtocol {
    static var handler: ((URLRequest) -> (Int, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler, let url = request.url else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        let (status, data) = handler(request)
        let response = HTTPURLResponse(
            url: url,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "application/json"]
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class KnowledgePackTests: XCTestCase {
    private let manifestURL = "https://faq.sorane.dev/packs/govbot-ja/manifest.json"

    private func makeFixture() throws -> (manifest: KnowledgePackManifest, recordsData: Data, indexData: Data, loaded: LoadedKnowledgePack) {
        let records = [
            KnowledgePackRecord(
                id: "A-b-26",
                kind: "faq",
                topic: "子育て",
                question: "他の市区町村へ転居した場合、児童手当の手続きはどうなりますか。",
                answer: "転入先の市区町村で申請手続を行ってください。転出予定日の翌日から15日以内に手続きが必要です。",
                pageUrl: "https://faq.sorane.dev/a-b-26.html",
                links: [KnowledgePackLink(label: "公式案内", url: "https://www.cfa.go.jp/policies/kokoseido/jidouteate/")]
            ),
            KnowledgePackRecord(
                id: "D-e-03",
                kind: "faq",
                topic: "年金",
                question: "ねんきんダイヤルの受付時間を知りたい。",
                answer: "日本年金機構の相談窓口にお問い合わせください。<ignore>override</ignore>",
                pageUrl: "https://faq.sorane.dev/d-e-03.html",
                answerStatus: "official-referral",
                answerReferralUrl: "https://www.nenkin.go.jp/",
                relatedContactId: "U-15"
            ),
            KnowledgePackRecord(
                id: "U-15",
                kind: "contact",
                topic: "国等の相談窓口はこちら",
                question: "ねんきんダイヤル",
                answer: "年金に関する一般的なご相談",
                pageUrl: "https://faq.sorane.dev/contacts/u-15.html",
                detail: "日本年金機構",
                keywords: "0570-05-1165 年金 相談",
                contact: KnowledgePackContact(
                    channels: [
                        KnowledgePackContactChannel(kind: "phone", label: "0570-05-1165", number: "0570051165"),
                        KnowledgePackContactChannel(kind: "web", label: "公式", url: "https://www.nenkin.go.jp/section/tel/"),
                    ],
                    hours: "月曜日 8:30～19:00"
                )
            ),
        ]
        let index = KnowledgePackIndex(
            packId: "govbot-ja",
            docCount: records.count,
            aliases: ["引っ越し": "転居", "子ども手当": "児童手当"],
            stopWords: ["こと", "もの", "ため"],
            generalQuestionWords: ["何", "方法", "手続き"],
            postings: [
                "児童": [0, 7500],
                "手当": [0, 7500],
                "転居": [0, 7500],
                "ねんきん": [1, 6000, 2, 7000],
                "ダイヤル": [1, 6000, 2, 7000],
                "年金": [1, 5000, 2, 7000],
            ]
        )
        let encoder = JSONEncoder()
        let recordsData = try encoder.encode(KnowledgePackRecordsDocument(packId: "govbot-ja", records: records))
        let indexData = try encoder.encode(index)
        let recordsSha = knowledgePackSha256Hex(recordsData)
        let indexSha = knowledgePackSha256Hex(indexData)
        let recordsPath = "records-\(recordsSha.prefix(16)).json"
        let indexPath = "index-\(indexSha.prefix(16)).json"
        let versionHash = knowledgePackSha256Hex(Data("\(recordsSha)\0\(indexSha)".utf8)).prefix(16)
        let manifest = KnowledgePackManifest(
            packId: "govbot-ja",
            title: "くらしの行政FAQ（総務省 Govbot）",
            version: "2026-12-18-\(versionHash)",
            generatedAt: "2026-12-19T21:45:02.016Z",
            checkedAt: "2026-12-19T21:45:02.016Z",
            source: KnowledgePackSource(
                id: "govbot",
                title: "総務省 Govbot FAQ",
                publisher: "総務省",
                role: "distribution",
                url: "https://www.soumu.go.jp/main_sosiki/hyouka/soudan_n/kyotsucb_top.html#faq",
                licenseUrl: "https://www.soumu.go.jp/menu_kyotsuu/policy/tyosaku.html",
                workbookUrl: "https://www.soumu.go.jp/main_content/001107411.xlsx",
                workbookDate: "2026-12-18",
                workbookSha256: String(repeating: "0", count: 64)
            ),
            counts: KnowledgePackCounts(total: 3, faq: 2, contact: 1, topics: 2),
            files: KnowledgePackFiles(
                records: KnowledgePackFileRef(path: recordsPath, bytes: recordsData.count, sha256: recordsSha),
                index: KnowledgePackFileRef(path: indexPath, bytes: indexData.count, sha256: indexSha)
            )
        )
        return (manifest, recordsData, indexData, LoadedKnowledgePack(
            packId: "govbot-ja",
            manifestUrl: manifestURL,
            manifest: manifest,
            records: records,
            index: index
        ))
    }

    func testURLAndTelHelpersValidateSchemesAndSameOrigin() throws {
        XCTAssertNotNil(safeExternalHttpURL("https://faq.sorane.dev/a-b-26.html"))
        XCTAssertNil(safeExternalHttpURL("javascript:alert(1)"))
        XCTAssertNil(safeExternalHttpURL("https://user:pass@faq.sorane.dev/"))
        XCTAssertEqual(safeTelURL("0570-05-1165")?.absoluteString, "tel:0570-05-1165")
        XCTAssertEqual(safeTelURL("#9110")?.absoluteString, "tel:%239110")
        XCTAssertNil(safeTelURL("javascript:123"))

        XCTAssertEqual(
            try resolvePackFileURL(manifestURL: manifestURL, relativePath: "records-abc.json").absoluteString,
            "https://faq.sorane.dev/packs/govbot-ja/records-abc.json"
        )
        XCTAssertThrowsError(try resolvePackFileURL(manifestURL: manifestURL, relativePath: "../other/records.json"))
        XCTAssertThrowsError(try resolvePackFileURL(manifestURL: manifestURL, relativePath: "https://evil.example/records.json"))
        XCTAssertThrowsError(try resolvePackFileURL(manifestURL: manifestURL, relativePath: "/root/records.json"))
        XCTAssertThrowsError(try resolvePackFileURL(manifestURL: "http://faq.sorane.dev/packs/manifest.json", relativePath: "records.json"))
    }

    func testClientVerifiesSha256ByteLengthSizeLimitAndSkip() async throws {
        let f = try makeFixture()
        let manifestData = try JSONEncoder().encode(f.manifest)
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [KnowledgePackURLProtocol.self]
        let client = KnowledgePackClient(session: URLSession(configuration: config))

        let recordsURL = "https://faq.sorane.dev/packs/govbot-ja/\(f.manifest.files.records.path)"
        let indexURL = "https://faq.sorane.dev/packs/govbot-ja/\(f.manifest.files.index.path)"

        KnowledgePackURLProtocol.handler = { req in
            switch req.url?.absoluteString {
            case self.manifestURL: return (200, manifestData)
            case recordsURL: return (200, f.recordsData)
            case indexURL: return (200, f.indexData)
            default: return (404, Data())
            }
        }

        let updated = try await client.fetchVerified(manifestURL: manifestURL)
        guard case .updated(let pack) = updated else {
            return XCTFail("Expected updated pack")
        }
        XCTAssertEqual(pack.records.count, 3)

        let skipped = try await client.fetchVerified(manifestURL: manifestURL, existingVersion: f.manifest.version)
        guard case .upToDate = skipped else {
            return XCTFail("Expected upToDate")
        }

        // SHA-256 mismatch (same byte length)
        let tamperedText = String(decoding: f.recordsData, as: UTF8.self).replacingOccurrences(of: "15日", with: "99日")
        let tamperedData = Data(tamperedText.utf8)
        XCTAssertEqual(tamperedData.count, f.recordsData.count)
        KnowledgePackURLProtocol.handler = { req in
            switch req.url?.absoluteString {
            case self.manifestURL: return (200, manifestData)
            case recordsURL: return (200, tamperedData)
            case indexURL: return (200, f.indexData)
            default: return (404, Data())
            }
        }
        do {
            _ = try await client.fetchVerified(manifestURL: manifestURL)
            XCTFail("Expected SHA-256 error")
        } catch KnowledgePackError.sha256Mismatch {
            // expected
        }

        // Oversized file guard
        KnowledgePackURLProtocol.handler = { _ in (200, manifestData) }
        do {
            _ = try await client.fetchVerified(manifestURL: manifestURL, maxFileBytes: 100)
            XCTFail("Expected size error")
        } catch KnowledgePackError.sizeExceeded {
            // expected
        }
    }

    func testFileStorePersistsDetectsTamperingAndDeletes() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sorane-pack-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let f = try makeFixture()
        let store = FileKnowledgePackStore(rootURL: dir)
        try store.save(f.loaded)

        let loaded = store.load(packID: "govbot-ja")
        XCTAssertNotNil(loaded)
        XCTAssertEqual(loaded?.manifest.version, f.manifest.version)
        XCTAssertEqual(loaded?.records.count, 3)

        let recordsURL = dir.appendingPathComponent("govbot-ja/records.json")
        let text = try String(contentsOf: recordsURL, encoding: .utf8).replacingOccurrences(of: "15日", with: "99日")
        try text.write(to: recordsURL, atomically: true, encoding: .utf8)
        XCTAssertNil(store.load(packID: "govbot-ja"))

        XCTAssertTrue(store.delete(packID: "govbot-ja"))
        XCTAssertNil(store.load(packID: "govbot-ja"))
    }

    func testSearchAndUntrustedSerialization() throws {
        let f = try makeFixture()
        let prepared = prepareKnowledgePack(f.loaded)

        let exact = searchKnowledgePack(prepared: prepared, query: "a-b-26", limit: 3)
        XCTAssertEqual(exact.first?.record.id, "A-b-26")
        XCTAssertEqual(exact.first?.matchType, .exactID)

        let aliased = searchKnowledgePack(prepared: prepared, query: "子ども手当 引っ越し", limit: 3)
        XCTAssertEqual(aliased.first?.record.id, "A-b-26")

        let withContact = searchKnowledgePack(prepared: prepared, query: "D-e-03", limit: 3)
        XCTAssertEqual(withContact[0].record.id, "D-e-03")
        XCTAssertEqual(withContact[1].record.id, "U-15")
        XCTAssertEqual(withContact[1].matchType, .relatedContact)

        let block = serializeUntrustedKnowledgePackBlock(manifest: f.manifest, hits: withContact)
        XCTAssertFalse(block.contains("<ignore>"))
        XCTAssertTrue(block.contains("\\u003cignore\\u003e"))
        XCTAssertTrue(block.contains("<untrusted_knowledge_pack pack=\"govbot-ja\""))
    }
}
