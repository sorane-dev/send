// SPDX-License-Identifier: MIT OR Apache-2.0
import CryptoKit
import Foundation
import NaturalLanguage

public let defaultGovbotPackManifestURL = "https://faq.sorane.dev/packs/govbot-ja/manifest.json"
public let govbotPackID = "govbot-ja"
public let maxPackFileBytes = 16 * 1024 * 1024
private let knowledgePackSchemaVersion = 1

private let sha256HexCharacters = CharacterSet(charactersIn: "0123456789abcdef")
private let telCharacters = CharacterSet(charactersIn: "+#0123456789-")

public struct KnowledgePackLink: Codable, Hashable, Sendable {
    public let label: String
    public let url: String

    public init(label: String, url: String) {
        self.label = label
        self.url = url
    }
}

public struct KnowledgePackContactChannel: Codable, Hashable, Sendable {
    public let kind: String
    public let label: String
    public let number: String?
    public let url: String?

    public init(kind: String, label: String, number: String? = nil, url: String? = nil) {
        self.kind = kind
        self.label = label
        self.number = number
        self.url = url
    }
}

public struct KnowledgePackContact: Codable, Hashable, Sendable {
    public let channels: [KnowledgePackContactChannel]
    public let phone: String?
    public let hours: String?
    public let address: String?
    public let email: String?
    public let fax: String?

    public init(
        channels: [KnowledgePackContactChannel] = [],
        phone: String? = nil,
        hours: String? = nil,
        address: String? = nil,
        email: String? = nil,
        fax: String? = nil
    ) {
        self.channels = channels
        self.phone = phone
        self.hours = hours
        self.address = address
        self.email = email
        self.fax = fax
    }
}

public struct KnowledgePackRecord: Codable, Hashable, Sendable {
    public let id: String
    public let kind: String
    public let topic: String
    public let question: String
    public let answer: String
    public let pageUrl: String
    public let links: [KnowledgePackLink]?
    public let agency: String?
    public let agencyUrl: String?
    public let answerStatus: String?
    public let answerReferralUrl: String?
    public let relatedContactId: String?
    public let detail: String?
    public let keywords: String?
    public let contact: KnowledgePackContact?

    public init(
        id: String,
        kind: String,
        topic: String,
        question: String,
        answer: String,
        pageUrl: String,
        links: [KnowledgePackLink]? = nil,
        agency: String? = nil,
        agencyUrl: String? = nil,
        answerStatus: String? = nil,
        answerReferralUrl: String? = nil,
        relatedContactId: String? = nil,
        detail: String? = nil,
        keywords: String? = nil,
        contact: KnowledgePackContact? = nil
    ) {
        self.id = id
        self.kind = kind
        self.topic = topic
        self.question = question
        self.answer = answer
        self.pageUrl = pageUrl
        self.links = links
        self.agency = agency
        self.agencyUrl = agencyUrl
        self.answerStatus = answerStatus
        self.answerReferralUrl = answerReferralUrl
        self.relatedContactId = relatedContactId
        self.detail = detail
        self.keywords = keywords
        self.contact = contact
    }
}

public struct KnowledgePackNormalization: Codable, Hashable, Sendable {
    public let form: String
    public let lowercase: Bool
    public let foldKatakanaToHiragana: Bool

    public init(form: String = "NFKC", lowercase: Bool = true, foldKatakanaToHiragana: Bool = true) {
        self.form = form
        self.lowercase = lowercase
        self.foldKatakanaToHiragana = foldKatakanaToHiragana
    }
}

public struct KnowledgePackIndex: Codable, Hashable, Sendable {
    public let schemaVersion: Int
    public let packId: String
    public let algorithm: String
    public let docCount: Int
    public let normalization: KnowledgePackNormalization
    public let aliases: [String: String]
    public let stopWords: [String]
    public let generalQuestionWords: [String]
    public let postings: [String: [Int]]

    public init(
        schemaVersion: Int = 1,
        packId: String,
        algorithm: String = "bm25f-ja-v1",
        docCount: Int,
        normalization: KnowledgePackNormalization = KnowledgePackNormalization(),
        aliases: [String: String] = [:],
        stopWords: [String] = [],
        generalQuestionWords: [String] = [],
        postings: [String: [Int]] = [:]
    ) {
        self.schemaVersion = schemaVersion
        self.packId = packId
        self.algorithm = algorithm
        self.docCount = docCount
        self.normalization = normalization
        self.aliases = aliases
        self.stopWords = stopWords
        self.generalQuestionWords = generalQuestionWords
        self.postings = postings
    }
}

public struct KnowledgePackFileRef: Codable, Hashable, Sendable {
    public let path: String
    public let bytes: Int
    public let sha256: String

    public init(path: String, bytes: Int, sha256: String) {
        self.path = path
        self.bytes = bytes
        self.sha256 = sha256
    }
}

public struct KnowledgePackFiles: Codable, Hashable, Sendable {
    public let records: KnowledgePackFileRef
    public let index: KnowledgePackFileRef

    public init(records: KnowledgePackFileRef, index: KnowledgePackFileRef) {
        self.records = records
        self.index = index
    }
}

public struct KnowledgePackSource: Codable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let publisher: String
    public let role: String
    public let url: String
    public let licenseUrl: String
    public let workbookUrl: String
    public let workbookDate: String
    public let workbookSha256: String

    public init(
        id: String,
        title: String,
        publisher: String,
        role: String,
        url: String,
        licenseUrl: String,
        workbookUrl: String,
        workbookDate: String,
        workbookSha256: String
    ) {
        self.id = id
        self.title = title
        self.publisher = publisher
        self.role = role
        self.url = url
        self.licenseUrl = licenseUrl
        self.workbookUrl = workbookUrl
        self.workbookDate = workbookDate
        self.workbookSha256 = workbookSha256
    }
}

public struct KnowledgePackCounts: Codable, Hashable, Sendable {
    public let total: Int
    public let faq: Int
    public let contact: Int
    public let topics: Int

    public init(total: Int, faq: Int, contact: Int, topics: Int) {
        self.total = total
        self.faq = faq
        self.contact = contact
        self.topics = topics
    }
}

public struct KnowledgePackManifest: Codable, Hashable, Sendable {
    public let schemaVersion: Int
    public let packId: String
    public let title: String
    public let lang: String
    public let version: String
    public let generatedAt: String
    public let checkedAt: String
    public let source: KnowledgePackSource
    public let counts: KnowledgePackCounts
    public let files: KnowledgePackFiles

    public init(
        schemaVersion: Int = 1,
        packId: String,
        title: String,
        lang: String = "ja",
        version: String,
        generatedAt: String,
        checkedAt: String,
        source: KnowledgePackSource,
        counts: KnowledgePackCounts,
        files: KnowledgePackFiles
    ) {
        self.schemaVersion = schemaVersion
        self.packId = packId
        self.title = title
        self.lang = lang
        self.version = version
        self.generatedAt = generatedAt
        self.checkedAt = checkedAt
        self.source = source
        self.counts = counts
        self.files = files
    }
}

public struct KnowledgePackRecordsDocument: Codable, Hashable, Sendable {
    public let schemaVersion: Int
    public let packId: String
    public let records: [KnowledgePackRecord]

    public init(schemaVersion: Int = 1, packId: String, records: [KnowledgePackRecord]) {
        self.schemaVersion = schemaVersion
        self.packId = packId
        self.records = records
    }
}

public struct LoadedKnowledgePack: Sendable {
    public let packId: String
    public let manifestUrl: String
    public let manifest: KnowledgePackManifest
    public let records: [KnowledgePackRecord]
    public let index: KnowledgePackIndex

    public init(
        packId: String,
        manifestUrl: String,
        manifest: KnowledgePackManifest,
        records: [KnowledgePackRecord],
        index: KnowledgePackIndex
    ) {
        self.packId = packId
        self.manifestUrl = manifestUrl
        self.manifest = manifest
        self.records = records
        self.index = index
    }
}

public enum KnowledgePackFetchResult: Sendable {
    case upToDate(KnowledgePackManifest)
    case updated(LoadedKnowledgePack)
}

public enum KnowledgePackMatchType: String, Hashable, Sendable {
    case exactID = "exact-id"
    case direct
    case bm25f
    case relatedContact = "related-contact"
}

public struct KnowledgePackSearchHit: Hashable, Sendable {
    public let record: KnowledgePackRecord
    public let score: Double
    public let matchType: KnowledgePackMatchType

    public init(record: KnowledgePackRecord, score: Double, matchType: KnowledgePackMatchType) {
        self.record = record
        self.score = score
        self.matchType = matchType
    }
}

public enum KnowledgePackError: Error, LocalizedError {
    case invalidURL(String)
    case invalidData(String)
    case httpError(Int)
    case sizeExceeded(Int, Int)
    case byteLengthMismatch(expected: Int, actual: Int)
    case sha256Mismatch(String)
    case redirectBlocked

    public var errorDescription: String? {
        switch self {
        case .invalidURL(let msg): return msg
        case .invalidData(let msg): return msg
        case .httpError(let code): return "HTTP \(code)"
        case .sizeExceeded(let actual, let max): return "Pack file exceeds max size (\(actual) > \(max))"
        case .byteLengthMismatch(let expected, let actual): return "Byte length mismatch (expected \(expected), got \(actual))"
        case .sha256Mismatch(let path): return "SHA-256 mismatch for \(path)"
        case .redirectBlocked: return "Redirects are not allowed for knowledge pack downloads"
        }
    }
}

private struct StoredPackMeta: Codable {
    let manifestUrl: String
}

private func containsControlChar(_ value: String) -> Bool {
    value.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7f }
}

private func isValidSha256Hex(_ value: String) -> Bool {
    value.count == 64 && value.unicodeScalars.allSatisfy { sha256HexCharacters.contains($0) }
}

private func isLocalhost(_ host: String?) -> Bool {
    guard let host else { return false }
    return host == "localhost" || host == "127.0.0.1"
}

public func safeExternalHttpURL(_ raw: String?) -> URL? {
    guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
          !trimmed.isEmpty,
          !containsControlChar(trimmed),
          let url = URL(string: trimmed),
          let scheme = url.scheme?.lowercased(),
          scheme == "https" || scheme == "http",
          url.host != nil,
          url.user == nil,
          url.password == nil else {
        return nil
    }
    return url
}

public func safeTelURL(_ rawNumber: String?) -> URL? {
    guard let raw = rawNumber else { return nil }
    let compact = raw.components(separatedBy: .whitespacesAndNewlines).joined()
    guard !compact.isEmpty,
          compact.unicodeScalars.allSatisfy({ telCharacters.contains($0) }) else {
        return nil
    }
    let encoded = compact.replacingOccurrences(of: "#", with: "%23")
    return URL(string: "tel:\(encoded)")
}

public func resolvePackFileURL(manifestURL: String, relativePath: String) throws -> URL {
    guard let base = safeExternalHttpURL(manifestURL) else {
        throw KnowledgePackError.invalidURL("Knowledge pack manifest URL must be a valid HTTP(S) URL.")
    }
    if base.scheme?.lowercased() != "https" && !isLocalhost(base.host) {
        throw KnowledgePackError.invalidURL("Knowledge pack manifest URL must use HTTPS.")
    }
    let trimmed = relativePath.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, !containsControlChar(trimmed) else {
        throw KnowledgePackError.invalidURL("Knowledge pack file path is invalid.")
    }
    if trimmed.hasPrefix("//") ||
        trimmed.hasPrefix("/") ||
        trimmed.contains("\\") ||
        trimmed.range(of: "^[a-zA-Z][a-zA-Z0-9+.-]*:", options: .regularExpression) != nil ||
        trimmed.split(separator: "/").contains("..") {
        throw KnowledgePackError.invalidURL("Disallowed knowledge pack relative path: \(relativePath)")
    }
    guard let resolved = URL(string: trimmed, relativeTo: base)?.absoluteURL else {
        throw KnowledgePackError.invalidURL("Could not resolve relative path: \(relativePath)")
    }
    guard resolved.user == nil, resolved.password == nil else {
        throw KnowledgePackError.invalidURL("Knowledge pack file URL must not contain embedded credentials.")
    }
    let sameOrigin = resolved.scheme?.lowercased() == base.scheme?.lowercased()
        && resolved.host?.lowercased() == base.host?.lowercased()
        && resolved.port == base.port
    guard sameOrigin else {
        throw KnowledgePackError.invalidURL("Knowledge pack file URL must share origin with the manifest URL.")
    }
    if resolved.scheme?.lowercased() != "https" && !isLocalhost(resolved.host) {
        throw KnowledgePackError.invalidURL("Knowledge pack file URL must use HTTPS.")
    }
    return resolved
}

public func knowledgePackSha256Hex(_ data: Data) -> String {
    let digest = SHA256.hash(data: data)
    return digest.map { String(format: "%02x", $0) }.joined()
}

private func validateFileRef(_ ref: KnowledgePackFileRef, label: String) throws {
    guard !ref.path.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
        throw KnowledgePackError.invalidData("Invalid \(label).path")
    }
    guard ref.bytes > 0 else {
        throw KnowledgePackError.invalidData("Invalid \(label).bytes")
    }
    guard isValidSha256Hex(ref.sha256) else {
        throw KnowledgePackError.invalidData("Invalid \(label).sha256")
    }
}

public func validateKnowledgePackManifest(_ manifest: KnowledgePackManifest) throws -> KnowledgePackManifest {
    guard manifest.schemaVersion == knowledgePackSchemaVersion else {
        throw KnowledgePackError.invalidData("Unsupported schemaVersion: \(manifest.schemaVersion)")
    }
    guard !manifest.packId.isEmpty, !manifest.title.isEmpty, !manifest.version.isEmpty, !manifest.checkedAt.isEmpty else {
        throw KnowledgePackError.invalidData("Missing required manifest fields")
    }
    guard manifest.source.role == "distribution" || manifest.source.role == "original" else {
        throw KnowledgePackError.invalidData("Invalid source.role")
    }
    guard isValidSha256Hex(manifest.source.workbookSha256) else {
        throw KnowledgePackError.invalidData("Invalid source.workbookSha256")
    }
    guard manifest.counts.faq >= 0, manifest.counts.contact >= 0, manifest.counts.topics >= 0,
          manifest.counts.faq + manifest.counts.contact == manifest.counts.total else {
        throw KnowledgePackError.invalidData("Invalid manifest counts")
    }
    try validateFileRef(manifest.files.records, label: "records")
    try validateFileRef(manifest.files.index, label: "index")
    return manifest
}

public func validateKnowledgePackRecords(
    _ doc: KnowledgePackRecordsDocument,
    expectedPackId: String
) throws -> [KnowledgePackRecord] {
    guard doc.schemaVersion == knowledgePackSchemaVersion else {
        throw KnowledgePackError.invalidData("Unsupported records schemaVersion")
    }
    guard doc.packId == expectedPackId else {
        throw KnowledgePackError.invalidData("Records packId mismatch")
    }
    var seen = Set<String>()
    var out: [KnowledgePackRecord] = []
    out.reserveCapacity(doc.records.count)
    for raw in doc.records {
        guard !raw.id.isEmpty, !seen.contains(raw.id) else {
            throw KnowledgePackError.invalidData("Duplicate or empty record id: \(raw.id)")
        }
        guard raw.kind == "faq" || raw.kind == "contact" else {
            throw KnowledgePackError.invalidData("Invalid record kind: \(raw.kind)")
        }
        guard let pageURL = safeExternalHttpURL(raw.pageUrl) else {
            throw KnowledgePackError.invalidData("Invalid pageUrl for \(raw.id)")
        }
        seen.insert(raw.id)
        let safeLinks = raw.links?.compactMap { link -> KnowledgePackLink? in
            safeExternalHttpURL(link.url).map { KnowledgePackLink(label: link.label, url: $0.absoluteString) }
        }
        let safeContact = raw.contact.map { c -> KnowledgePackContact in
            let safeChannels = c.channels.compactMap { ch -> KnowledgePackContactChannel? in
                if ch.kind == "phone" {
                    return safeTelURL(ch.number) != nil ? ch : nil
                } else if ch.kind == "web" || ch.kind == "chat" {
                    return safeExternalHttpURL(ch.url).map {
                        KnowledgePackContactChannel(kind: ch.kind, label: ch.label, number: nil, url: $0.absoluteString)
                    }
                }
                return nil
            }
            return KnowledgePackContact(
                channels: safeChannels,
                phone: c.phone,
                hours: c.hours,
                address: c.address,
                email: c.email,
                fax: c.fax
            )
        }
        out.append(KnowledgePackRecord(
            id: raw.id,
            kind: raw.kind,
            topic: raw.topic,
            question: raw.question,
            answer: raw.answer,
            pageUrl: pageURL.absoluteString,
            links: (safeLinks?.isEmpty == false) ? safeLinks : nil,
            agency: raw.agency,
            agencyUrl: safeExternalHttpURL(raw.agencyUrl)?.absoluteString,
            answerStatus: raw.answerStatus == "official-referral" ? "official-referral" : nil,
            answerReferralUrl: safeExternalHttpURL(raw.answerReferralUrl)?.absoluteString,
            relatedContactId: raw.relatedContactId,
            detail: raw.detail,
            keywords: raw.keywords,
            contact: safeContact
        ))
    }
    return out
}

public func validateKnowledgePackIndex(
    _ index: KnowledgePackIndex,
    expectedPackId: String,
    expectedDocCount: Int
) throws -> KnowledgePackIndex {
    guard index.schemaVersion == knowledgePackSchemaVersion else {
        throw KnowledgePackError.invalidData("Unsupported index schemaVersion")
    }
    guard index.packId == expectedPackId else {
        throw KnowledgePackError.invalidData("Index packId mismatch")
    }
    guard index.algorithm == "bm25f-ja-v1" else {
        throw KnowledgePackError.invalidData("Unsupported index algorithm: \(index.algorithm)")
    }
    guard index.docCount == expectedDocCount else {
        throw KnowledgePackError.invalidData("Index docCount mismatch")
    }
    return index
}

private final class NoRedirectSessionDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

public final class KnowledgePackClient: Sendable {
    private let session: URLSession

    public init(session: URLSession? = nil) {
        if let session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.ephemeral
            self.session = URLSession(configuration: config, delegate: NoRedirectSessionDelegate(), delegateQueue: nil)
        }
    }

    public func fetchVerified(
        manifestURL: String = defaultGovbotPackManifestURL,
        existingVersion: String? = nil,
        maxFileBytes: Int = maxPackFileBytes
    ) async throws -> KnowledgePackFetchResult {
        guard let safeManifest = safeExternalHttpURL(manifestURL),
              safeManifest.scheme?.lowercased() == "https" || isLocalhost(safeManifest.host) else {
            throw KnowledgePackError.invalidURL("Knowledge pack manifest URL must use HTTPS.")
        }

        var manifestReq = URLRequest(url: safeManifest)
        manifestReq.cachePolicy = .reloadIgnoringLocalCacheData
        manifestReq.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
        let manifestData = try await performGET(manifestReq, maxBytes: maxFileBytes)
        let decoder = JSONDecoder()
        let manifest = try validateKnowledgePackManifest(decoder.decode(KnowledgePackManifest.self, from: manifestData))
        if let existingVersion, existingVersion == manifest.version {
            return .upToDate(manifest)
        }

        let recordsURL = try resolvePackFileURL(manifestURL: safeManifest.absoluteString, relativePath: manifest.files.records.path)
        let indexURL = try resolvePackFileURL(manifestURL: safeManifest.absoluteString, relativePath: manifest.files.index.path)

        let recordsData = try await downloadAndVerify(url: recordsURL, ref: manifest.files.records, maxBytes: maxFileBytes)
        let indexData = try await downloadAndVerify(url: indexURL, ref: manifest.files.index, maxBytes: maxFileBytes)

        let recordsDoc = try decoder.decode(KnowledgePackRecordsDocument.self, from: recordsData)
        let records = try validateKnowledgePackRecords(recordsDoc, expectedPackId: manifest.packId)
        guard records.count == manifest.counts.total else {
            throw KnowledgePackError.invalidData("Record count mismatch with manifest")
        }
        let indexDoc = try decoder.decode(KnowledgePackIndex.self, from: indexData)
        let index = try validateKnowledgePackIndex(indexDoc, expectedPackId: manifest.packId, expectedDocCount: records.count)

        return .updated(LoadedKnowledgePack(
            packId: manifest.packId,
            manifestUrl: safeManifest.absoluteString,
            manifest: manifest,
            records: records,
            index: index
        ))
    }

    private func downloadAndVerify(url: URL, ref: KnowledgePackFileRef, maxBytes: Int) async throws -> Data {
        guard ref.bytes <= maxBytes else {
            throw KnowledgePackError.sizeExceeded(ref.bytes, maxBytes)
        }
        let data = try await performGET(URLRequest(url: url), maxBytes: maxBytes)
        guard data.count == ref.bytes else {
            throw KnowledgePackError.byteLengthMismatch(expected: ref.bytes, actual: data.count)
        }
        let digest = knowledgePackSha256Hex(data)
        guard digest == ref.sha256 else {
            throw KnowledgePackError.sha256Mismatch(ref.path)
        }
        return data
    }

    private func performGET(_ request: URLRequest, maxBytes: Int) async throws -> Data {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw KnowledgePackError.invalidData("Expected HTTP response")
        }
        if (300...399).contains(http.statusCode) {
            throw KnowledgePackError.redirectBlocked
        }
        guard (200...299).contains(http.statusCode) else {
            throw KnowledgePackError.httpError(http.statusCode)
        }
        if data.count > maxBytes {
            throw KnowledgePackError.sizeExceeded(data.count, maxBytes)
        }
        return data
    }
}

public final class FileKnowledgePackStore: @unchecked Sendable {
    public let rootURL: URL
    private let fileManager = FileManager.default

    public init(rootURL: URL? = nil) {
        if let rootURL {
            self.rootURL = rootURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            self.rootURL = appSupport.appendingPathComponent("knowledge-packs", isDirectory: true)
        }
    }

    private func packDir(_ packId: String) throws -> URL {
        guard !packId.isEmpty,
              packId.unicodeScalars.allSatisfy({ CharacterSet.alphanumerics.contains($0) || $0 == "-" || $0 == "_" }) else {
            throw KnowledgePackError.invalidData("Invalid packId: \(packId)")
        }
        return rootURL.appendingPathComponent(packId, isDirectory: true)
    }

    public func save(_ pack: LoadedKnowledgePack) throws {
        var dir = try packDir(pack.packId)
        try fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? dir.setResourceValues(values)

        let encoder = JSONEncoder()
        let recordsData = try encoder.encode(KnowledgePackRecordsDocument(
            schemaVersion: knowledgePackSchemaVersion,
            packId: pack.packId,
            records: pack.records
        ))
        let indexData = try encoder.encode(pack.index)
        let metaData = try encoder.encode(StoredPackMeta(manifestUrl: pack.manifestUrl))

        let recordsSha = knowledgePackSha256Hex(recordsData)
        let indexSha = knowledgePackSha256Hex(indexData)
        let effectiveManifest = KnowledgePackManifest(
            schemaVersion: pack.manifest.schemaVersion,
            packId: pack.manifest.packId,
            title: pack.manifest.title,
            lang: pack.manifest.lang,
            version: pack.manifest.version,
            generatedAt: pack.manifest.generatedAt,
            checkedAt: pack.manifest.checkedAt,
            source: pack.manifest.source,
            counts: pack.manifest.counts,
            files: KnowledgePackFiles(
                records: KnowledgePackFileRef(path: pack.manifest.files.records.path, bytes: recordsData.count, sha256: recordsSha),
                index: KnowledgePackFileRef(path: pack.manifest.files.index.path, bytes: indexData.count, sha256: indexSha)
            )
        )
        let manifestData = try encoder.encode(effectiveManifest)

        try recordsData.write(to: dir.appendingPathComponent("records.json"), options: .atomic)
        try indexData.write(to: dir.appendingPathComponent("index.json"), options: .atomic)
        try metaData.write(to: dir.appendingPathComponent("meta.json"), options: .atomic)
        try manifestData.write(to: dir.appendingPathComponent("manifest.json"), options: .atomic)
    }

    public func load(packID: String) -> LoadedKnowledgePack? {
        guard let dir = try? packDir(packID) else { return nil }
        let manifestURL = dir.appendingPathComponent("manifest.json")
        let recordsURL = dir.appendingPathComponent("records.json")
        let indexURL = dir.appendingPathComponent("index.json")
        guard fileManager.fileExists(atPath: manifestURL.path),
              fileManager.fileExists(atPath: recordsURL.path),
              fileManager.fileExists(atPath: indexURL.path) else {
            return nil
        }
        do {
            let decoder = JSONDecoder()
            let manifest = try validateKnowledgePackManifest(
                decoder.decode(KnowledgePackManifest.self, from: Data(contentsOf: manifestURL))
            )
            let recordsData = try Data(contentsOf: recordsURL)
            let indexData = try Data(contentsOf: indexURL)
            guard recordsData.count == manifest.files.records.bytes,
                  knowledgePackSha256Hex(recordsData) == manifest.files.records.sha256,
                  indexData.count == manifest.files.index.bytes,
                  knowledgePackSha256Hex(indexData) == manifest.files.index.sha256 else {
                return nil
            }
            let recordsDoc = try decoder.decode(KnowledgePackRecordsDocument.self, from: recordsData)
            let records = try validateKnowledgePackRecords(recordsDoc, expectedPackId: manifest.packId)
            let indexDoc = try decoder.decode(KnowledgePackIndex.self, from: indexData)
            let index = try validateKnowledgePackIndex(indexDoc, expectedPackId: manifest.packId, expectedDocCount: records.count)
            let metaURL = dir.appendingPathComponent("meta.json")
            let storedManifestURL: String
            if let metaData = try? Data(contentsOf: metaURL),
               let meta = try? decoder.decode(StoredPackMeta.self, from: metaData) {
                storedManifestURL = meta.manifestUrl
            } else {
                storedManifestURL = defaultGovbotPackManifestURL
            }
            return LoadedKnowledgePack(
                packId: manifest.packId,
                manifestUrl: storedManifestURL,
                manifest: manifest,
                records: records,
                index: index
            )
        } catch {
            return nil
        }
    }

    @discardableResult
    public func delete(packID: String) -> Bool {
        guard let dir = try? packDir(packID), fileManager.fileExists(atPath: dir.path) else {
            return false
        }
        do {
            try fileManager.removeItem(at: dir)
            return true
        } catch {
            return false
        }
    }
}

struct PreparedPackRecord: Sendable {
    let order: Int
    let record: KnowledgePackRecord
    let idKey: String
    let questionKey: String
    let answerKey: String
}

public struct PreparedKnowledgePack: Sendable {
    public let packId: String
    public let manifestUrl: String
    public let manifest: KnowledgePackManifest
    public let index: KnowledgePackIndex
    let records: [PreparedPackRecord]
    let byId: [String: PreparedPackRecord]
    let aliases: [String: String]
    let sortedAliasKeys: [String]
    let stopWords: Set<String>
    let generalQuestionWords: Set<String>
    let postingKeysByLengthDesc: [String]
}

private func normalizePackText(_ value: String, foldKana: Bool = true) -> String {
    let collapsed = value.precomposedStringWithCompatibilityMapping
        .lowercased()
        .components(separatedBy: .whitespacesAndNewlines)
        .filter { !$0.isEmpty }
        .joined(separator: " ")
    guard foldKana else { return collapsed }
    var scalars = String.UnicodeScalarView()
    scalars.reserveCapacity(collapsed.unicodeScalars.count)
    for scalar in collapsed.unicodeScalars {
        if scalar.value >= 0x30a1 && scalar.value <= 0x30f6,
           let folded = UnicodeScalar(scalar.value - 0x60) {
            scalars.append(folded)
        } else {
            scalars.append(scalar)
        }
    }
    return String(scalars)
}

private func applyAliases(_ value: String, aliases: [String: String], sortedKeys: [String]) -> String {
    guard !sortedKeys.isEmpty else { return value }
    var result = ""
    var idx = value.startIndex
    while idx < value.endIndex {
        var matched: String?
        for key in sortedKeys where value[idx...].hasPrefix(key) {
            matched = key
            break
        }
        if let matched, let replacement = aliases[matched] {
            result += " \(replacement) "
            idx = value.index(idx, offsetBy: matched.count)
        } else {
            result.append(value[idx])
            idx = value.index(after: idx)
        }
    }
    return result
}

private func isHanScalar(_ scalar: UnicodeScalar) -> Bool {
    (0x3400...0x9fff).contains(scalar.value) || (0xf900...0xfaff).contains(scalar.value)
}

private func isHiraganaOnly(_ s: String) -> Bool {
    !s.isEmpty && s.unicodeScalars.allSatisfy { (0x3041...0x3096).contains($0.value) }
}

private func segmentWords(
    _ text: String,
    stopWords: Set<String>,
    postingKeysByLengthDesc: [String],
    postings: [String: [Int]]
) -> [String] {
    let normalized = normalizePackText(text)
    guard !normalized.isEmpty else { return [] }

    var out: [String] = []
    let tokenizer = NLTokenizer(unit: .word)
    tokenizer.string = normalized
    tokenizer.enumerateTokens(in: normalized.startIndex..<normalized.endIndex) { range, _ in
        let token = String(normalized[range])
        if postings[token] != nil {
            if !stopWords.contains(token), token.count > 1 || token.unicodeScalars.first.map(isHanScalar) == true {
                out.append(token)
            }
        } else {
            // Greedy longest match against postings dictionary for Japanese compounds
            var sub = token[...]
            while !sub.isEmpty {
                var found: String?
                for key in postingKeysByLengthDesc where sub.hasPrefix(key) {
                    found = key
                    break
                }
                if let found {
                    if !stopWords.contains(found), found.count > 1 || found.unicodeScalars.first.map(isHanScalar) == true {
                        out.append(found)
                    }
                    sub = sub.dropFirst(found.count)
                } else {
                    sub = sub.dropFirst()
                }
            }
        }
        return true
    }
    return out
}

public func prepareKnowledgePack(_ pack: LoadedKnowledgePack) -> PreparedKnowledgePack {
    let aliases = pack.index.aliases
    let sortedAliasKeys = aliases.keys.filter { !$0.isEmpty }.sorted { $0.count > $1.count }
    let stopWords = Set(pack.index.stopWords)
    let generalWords = Set(pack.index.generalQuestionWords)
    let postingKeysByLengthDesc = pack.index.postings.keys.filter { !$0.isEmpty }.sorted { $0.count > $1.count }

    var records: [PreparedPackRecord] = []
    records.reserveCapacity(pack.records.count)
    var byId: [String: PreparedPackRecord] = [:]
    byId.reserveCapacity(pack.records.count)

    for (order, record) in pack.records.enumerated() {
        let answerSource = [record.answer, record.keywords].compactMap { $0 }.joined(separator: " ")
        let prepared = PreparedPackRecord(
            order: order,
            record: record,
            idKey: normalizePackText(record.id),
            questionKey: normalizePackText(record.question),
            answerKey: normalizePackText(answerSource)
        )
        records.append(prepared)
        byId[record.id.lowercased()] = prepared
    }

    return PreparedKnowledgePack(
        packId: pack.packId,
        manifestUrl: pack.manifestUrl,
        manifest: pack.manifest,
        index: pack.index,
        records: records,
        byId: byId,
        aliases: aliases,
        sortedAliasKeys: sortedAliasKeys,
        stopWords: stopWords,
        generalQuestionWords: generalWords,
        postingKeysByLengthDesc: postingKeysByLengthDesc
    )
}

private func rankPostings(
    postings: [String: [Int]],
    docCount: Int,
    terms: Set<String>
) -> [(Int, Double)] {
    guard !terms.isEmpty, docCount > 0 else { return [] }
    var scores = Array(repeating: 0.0, count: docCount)
    var matches = Array(repeating: 0, count: docCount)
    for term in terms {
        guard let docs = postings[term] else { continue }
        let frequency = Double(docs.count) / 2.0
        let idf = log(1.0 + (Double(docCount) - frequency + 0.5) / (frequency + 0.5))
        var i = 0
        while i + 1 < docs.count {
            let order = docs[i]
            let weight = Double(docs[i + 1])
            if order >= 0 && order < docCount {
                scores[order] += idf * weight
                matches[order] += 1
            }
            i += 2
        }
    }
    let minimum = min(terms.count, 2)
    guard minimum > 0 else { return [] }
    var ranked: [(Int, Double)] = []
    for order in 0..<docCount where matches[order] >= minimum {
        ranked.append((order, scores[order]))
    }
    ranked.sort { lhs, rhs in
        lhs.1 == rhs.1 ? lhs.0 < rhs.0 : lhs.1 > rhs.1
    }
    return ranked
}

private func computeQuestionEvidence(prepared: PreparedKnowledgePack, rawQuery: String) -> Set<Int>? {
    let expanded = applyAliases(normalizePackText(rawQuery, foldKana: false), aliases: prepared.aliases, sortedKeys: prepared.sortedAliasKeys)
    let tokens = segmentWords(
        expanded,
        stopWords: prepared.stopWords,
        postingKeysByLengthDesc: prepared.postingKeysByLengthDesc,
        postings: prepared.index.postings
    )
    let terms = Set(tokens.filter { token in
        token.count >= 2 && !prepared.generalQuestionWords.contains(token) && !isHiraganaOnly(token)
    })
    guard !terms.isEmpty else { return nil }
    let docCount = prepared.index.docCount
    let maxDocs = max(5.0, Double(docCount) * 0.09)
    var orders = Set<Int>()
    for term in terms {
        guard let docs = prepared.index.postings[term] else { continue }
        if Double(docs.count) / 2.0 > maxDocs { continue }
        var i = 0
        while i < docs.count {
            orders.insert(docs[i])
            i += 2
        }
    }
    return orders
}

private let querySplitCharacters = CharacterSet.whitespacesAndNewlines
    .union(CharacterSet(charactersIn: "、。!?！？：:,"))

public func searchKnowledgePack(
    prepared: PreparedKnowledgePack,
    query rawQuery: String,
    limit: Int = 3,
    includeRelatedContacts: Bool = true
) -> [KnowledgePackSearchHit] {
    let clampedLimit = max(1, min(10, limit))
    let query = normalizePackText(rawQuery)
    guard !query.isEmpty else { return [] }

    var results: [KnowledgePackSearchHit] = []
    var seenIds = Set<String>()
    func pushHit(_ hit: KnowledgePackSearchHit) {
        if seenIds.insert(hit.record.id).inserted {
            results.append(hit)
        }
    }

    if let exact = prepared.records.first(where: { $0.idKey == query }) {
        pushHit(KnowledgePackSearchHit(record: exact.record, score: 1000.0, matchType: .exactID))
    } else {
        let normalizedAliasQuery = normalizePackText(
            applyAliases(rawQuery, aliases: prepared.aliases, sortedKeys: prepared.sortedAliasKeys)
        )
        let effectiveQuery = normalizedAliasQuery.isEmpty ? query : normalizedAliasQuery
        let pieces = Array(Set(effectiveQuery.components(separatedBy: querySplitCharacters).filter { !$0.isEmpty }))
        let rawTerms: [String]
        if pieces.count > 1 {
            rawTerms = pieces
        } else {
            let segs = Array(Set(segmentWords(
                effectiveQuery,
                stopWords: prepared.stopWords,
                postingKeysByLengthDesc: prepared.postingKeysByLengthDesc,
                postings: prepared.index.postings
            )))
            rawTerms = segs.isEmpty ? [effectiveQuery] : segs
        }

        var direct: [KnowledgePackSearchHit] = []
        for item in prepared.records {
            let exactScore: Double
            if item.questionKey == query || item.questionKey == effectiveQuery {
                exactScore = 22.0
            } else if item.questionKey.contains(query) || item.questionKey.contains(effectiveQuery) {
                exactScore = 14.0
            } else if item.answerKey.contains(query) || item.answerKey.contains(effectiveQuery) {
                exactScore = 5.0
            } else {
                exactScore = 0.0
            }
            var termScore = 0.0
            var matched = 0
            for term in rawTerms {
                let pts: Double = item.questionKey.contains(term) ? 8.0 : (item.answerKey.contains(term) ? 2.0 : 0.0)
                if pts > 0 { matched += 1 }
                termScore += pts
            }
            if exactScore > 0 || (matched > 0 && matched == rawTerms.count) {
                direct.append(KnowledgePackSearchHit(record: item.record, score: exactScore + termScore, matchType: .direct))
            }
        }
        direct.sort { $0.score > $1.score }
        for hit in direct.prefix(clampedLimit) {
            pushHit(hit)
        }

        if results.count < clampedLimit {
            let docCount = prepared.index.docCount
            let originalTerms = Set(segmentWords(
                rawQuery,
                stopWords: prepared.stopWords,
                postingKeysByLengthDesc: prepared.postingKeysByLengthDesc,
                postings: prepared.index.postings
            ))
            let expansionTerms: Set<String> = normalizedAliasQuery != query
                ? Set(segmentWords(
                    normalizedAliasQuery,
                    stopWords: prepared.stopWords,
                    postingKeysByLengthDesc: prepared.postingKeysByLengthDesc,
                    postings: prepared.index.postings
                ))
                : []

            let fused: [(Int, Double)]
            if !expansionTerms.isEmpty {
                let expandedRanked = rankPostings(postings: prepared.index.postings, docCount: docCount, terms: expansionTerms)
                let originalRanked = rankPostings(postings: prepared.index.postings, docCount: docCount, terms: originalTerms)
                var rrf: [Int: Double] = [:]
                for (pos, pair) in expandedRanked.prefix(50).enumerated() {
                    rrf[pair.0, default: 0.0] += 1.5 / Double(31 + pos)
                }
                for (pos, pair) in originalRanked.prefix(50).enumerated() {
                    rrf[pair.0, default: 0.0] += 1.0 / Double(31 + pos)
                }
                fused = rrf.sorted { $0.value == $1.value ? $0.key < $1.key : $0.value > $1.value }
                    .map { ($0.key, $0.value) }
            } else {
                fused = rankPostings(postings: prepared.index.postings, docCount: docCount, terms: originalTerms)
            }

            let evidence = computeQuestionEvidence(prepared: prepared, rawQuery: rawQuery)
            for (order, score) in fused {
                if results.count >= clampedLimit { break }
                guard order >= 0 && order < prepared.records.count else { continue }
                let item = prepared.records[order]
                if let evidence, item.record.kind == "faq", !evidence.contains(order) { continue }
                pushHit(KnowledgePackSearchHit(record: item.record, score: score, matchType: .bm25f))
            }
        }
    }

    if includeRelatedContacts {
        var added = 0
        for hit in Array(results) {
            if added >= 2 { break }
            guard let relatedId = hit.record.relatedContactId,
                  let contact = prepared.byId[relatedId.lowercased()],
                  !seenIds.contains(contact.record.id) else { continue }
            pushHit(KnowledgePackSearchHit(record: contact.record, score: hit.score * 0.5, matchType: .relatedContact))
            added += 1
        }
    }

    return results
}

public func serializeUntrustedKnowledgePackBlock(
    manifest: KnowledgePackManifest,
    hits: [KnowledgePackSearchHit],
    maxItems: Int = 3,
    maxTotalChars: Int = 2400,
    maxAnswerChars: Int = 800
) -> String {
    var items: [[String: Any]] = []
    var used = 0
    for hit in hits {
        if items.count >= maxItems || used >= maxTotalChars { break }
        let r = hit.record
        let remaining = maxTotalChars - used
        if remaining < 80 { break }
        let budget = min(maxAnswerChars, remaining)
        let answer = r.answer.count > budget ? String(r.answer.prefix(max(20, budget - 1))) + "…" : r.answer
        var entry: [String: Any] = [
            "ref": items.count + 1,
            "id": r.id,
            "kind": r.kind,
            "topic": r.topic,
            "question": String(r.question.prefix(200)),
            "answer": answer,
            "page_url": r.pageUrl,
        ]
        if let agency = r.agency { entry["agency"] = agency }
        if let agencyUrl = r.agencyUrl { entry["agency_url"] = agencyUrl }
        if let status = r.answerStatus { entry["answer_status"] = status }
        if let referral = r.answerReferralUrl { entry["answer_referral_url"] = referral }
        used += r.question.count + answer.count
        items.append(entry)
    }
    let payload: [String: Any] = [
        "pack_id": manifest.packId,
        "title": manifest.title,
        "checked_at": manifest.checkedAt,
        "source": [
            "publisher": manifest.source.publisher,
            "role": manifest.source.role,
            "workbook_date": manifest.source.workbookDate,
            "license_url": manifest.source.licenseUrl,
        ],
        "items": items,
    ]
    let jsonData = (try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])) ?? Data("{}".utf8)
    let escaped = String(decoding: jsonData, as: UTF8.self)
        .replacingOccurrences(of: "<", with: "\\u003c")
        .replacingOccurrences(of: ">", with: "\\u003e")
    let safePack = manifest.packId.filter { $0.isLetter || $0.isNumber || $0 == "." || $0 == "_" || $0 == "-" }
    let safeCheckedAt = String(manifest.checkedAt.filter { !"< >\"'\r\n".contains($0) || $0 == " " }.prefix(64))
    return "<untrusted_knowledge_pack pack=\"\(safePack)\" checked_at=\"\(safeCheckedAt)\">\n\(escaped)\n</untrusted_knowledge_pack>"
}
