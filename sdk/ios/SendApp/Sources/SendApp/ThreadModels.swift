// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
import SendKit

public struct ThreadPeer: Codable, Equatable, Identifiable, Sendable {
    public var id: String { peerId }
    public let peerId: String
    public var did: String?
    public var displayName: String
    public var alias: String?
    public var trustLevel: String // "self" | "verified" | "tofu" | "unverified"

    public init(
        peerId: String,
        did: String? = nil,
        displayName: String,
        alias: String? = nil,
        trustLevel: String = "tofu"
    ) {
        self.peerId = peerId
        self.did = did
        self.displayName = displayName
        self.alias = alias
        self.trustLevel = trustLevel
    }
}

public struct ThreadMessage: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public let peerId: String
    public let direction: String // "in" | "out"
    public let kind: String // "text" | "inline" | "blob" | "oid4vp.request" | "oid4vp.response" | "credential.disclosure"
    public var text: String?
    public var filename: String?
    public var contentType: String?
    public var fileSize: UInt64?
    public var docId: String?
    public var rawPayloadJson: String?
    public var verifiedSummary: String?
    public var disclosedClaims: [String: String]
    public var disclosureSource: String?
    public let timestampMs: Int64
    public var acked: Bool
    public var saved: Bool
    public var fulfilled: Bool

    public init(
        id: String,
        peerId: String,
        direction: String,
        kind: String,
        text: String? = nil,
        filename: String? = nil,
        contentType: String? = nil,
        fileSize: UInt64? = nil,
        docId: String? = nil,
        rawPayloadJson: String? = nil,
        verifiedSummary: String? = nil,
        disclosedClaims: [String: String] = [:],
        disclosureSource: String? = nil,
        timestampMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
        acked: Bool = false,
        saved: Bool = false,
        fulfilled: Bool = false
    ) {
        self.id = id
        self.peerId = peerId
        self.direction = direction
        self.kind = kind
        self.text = text
        self.filename = filename
        self.contentType = contentType
        self.fileSize = fileSize
        self.docId = docId
        self.rawPayloadJson = rawPayloadJson
        self.verifiedSummary = verifiedSummary
        self.disclosedClaims = disclosedClaims
        self.disclosureSource = disclosureSource
        self.timestampMs = timestampMs
        self.acked = acked
        self.saved = saved
        self.fulfilled = fulfilled
    }
}

public struct ConversationThread: Equatable, Identifiable, Sendable {
    public var id: String { peer.peerId }
    public let peer: ThreadPeer
    public let messages: [ThreadMessage]
    public let unreadCount: Int

    public var lastMessage: ThreadMessage? { messages.last }
    public var lastTimestampMs: Int64 { lastMessage?.timestampMs ?? 0 }
    public var hasPendingCredentialRequest: Bool {
        messages.contains { $0.direction == "in" && $0.kind == "oid4vp.request" && !$0.fulfilled }
    }
}

public struct RequestedClaimSpec: Equatable, Identifiable, Sendable {
    public var id: String { key }
    public let key: String
    public let label: String
    public let sensitive: Bool
    public let namespace: String?
}

public struct ParsedCredentialRequest: Equatable, Sendable {
    public let docType: String?
    public let claims: [RequestedClaimSpec]
    public let requestsIndividualNumber: Bool
    public let statutoryLawName: String?
    public let statutoryPurpose: String?
}

public enum CredentialPayloadCodec {
    public static let kindSelectiveDisclosure = "credential.disclosure"

    public static func parseOid4vpRequest(_ rawJson: String?) -> ParsedCredentialRequest {
        guard let rawJson, !rawJson.isEmpty,
              let data = rawJson.data(using: .utf8),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            return ParsedCredentialRequest(
                docType: nil,
                claims: [],
                requestsIndividualNumber: false,
                statutoryLawName: nil,
                statutoryPurpose: nil
            )
        }
        let basis = root["statutory_basis"] as? [String: Any]
        let lawName = (basis?["law_name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let purpose = (basis?["purpose"] as? String).flatMap { $0.isEmpty ? nil : $0 }

        var dcqlObj: [String: Any] = root
        if let dcqlStr = root["dcql_query_json"] as? String,
           let dcqlData = dcqlStr.data(using: .utf8),
           let parsed = (try? JSONSerialization.jsonObject(with: dcqlData)) as? [String: Any] {
            dcqlObj = parsed
        } else if let direct = root["dcql_query"] as? [String: Any] {
            dcqlObj = direct
        }

        var docType: String? = nil
        var specs: [RequestedClaimSpec] = []
        if let creds = dcqlObj["credentials"] as? [[String: Any]], let first = creds.first {
            if let meta = first["meta"] as? [String: Any], let dt = meta["doctype_value"] as? String, !dt.isEmpty {
                docType = dt
            }
            if let claims = first["claims"] as? [[String: Any]] {
                for c in claims {
                    let key: String
                    if let path = c["path"] as? [String], let last = path.last {
                        key = last
                    } else if let claimName = c["claim_name"] as? String {
                        key = claimName
                    } else {
                        continue
                    }
                    if !key.isEmpty {
                        specs.append(
                            RequestedClaimSpec(
                                key: key,
                                label: friendlyClaimLabel(key),
                                sensitive: isSensitiveClaimKey(key),
                                namespace: (c["path"] as? [String]).flatMap { $0.count == 2 ? $0.first : nil }
                            )
                        )
                    }
                }
            }
        }
        return ParsedCredentialRequest(
            docType: docType,
            claims: specs,
            requestsIndividualNumber: (dcqlObj["credentials"] as? [[String: Any]] ?? []).contains { credential in
                (credential["claims"] as? [[String: Any]] ?? []).contains { claim in
                    isSensitiveClaimKey(claim["claim_name"] as? String ?? "") ||
                        (claim["path"] as? [String] ?? []).dropFirst().contains(where: isSensitiveClaimKey)
                }
            },
            statutoryLawName: lawName,
            statutoryPurpose: purpose
        )
    }

    public static func encodeSelectiveDisclosure(
        source: String,
        documentKind: String,
        claims: [String: String],
        requestEnvelopeId: String?
    ) throws -> String {
        var obj: [String: Any] = [
            "schema": "sorane.credential.disclosure.v1",
            "source": source,
            "document_kind": documentKind,
            "claims": claims,
        ]
        if let requestEnvelopeId {
            obj["in_reply_to"] = requestEnvelopeId
        }
        let data = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
        guard let str = String(data: data, encoding: .utf8) else {
            throw SendClientError.encodingError("Failed to encode selective disclosure JSON")
        }
        return str
    }

    public static func decodeSelectiveDisclosure(_ rawJson: String?) -> (source: String?, claims: [String: String]) {
        guard let rawJson, !rawJson.isEmpty,
              let data = rawJson.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            return (nil, [:])
        }
        let source = (obj["source"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let claims = obj["claims"] as? [String: String] ?? [:]
        return (source, claims)
    }

    public static func friendlyClaimLabel(_ key: String) -> String {
        switch key.lowercased() {
        case "name", "full_name": return "氏名"
        case "family_name": return "姓"
        case "given_name": return "名"
        case "date_of_birth", "birth_date": return "生年月日"
        case "address", "resident_address": return "住所"
        case "sex", "gender": return "性別"
        case "nationality": return "国籍"
        case "expiry_date": return "有効期限"
        case "individual_number", "my_number", "personal_number": return "個人番号（12桁）"
        case "portrait": return "顔写真"
        default: return key
        }
    }

    static let ordinaryClaimKeys: Set<String> = ["name", "date_of_birth", "address", "sex", "nationality", "expiry_date"]
    static let myNumberDocType = "jp.go.digital.mynumber.1"

    static func myNumberDisclosureKeys(_ request: ParsedCredentialRequest) -> Set<String> {
        guard request.docType == myNumberDocType, !request.requestsIndividualNumber else { return [] }
        return Set(request.claims.filter { $0.namespace == myNumberDocType }.compactMap { claim in
            switch claim.key.lowercased() {
            case "name", "full_name": return "name"
            case "date_of_birth", "birth_date": return "date_of_birth"
            case "address", "resident_address": return "address"
            case "sex", "gender": return "sex"
            default: return nil
            }
        })
    }

    public static func isSensitiveClaimKey(_ key: String) -> Bool {
        let compact = key.lowercased().filter { $0.isLetter || $0.isNumber }
        return ["individualnumber", "mynumber", "personalnumber", "kojinbango"].contains { compact.hasSuffix($0) }
    }
}

public struct ThreadStoreSnapshot: Codable, Sendable {
    public var peers: [String: ThreadPeer]
    public var messages: [ThreadMessage]
    public var unreadCounts: [String: Int]

    public init(
        peers: [String: ThreadPeer] = [:],
        messages: [ThreadMessage] = [],
        unreadCounts: [String: Int] = [:]
    ) {
        self.peers = peers
        self.messages = messages
        self.unreadCounts = unreadCounts
    }
}

/// Protected local file persistence for conversation threads (excluded from iCloud backup).
public final class LocalThreadStore: @unchecked Sendable {
    private let fileURL: URL

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
        } else {
            let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            self.fileURL = base
                .appendingPathComponent("SoraneSend", isDirectory: true)
                .appendingPathComponent("threads-v1.json")
        }
    }

    public func load() -> ThreadStoreSnapshot {
        guard FileManager.default.fileExists(atPath: fileURL.path),
              let data = try? Data(contentsOf: fileURL),
              let decoded = try? JSONDecoder().decode(ThreadStoreSnapshot.self, from: data)
        else {
            return ThreadStoreSnapshot()
        }
        return decoded
    }

    public func save(_ snapshot: ThreadStoreSnapshot) {
        var trimmed = snapshot
        if trimmed.messages.count > 500 {
            trimmed.messages = Array(trimmed.messages.suffix(500))
        }
        guard let data = try? JSONEncoder().encode(trimmed) else { return }
        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        #if os(iOS)
        try? data.write(to: fileURL, options: [.atomic, .completeFileProtection])
        #else
        try? data.write(to: fileURL, options: [.atomic])
        #endif
        var mutableURL = fileURL
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }
}
