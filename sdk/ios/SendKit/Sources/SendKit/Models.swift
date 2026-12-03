// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

public enum SendClientError: Error, LocalizedError, Equatable {
    case relayStatus(status: Int, body: String)
    case malformedResponse(String)
    case unsafeURL(String)
    case quarantined
    case tofuKeyMismatch(alias: String, expected: String, actual: String)
    case ffiError(String)
    case encodingError(String)
    case unsupportedPlatform(String)

    public var errorDescription: String? {
        switch self {
        case let .relayStatus(status, body):
            return "Relay returned status \(status): \(body)"
        case let .malformedResponse(msg):
            return "Malformed relay response: \(msg)"
        case let .unsafeURL(msg):
            return "Unsafe URL rejected: \(msg)"
        case .quarantined:
            return "Blob quarantined: sender trust level below policy"
        case let .tofuKeyMismatch(alias, expected, actual):
            return "TOFU key mismatch for \(alias): pinned \(expected), got \(actual)"
        case let .ffiError(msg):
            return "Crypto FFI error: \(msg)"
        case let .encodingError(msg):
            return "Encoding error: \(msg)"
        case let .unsupportedPlatform(msg):
            return "Unsupported on this OS version: \(msg)"
        }
    }
}

public enum TrustLevel: String, Codable, Equatable, Sendable {
    case unknown
    case unverified
    case tofu
    case verified

    public var rank: Int {
        switch self {
        case .unknown: return 0
        case .unverified: return 1
        case .tofu: return 2
        case .verified: return 3
        }
    }
}

public struct PullPolicy: Equatable, Sendable {
    public let quarantineUnknownSenders: Bool
    public let minTrustLevel: TrustLevel

    public init(
        quarantineUnknownSenders: Bool = true,
        minTrustLevel: TrustLevel = .tofu
    ) {
        self.quarantineUnknownSenders = quarantineUnknownSenders
        self.minTrustLevel = minTrustLevel
    }
}

public struct RelayEndpoint: Codable, Equatable, Sendable {
    public let priority: UInt32
    public let url: String
    public let provider: String

    public init(priority: UInt32, url: String, provider: String) {
        self.priority = priority
        self.url = url
        self.provider = provider
    }
}

public struct DeliveryPayload: Codable, Equatable, Sendable {
    public let kind: String
    public let filename: String?
    public let body: DeliveryBody
    public let expiresAt: UInt64?

    enum CodingKeys: String, CodingKey {
        case kind
        case filename
        case body
        case expiresAt = "expires_at"
    }

    public init(kind: String, filename: String? = nil, body: DeliveryBody, expiresAt: UInt64? = nil) {
        self.kind = kind
        self.filename = filename
        self.body = body
        self.expiresAt = expiresAt
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try container.decode(String.self, forKey: .kind)
        let filename = try container.decodeIfPresent(String.self, forKey: .filename)
        let expiresAt = try container.decodeIfPresent(UInt64.self, forKey: .expiresAt)
        var body = try container.decode(DeliveryBody.self, forKey: .body)

        // Interoperate with send-types / Android wire format where oid4vp payloads are carried in DeliveryBody.text JSON.
        if case let .text(rawJson) = body, let data = rawJson.data(using: .utf8) {
            if kind == "oid4vp.request", let req = try? JSONDecoder().decode(Oid4vpRequestPayload.self, from: data) {
                body = .oid4vpRequest(req)
            } else if kind == "oid4vp.response", let resp = try? JSONDecoder().decode(Oid4vpResponsePayload.self, from: data) {
                body = .oid4vpResponse(resp)
            }
        }

        self.kind = kind
        self.filename = filename
        self.body = body
        self.expiresAt = expiresAt
    }
}

public enum DeliveryBody: Codable, Equatable, Sendable {
    case text(String)
    case inline(bytesB64: String)
    case blob(BlobRef)
    case oid4vpRequest(Oid4vpRequestPayload)
    case oid4vpResponse(Oid4vpResponsePayload)
    case json(String)

    enum CodingKeys: String, CodingKey {
        case type
        case text
        case bytesB64 = "bytes_b64"
        case dataB64 = "data_b64"
        case blobRef = "blob_ref"
        case protocolName = "protocol"
        case nonce
        case clientId = "client_id"
        case dcqlQuery = "dcql_query"
        case signedRequestJwt = "signed_request_jwt"
        case ephemeralPublicJwk = "ephemeral_public_jwk"
        case statutoryBasis = "statutory_basis"
        case credential
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let type = try container.decode(String.self, forKey: .type)
        switch type {
        case "text":
            let text = try container.decode(String.self, forKey: .text)
            self = .text(text)
        case "inline":
            if let b64 = try container.decodeIfPresent(String.self, forKey: .bytesB64) {
                self = .inline(bytesB64: b64)
            } else {
                let b64 = try container.decode(String.self, forKey: .dataB64)
                self = .inline(bytesB64: b64)
            }
        case "blob":
            let ref = try container.decode(BlobRef.self, forKey: .blobRef)
            self = .blob(ref)
        case "oid4vp.request":
            let proto = try container.decodeIfPresent(String.self, forKey: .protocolName) ?? "openid4vp-v1-signed"
            let nonce = try container.decode(String.self, forKey: .nonce)
            let clientId = try container.decode(String.self, forKey: .clientId)
            let dcql = try container.decode(AnyCodableValue.self, forKey: .dcqlQuery)
            let dcqlJson = try dcql.toJsonString()
            let jwt = try container.decodeIfPresent(String.self, forKey: .signedRequestJwt)
            let jwk = try container.decodeIfPresent(AnyCodableValue.self, forKey: .ephemeralPublicJwk)
            let jwkJson = try jwk?.toJsonString()
            let basis = try container.decodeIfPresent(StatutoryBasisDto.self, forKey: .statutoryBasis)
            self = .oid4vpRequest(
                Oid4vpRequestPayload(
                    protocolName: proto,
                    nonce: nonce,
                    clientId: clientId,
                    dcqlQueryJson: dcqlJson,
                    signedRequestJwt: jwt,
                    ephemeralPublicJwkJson: jwkJson,
                    statutoryBasis: basis
                )
            )
        case "oid4vp.response":
            let proto = try container.decode(String.self, forKey: .protocolName)
            let cred = try container.decode(AnyCodableValue.self, forKey: .credential)
            self = .oid4vpResponse(
                Oid4vpResponsePayload(
                    protocolName: proto,
                    credentialJson: try cred.toJsonString()
                )
            )
        default:
            self = .json(type)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case let .text(text):
            try container.encode("text", forKey: .type)
            try container.encode(text, forKey: .text)
        case let .inline(bytesB64):
            try container.encode("inline", forKey: .type)
            try container.encode(bytesB64, forKey: .bytesB64)
        case let .blob(ref):
            try container.encode("blob", forKey: .type)
            try container.encode(ref, forKey: .blobRef)
        case let .oid4vpRequest(req):
            let jsonData = try JSONEncoder().encode(req)
            guard let jsonStr = String(data: jsonData, encoding: .utf8) else {
                throw SendClientError.encodingError("Failed to encode Oid4vpRequestPayload")
            }
            try container.encode("text", forKey: .type)
            try container.encode(jsonStr, forKey: .text)
        case let .oid4vpResponse(resp):
            let jsonData = try JSONEncoder().encode(resp)
            guard let jsonStr = String(data: jsonData, encoding: .utf8) else {
                throw SendClientError.encodingError("Failed to encode Oid4vpResponsePayload")
            }
            try container.encode("text", forKey: .type)
            try container.encode(jsonStr, forKey: .text)
        case let .json(type):
            try container.encode(type, forKey: .type)
        }
    }
}

public struct BlobRef: Codable, Equatable, Sendable {
    public let blobId: String
    public let plainSha256: String
    public let blobKey: String
    public let blobIv: String
    public let filename: String
    public let mimeType: String
    public let size: UInt64
    public let chunkSize: UInt64?
    public let chunkCount: UInt64?
    public let hostingMode: String?
    public let blobUrl: String?

    enum CodingKeys: String, CodingKey {
        case blobId = "blob_id"
        case plainSha256 = "plain_sha256"
        case blobKey = "blob_key"
        case blobIv = "blob_iv"
        case filename
        case mimeType = "mime_type"
        case size
        case chunkSize = "chunk_size"
        case chunkCount = "chunk_count"
        case hostingMode = "hosting_mode"
        case blobUrl = "blob_url"
    }

    public init(
        blobId: String,
        plainSha256: String,
        blobKey: String,
        blobIv: String,
        filename: String,
        mimeType: String,
        size: UInt64,
        chunkSize: UInt64? = nil,
        chunkCount: UInt64? = nil,
        hostingMode: String? = nil,
        blobUrl: String? = nil
    ) {
        self.blobId = blobId
        self.plainSha256 = plainSha256
        self.blobKey = blobKey
        self.blobIv = blobIv
        self.filename = filename
        self.mimeType = mimeType
        self.size = size
        self.chunkSize = chunkSize
        self.chunkCount = chunkCount
        self.hostingMode = hostingMode
        self.blobUrl = blobUrl
    }
}

public struct AliasBindingRecord: Codable, Equatable, Sendable {
    public let alias: String
    public let did: String
    public let keyHash: String
    public let displayName: String?

    enum CodingKeys: String, CodingKey {
        case alias
        case did
        case keyHash = "key_hash"
        case displayName = "display_name"
    }
}

public struct WellKnownSendDescriptor: Codable, Equatable, Sendable {
    public let schema: String
    public let domain: String
    public let did: String
    public let keyHash: String
    public let relays: [RelayEndpoint]
    public let updatedAt: UInt64?

    enum CodingKeys: String, CodingKey {
        case schema
        case domain
        case did
        case keyHash = "key_hash"
        case relays
        case updatedAt = "updated_at"
    }
}

public struct SendResult: Equatable, Sendable {
    public let envelopeId: String
    public let submissionReceiptJson: String?
}

public struct InboxItem: Equatable, Sendable {
    public let envelopeId: String
    public let senderDid: String
    public let docId: String
    public let contentType: String
    public let payload: DeliveryPayload
    public let receivedAt: UInt64
}

/// Lightweight JSON-value wrapper for embedding arbitrary JSON objects in Codable structs.
public enum AnyCodableValue: Codable, Equatable, Sendable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([AnyCodableValue])
    case object([String: AnyCodableValue])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? container.decode(Double.self) {
            self = .number(n)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let a = try? container.decode([AnyCodableValue].self) {
            self = .array(a)
        } else if let o = try? container.decode([String: AnyCodableValue].self) {
            self = .object(o)
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid JSON value")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null: try container.encodeNil()
        case let .bool(b): try container.encode(b)
        case let .number(n): try container.encode(n)
        case let .string(s): try container.encode(s)
        case let .array(a): try container.encode(a)
        case let .object(o): try container.encode(o)
        }
    }

    public func toJsonString() throws -> String {
        let data = try JSONEncoder().encode(self)
        guard let str = String(data: data, encoding: .utf8) else {
            throw SendClientError.encodingError("Failed to encode JSON value")
        }
        return str
    }

    public static func fromJsonString(_ json: String) throws -> AnyCodableValue {
        guard let data = json.data(using: .utf8) else {
            throw SendClientError.encodingError("Invalid UTF-8 JSON string")
        }
        return try JSONDecoder().decode(AnyCodableValue.self, from: data)
    }
}
