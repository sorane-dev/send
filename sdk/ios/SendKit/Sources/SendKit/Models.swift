// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

public enum SendClientError: Error, LocalizedError, Equatable {
    case relayStatus(status: Int, body: String)
    case malformedResponse(String)
    case unsafeURL(String)
    case tofuKeyMismatch(alias: String, expected: String, actual: String)
    case ffiError(String)
    case encodingError(String)

    public var errorDescription: String? {
        switch self {
        case let .relayStatus(status, body):
            return "Relay returned status \(status): \(body)"
        case let .malformedResponse(msg):
            return "Malformed relay response: \(msg)"
        case let .unsafeURL(msg):
            return "Unsafe URL rejected: \(msg)"
        case let .tofuKeyMismatch(alias, expected, actual):
            return "TOFU key mismatch for \(alias): pinned \(expected), got \(actual)"
        case let .ffiError(msg):
            return "Crypto FFI error: \(msg)"
        case let .encodingError(msg):
            return "Encoding error: \(msg)"
        }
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
}

public enum DeliveryBody: Codable, Equatable, Sendable {
    case text(String)
    case json(Data)

    enum CodingKeys: String, CodingKey {
        case type
        case text
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let type = try container.decode(String.self, forKey: .type)
        if type == "text" {
            let text = try container.decode(String.self, forKey: .text)
            self = .text(text)
        } else {
            let raw = try JSONEncoder().encode([String: String]())
            self = .json(raw)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case let .text(text):
            try container.encode("text", forKey: .type)
            try container.encode(text, forKey: .text)
        case .json:
            try container.encode("json", forKey: .type)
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
