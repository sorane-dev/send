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

public struct ApprovalAttestation: Codable, Equatable, Sendable {
    public let schema: String
    public let approvedByDid: String
    public let recipientDid: String
    public let docSha256: String
    public let delegationDigest: String
    public let approvedAt: UInt64
    public let proof: String

    enum CodingKeys: String, CodingKey {
        case schema
        case approvedByDid = "approved_by_did"
        case recipientDid = "recipient_did"
        case docSha256 = "doc_sha256"
        case delegationDigest = "delegation_digest"
        case approvedAt = "approved_at"
        case proof
    }

    public init(
        schema: String = "sorane.delivery.approval.v1",
        approvedByDid: String,
        recipientDid: String,
        docSha256: String,
        delegationDigest: String,
        approvedAt: UInt64,
        proof: String
    ) {
        self.schema = schema
        self.approvedByDid = approvedByDid
        self.recipientDid = recipientDid
        self.docSha256 = docSha256
        self.delegationDigest = delegationDigest
        self.approvedAt = approvedAt
        self.proof = proof
    }
}

public struct ActorRuntimeMeta: Codable, Equatable, Sendable {
    public let client: String?
    public let skill: String?
    public let taskId: String?

    enum CodingKeys: String, CodingKey {
        case client
        case skill
        case taskId = "task_id"
    }

    public init(client: String? = nil, skill: String? = nil, taskId: String? = nil) {
        self.client = client
        self.skill = skill
        self.taskId = taskId
    }
}

public struct ActorClaim: Codable, Equatable, Sendable {
    public let actorType: String
    public let actorDid: String
    public let onBehalfOf: String
    public let signingKeyId: String
    public let delegationDigest: String
    public let delegationVc: AnyCodableValue?
    public let runtime: ActorRuntimeMeta?
    public let humanApproval: ApprovalAttestation?

    enum CodingKeys: String, CodingKey {
        case actorType = "actor_type"
        case actorDid = "actor_did"
        case onBehalfOf = "on_behalf_of"
        case signingKeyId = "signing_key_id"
        case delegationDigest = "delegation_digest"
        case delegationVc = "delegation_vc"
        case runtime
        case humanApproval = "human_approval"
    }

    public init(
        actorType: String,
        actorDid: String,
        onBehalfOf: String,
        signingKeyId: String,
        delegationDigest: String,
        delegationVc: AnyCodableValue? = nil,
        runtime: ActorRuntimeMeta? = nil,
        humanApproval: ApprovalAttestation? = nil
    ) {
        self.actorType = actorType
        self.actorDid = actorDid
        self.onBehalfOf = onBehalfOf
        self.signingKeyId = signingKeyId
        self.delegationDigest = delegationDigest
        self.delegationVc = delegationVc
        self.runtime = runtime
        self.humanApproval = humanApproval
    }
}

public struct AgentApprovalRequest: Codable, Equatable, Sendable {
    public let kind: String?
    public let requestId: String?
    public let draftId: String?
    public let agentDid: String?
    public let recipientDid: String
    public let recipientLabel: String?
    public let docSha256: String
    public let delegationDigest: String
    public let agentLabel: String?
    public let summary: String?
    public let requestedAt: UInt64?
    public let replyToDid: String?

    enum CodingKeys: String, CodingKey {
        case kind
        case requestId = "request_id"
        case draftId = "draft_id"
        case agentDid = "agent_did"
        case recipientDid = "recipient_did"
        case recipientLabel = "recipient_label"
        case docSha256 = "doc_sha256"
        case delegationDigest = "delegation_digest"
        case agentLabel = "agent_label"
        case summary
        case requestedAt = "requested_at"
        case replyToDid = "reply_to_did"
    }

    public init(
        kind: String? = "agent.approval.request",
        requestId: String? = nil,
        draftId: String? = nil,
        agentDid: String? = nil,
        recipientDid: String,
        recipientLabel: String? = nil,
        docSha256: String,
        delegationDigest: String,
        agentLabel: String? = nil,
        summary: String? = nil,
        requestedAt: UInt64? = nil,
        replyToDid: String? = nil
    ) {
        self.kind = kind
        self.requestId = requestId
        self.draftId = draftId
        self.agentDid = agentDid
        self.recipientDid = recipientDid
        self.recipientLabel = recipientLabel
        self.docSha256 = docSha256
        self.delegationDigest = delegationDigest
        self.agentLabel = agentLabel
        self.summary = summary
        self.requestedAt = requestedAt
        self.replyToDid = replyToDid
    }
}

public struct DeliveryPayload: Codable, Equatable, Sendable {
    public let kind: String
    public let filename: String?
    public let body: DeliveryBody
    public let expiresAt: UInt64?
    public let act: ActorClaim?
    public let callId: String?

    enum CodingKeys: String, CodingKey {
        case kind
        case filename
        case body
        case text
        case bodyBytes = "body_bytes"
        case blobRef = "blob_ref"
        case callId = "call_id"
        case expiresAt = "expires_at"
        case act
    }

    public init(
        kind: String,
        filename: String? = nil,
        body: DeliveryBody,
        expiresAt: UInt64? = nil,
        act: ActorClaim? = nil,
        callId: String? = nil
    ) {
        self.kind = kind
        self.filename = filename
        self.body = body
        self.expiresAt = expiresAt
        self.act = act
        self.callId = callId
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try container.decode(String.self, forKey: .kind)
        let filename = try container.decodeIfPresent(String.self, forKey: .filename)
        let expiresAt = try container.decodeIfPresent(UInt64.self, forKey: .expiresAt)
        let act = try container.decodeIfPresent(ActorClaim.self, forKey: .act)
        let callId = try container.decodeIfPresent(String.self, forKey: .callId)

        var body: DeliveryBody
        if container.contains(.body) {
            body = try container.decode(DeliveryBody.self, forKey: .body)
        } else if let ref = try container.decodeIfPresent(BlobRef.self, forKey: .blobRef) {
            body = .blob(ref)
        } else if let b64 = try container.decodeIfPresent(String.self, forKey: .bodyBytes) {
            body = .inline(bytesB64: b64)
        } else if let text = try container.decodeIfPresent(String.self, forKey: .text) {
            body = .text(text)
        } else {
            body = .json(kind)
        }

        // Interoperate with send-types / Android / TS wire format where oid4vp payloads are carried in text JSON.
        if case let .text(rawJson) = body, let data = rawJson.data(using: .utf8) {
            if kind == "oid4vp.request", let req = try? JSONDecoder().decode(Oid4vpRequestPayload.self, from: data) {
                body = .oid4vpRequest(req)
            } else if kind == "oid4vp.response", let resp = try? JSONDecoder().decode(Oid4vpResponsePayload.self, from: data) {
                body = .oid4vpResponse(resp)
            }
        }

        self.init(kind: kind, filename: filename, body: body, expiresAt: expiresAt, act: act, callId: callId)
    }

    public func encode(to encoder: Encoder) throws {
        // Emit canonical flat JSON Schema DeliveryPayload format ({ kind, filename?, text?, body_bytes?, blob_ref?, call_id?, expires_at?, act? }).
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(kind, forKey: .kind)
        try container.encodeIfPresent(filename, forKey: .filename)
        try container.encodeIfPresent(expiresAt, forKey: .expiresAt)
        try container.encodeIfPresent(act, forKey: .act)
        try container.encodeIfPresent(callId, forKey: .callId)
        switch body {
        case let .text(text):
            try container.encode(text, forKey: .text)
        case let .inline(bytesB64):
            try container.encode(bytesB64, forKey: .bodyBytes)
        case let .blob(ref):
            try container.encode(ref, forKey: .blobRef)
        case let .oid4vpRequest(req):
            let jsonData = try JSONEncoder().encode(req)
            guard let jsonStr = String(data: jsonData, encoding: .utf8) else {
                throw SendClientError.encodingError("Failed to encode Oid4vpRequestPayload")
            }
            try container.encode(jsonStr, forKey: .text)
        case let .oid4vpResponse(resp):
            let jsonData = try JSONEncoder().encode(resp)
            guard let jsonStr = String(data: jsonData, encoding: .utf8) else {
                throw SendClientError.encodingError("Failed to encode Oid4vpResponsePayload")
            }
            try container.encode(jsonStr, forKey: .text)
        case .json:
            break
        }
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
    public let cipherSha256: String?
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
        case cipherSha256 = "cipher_sha256"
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
        cipherSha256: String? = nil,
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
        self.cipherSha256 = cipherSha256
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
    public let verifiedActorJson: String?

    public init(
        envelopeId: String,
        senderDid: String,
        docId: String,
        contentType: String,
        payload: DeliveryPayload,
        receivedAt: UInt64,
        verifiedActorJson: String? = nil
    ) {
        self.envelopeId = envelopeId
        self.senderDid = senderDid
        self.docId = docId
        self.contentType = contentType
        self.payload = payload
        self.receivedAt = receivedAt
        self.verifiedActorJson = verifiedActorJson
    }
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

public struct StorageBucket: Codable, Identifiable, Sendable {
    public let id: String
    public let label: String
    public let endpoint: String
    public let bucket: String
    public let region: String
    public let forcePathStyle: Bool
    public let maxFileBytes: UInt64
    public let active: Bool
}

public struct StorageBuckets: Codable, Sendable {
    public let buckets: [StorageBucket]
    public let defaultId: String?
    enum CodingKeys: String, CodingKey { case buckets; case defaultId = "default_id" }
}

struct RegisteredStorageBucket: Codable { let bucket: StorageBucket }

public struct StorageBucketRegistration: Codable, Sendable {
    public let label: String
    public let endpoint: String
    public let bucket: String
    public let region: String
    public let forcePathStyle: Bool?
    public let accessKeyId: String
    public let secretAccessKey: String
    enum CodingKeys: String, CodingKey {
        case label, endpoint, bucket, region
        case forcePathStyle = "force_path_style"
        case accessKeyId = "access_key_id"
        case secretAccessKey = "secret_access_key"
    }

    public init(label: String, endpoint: String, bucket: String, region: String,
                forcePathStyle: Bool? = nil, accessKeyId: String, secretAccessKey: String) {
        self.label = label
        self.endpoint = endpoint
        self.bucket = bucket
        self.region = region
        self.forcePathStyle = forcePathStyle
        self.accessKeyId = accessKeyId
        self.secretAccessKey = secretAccessKey
    }
}
