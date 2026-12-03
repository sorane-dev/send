// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
import CryptoKit

public final class SendClient: @unchecked Sendable {
    private let session: URLSession
    private let relayBase: String
    private let enforceSsrf: Bool
    private let noRedirectDelegate = NoRedirectDelegate()
    private let decoder = JSONDecoder()
    private let encoder = JSONEncoder()

    public init(relayBase: String, session: URLSession = .shared, enforceSsrf: Bool = true) {
        self.relayBase = relayBase.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.session = session
        self.enforceSsrf = enforceSsrf
    }

    private static func validateHex64(_ value: String, label: String) throws {
        guard value.count == 64,
              value.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) })
        else {
            throw SendClientError.unsafeURL("Invalid \(label): must match ^[0-9a-f]{64}$")
        }
    }

    private func dataNoRedirect(for request: URLRequest) async throws -> (Data, URLResponse) {
        try await session.data(for: request, delegate: noRedirectDelegate)
    }

    // MARK: - Auth

    private func authHeaders(for identity: SendIdentity) async throws -> [String: String] {
        try Self.validateHex64(identity.keyHash, label: "keyHash")
        guard let url = URL(string: "\(relayBase)/challenge?recipient_bucket=\(identity.keyHash)") else {
            throw SendClientError.unsafeURL("Invalid challenge URL")
        }
        let req = URLRequest(url: url)
        let (data, response) = try await dataNoRedirect(for: req)
        try ensureSuccess(response: response, data: data)

        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let nonce = obj["nonce"] as? String
        else {
            throw SendClientError.malformedResponse("Missing challenge nonce")
        }

        let sigB64: String
        do {
            sigB64 = try signChallenge(
                identityJson: identity.identityJson,
                nonce: nonce,
                bucket: identity.keyHash
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }

        return [
            "x-delivery-did": identity.did,
            "x-delivery-nonce": nonce,
            "x-delivery-sig": sigB64,
        ]
    }

    // MARK: - Manifests

    public func publishManifest(
        identity: SendIdentity,
        seq: UInt64,
        ttlSec: UInt64 = 86_400 * 30
    ) async throws -> String {
        try Self.validateHex64(identity.keyHash, label: "keyHash")
        let nowSec = UInt64(Date().timeIntervalSince1970)
        let relays = [RelayEndpoint(priority: 1, url: relayBase, provider: "custom")]
        let relaysData = try encoder.encode(relays)
        guard let relaysJson = String(data: relaysData, encoding: .utf8) else {
            throw SendClientError.encodingError("Failed to encode relays")
        }

        let manifestJson: String
        do {
            manifestJson = try buildAndSignManifest(
                identityJson: identity.identityJson,
                seq: seq,
                relaysJson: relaysJson,
                nowSec: nowSec,
                ttlSec: ttlSec
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }

        guard let url = URL(string: "\(relayBase)/manifests/\(identity.keyHash)"),
              let body = manifestJson.data(using: .utf8)
        else {
            throw SendClientError.unsafeURL("Invalid manifest URL")
        }

        var req = URLRequest(url: url)
        req.httpMethod = "PUT"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = body

        let (data, response) = try await dataNoRedirect(for: req)
        try ensureSuccess(response: response, data: data)
        return manifestJson
    }

    public func getManifestJson(keyHash: String) async throws -> String {
        try Self.validateHex64(keyHash, label: "keyHash")
        guard let url = URL(string: "\(relayBase)/manifests/\(keyHash)") else {
            throw SendClientError.unsafeURL("Invalid manifest URL")
        }
        let (data, response) = try await dataNoRedirect(for: URLRequest(url: url))
        try ensureSuccess(response: response, data: data)
        guard let json = String(data: data, encoding: .utf8) else {
            throw SendClientError.malformedResponse("Non-UTF8 manifest response")
        }
        let nowSec = UInt64(Date().timeIntervalSince1970)
        do {
            try verifyManifest(manifestJson: json, nowSec: nowSec)
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let subjectDid = obj["subject_did"] as? String
        else {
            throw SendClientError.malformedResponse("Manifest missing subject_did")
        }
        let derivedKeyHash: String
        do {
            derivedKeyHash = try keyHashFromDidStr(did: subjectDid)
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
        guard derivedKeyHash == keyHash else {
            throw SendClientError.malformedResponse(
                "Manifest subject_did keyHash mismatch: expected \(keyHash), got \(derivedKeyHash)"
            )
        }
        return json
    }

    // MARK: - Send

    public func sendText(
        sender: SendIdentity,
        recipientKeyHash: String,
        text: String
    ) async throws -> SendResult {
        let payload = DeliveryPayload(kind: "text", body: .text(text))
        return try await sendPayload(
            sender: sender,
            recipientKeyHash: recipientKeyHash,
            contentType: "text/plain; charset=utf-8",
            payload: payload
        )
    }

    public func sendInline(
        sender: SendIdentity,
        recipientKeyHash: String,
        bytes: Data,
        filename: String,
        mimeType: String = "application/octet-stream"
    ) async throws -> SendResult {
        let b64 = encodeBase64UrlUnpadded(bytes)
        let payload = DeliveryPayload(
            kind: "inline",
            filename: filename,
            body: .inline(bytesB64: b64)
        )
        return try await sendPayload(
            sender: sender,
            recipientKeyHash: recipientKeyHash,
            contentType: mimeType,
            payload: payload
        )
    }

    public func sendOid4vpRequest(
        sender: SendIdentity,
        recipientKeyHash: String,
        request: Oid4vpRequestPayload
    ) async throws -> SendResult {
        let payload = DeliveryPayload(kind: "oid4vp.request", body: .oid4vpRequest(request))
        return try await sendPayload(
            sender: sender,
            recipientKeyHash: recipientKeyHash,
            contentType: "application/json; charset=utf-8",
            payload: payload
        )
    }

    public func sendOid4vpResponse(
        sender: SendIdentity,
        recipientKeyHash: String,
        response: Oid4vpResponsePayload
    ) async throws -> SendResult {
        let payload = DeliveryPayload(kind: "oid4vp.response", body: .oid4vpResponse(response))
        return try await sendPayload(
            sender: sender,
            recipientKeyHash: recipientKeyHash,
            contentType: "application/json; charset=utf-8",
            payload: payload
        )
    }

    public func sendPayload(
        sender: SendIdentity,
        recipientKeyHash: String,
        contentType: String,
        payload: DeliveryPayload,
        docSha256: String? = nil,
        docId: String = UUID().uuidString.lowercased(),
        blobRelay: String? = nil
    ) async throws -> SendResult {
        try Self.validateHex64(recipientKeyHash, label: "recipientKeyHash")
        let manifestJson = try await getManifestJson(keyHash: recipientKeyHash)
        let nowSec = UInt64(Date().timeIntervalSince1970)
        let payloadData = try encoder.encode(payload)
        guard let payloadJson = String(data: payloadData, encoding: .utf8) else {
            throw SendClientError.encodingError("Failed to encode payload")
        }

        let sealed: SealedEnvelope
        do {
            sealed = try sealEnvelope(
                senderIdentityJson: sender.identityJson,
                recipientManifestJson: manifestJson,
                docId: docId,
                contentType: contentType,
                payloadJson: payloadJson,
                docSha256: docSha256,
                nowSec: nowSec
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }

        let relayUrls = extractRelayUrls(fromManifestJson: manifestJson)
        if let blobRelay, blobRelay != relayBase || !relayUrls.contains(blobRelay) {
            throw SendClientError.malformedResponse("Blob relay is missing from the manifest")
        }
        let submitAuth = blobRelay == nil ? [:] : try await authHeaders(for: sender)
        var lastError: Error?

        for base in blobRelay.map({ [$0] }) ?? relayUrls {
            if enforceSsrf {
                do {
                    try await SsrfGuard.validateHttpsUrlAsync(base)
                } catch {
                    lastError = error
                    continue
                }
            }
            guard let url = URL(string: "\(base)/submit") else { continue }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/cose", forHTTPHeaderField: "Content-Type")
            req.setValue(recipientKeyHash, forHTTPHeaderField: "x-delivery-recipient-bucket")
            req.httpBody = sealed.coseBytes
            for (name, value) in submitAuth { req.setValue(value, forHTTPHeaderField: name) }

            do {
                let (data, response) = try await dataNoRedirect(for: req)
                try ensureSuccess(response: response, data: data)
                let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any]
                var receiptJson: String?
                if let rc = obj?["submission_receipt"], !(rc is NSNull) {
                    let rcData = try JSONSerialization.data(withJSONObject: rc)
                    receiptJson = String(data: rcData, encoding: .utf8)
                }
                return SendResult(envelopeId: sealed.envelopeId, submissionReceiptJson: receiptJson)
            } catch {
                lastError = error
            }
        }

        throw lastError ?? SendClientError.malformedResponse("No relay available")
    }

    // MARK: - Inbox & Ack

    public func fetchInbox(
        recipient: SendIdentity,
        senderManifestProvider: ((String) async -> String?)? = nil
    ) async throws -> [InboxItem] {
        var cursor: String? = nil
        var seenCursors = Set<String>()
        var itemsOut: [InboxItem] = []
        let nowSec = UInt64(Date().timeIntervalSince1970)

        while true {
            var components = URLComponents(string: "\(relayBase)/inbox")
            if let cursor {
                components?.queryItems = [URLQueryItem(name: "cursor", value: cursor)]
            }
            guard let url = components?.url else {
                throw SendClientError.unsafeURL("Invalid inbox URL")
            }
            var req = URLRequest(url: url)
            for (k, v) in try await authHeaders(for: recipient) {
                req.setValue(v, forHTTPHeaderField: k)
            }
            let (data, response) = try await dataNoRedirect(for: req)
            try ensureSuccess(response: response, data: data)

            guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let items = obj["items"] as? [[String: Any]]
            else {
                throw SendClientError.malformedResponse("Missing inbox items array")
            }

            // Isolate per-item open/decode failures so a single poison-pill envelope cannot DoS the inbox.
            for item in items {
                guard let eid = item["envelope_id"] as? String,
                      let envStr = item["envelope"] as? String,
                      envStr.hasPrefix("sdd1:")
                else {
                    continue
                }
                let b64 = String(envStr.dropFirst(5))
                guard let coseData = decodeBase64UrlUnpadded(b64) else {
                    continue
                }

                let opened: OpenedEnvelopeInfo
                do {
                    if let provider = senderManifestProvider,
                       let senderHint = item["sender_did"] as? String,
                       let senderManifest = await provider(senderHint)
                    {
                        opened = try openEnvelopeWithManifest(
                            coseBytes: coseData,
                            recipientIdentityJson: recipient.identityJson,
                            senderManifestJson: senderManifest,
                            recipientAliases: [],
                            recipientSubmissionPolicyJson: nil,
                            requiredAction: nil,
                            docSha256: nil,
                            nowSec: nowSec
                        )
                    } else {
                        opened = try openEnvelopeWithManifest(
                            coseBytes: coseData,
                            recipientIdentityJson: recipient.identityJson,
                            senderManifestJson: nil,
                            recipientAliases: [],
                            recipientSubmissionPolicyJson: nil,
                            requiredAction: nil,
                            docSha256: nil,
                            nowSec: nowSec
                        )
                    }
                } catch {
                    continue
                }

                // Verify outer envelope_id matches cryptographic hash of the opened COSE envelope.
                if opened.envelopeId != eid {
                    continue
                }

                guard let payloadData = opened.payloadJson.data(using: .utf8),
                      let payload = try? decoder.decode(DeliveryPayload.self, from: payloadData)
                else {
                    continue
                }
                let receivedAt = (item["received_at"] as? NSNumber)?.uint64Value ?? 0

                itemsOut.append(
                    InboxItem(
                        envelopeId: eid,
                        senderDid: opened.senderDid,
                        docId: opened.docId,
                        contentType: opened.contentType,
                        payload: payload,
                        receivedAt: receivedAt,
                        verifiedActorJson: opened.verifiedActorJson
                    )
                )
            }

            guard let next = obj["next_cursor"] as? String, !next.isEmpty else {
                break
            }
            if next.count > 81 || seenCursors.count >= 128 || !seenCursors.insert(next).inserted {
                throw SendClientError.malformedResponse("Invalid or excessive inbox pagination")
            }
            cursor = next
        }

        return itemsOut
    }

    public func ackEnvelope(
        recipient: SendIdentity,
        envelopeId: String,
        blobIds: [String] = []
    ) async throws {
        for blobId in blobIds {
            try Self.validateHex64(blobId, label: "blobId")
        }
        let headers = try await authHeaders(for: recipient)
        let iso = ISO8601DateFormatter().string(from: Date())
        let subjectObj: [String: String] = [
            "id": recipient.did,
            "envelope_id": envelopeId,
            "status": "received",
        ]
        let subjectData = try JSONSerialization.data(withJSONObject: subjectObj)
        guard let subjectJson = String(data: subjectData, encoding: .utf8) else {
            throw SendClientError.encodingError("Failed to encode receipt subject")
        }

        let vcJson: String
        do {
            vcJson = try issueDeliveryReceipt(
                identityJson: recipient.identityJson,
                receiptType: "RecipientReceiptCredential",
                subjectJson: subjectJson,
                createdIso: iso
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
        guard let vcData = vcJson.data(using: .utf8),
              let vcObj = try JSONSerialization.jsonObject(with: vcData) as? [String: Any],
              let url = URL(string: "\(relayBase)/inbox/ack")
        else {
            throw SendClientError.encodingError("Failed to encode receipt")
        }

        var bodyObj: [String: Any] = [
            "envelope_ids": [envelopeId],
            "recipient_receipts": [envelopeId: vcObj],
        ]
        if !blobIds.isEmpty {
            bodyObj["blob_ids"] = blobIds
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (k, v) in headers {
            req.setValue(v, forHTTPHeaderField: k)
        }
        req.httpBody = try JSONSerialization.data(withJSONObject: bodyObj)

        let (data, response) = try await dataNoRedirect(for: req)
        try ensureSuccess(response: response, data: data)
    }

    // MARK: - Aliases & Discovery

    public func bindAlias(
        identity: SendIdentity,
        alias: String,
        displayName: String? = nil
    ) async throws -> AliasBindingRecord {
        let headers = try await authHeaders(for: identity)
        guard let url = URL(string: "\(relayBase)/aliases/bind") else {
            throw SendClientError.unsafeURL("Invalid alias bind URL")
        }
        var body: [String: Any] = ["alias": alias]
        if let displayName {
            body["display_name"] = displayName
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (k, v) in headers {
            req.setValue(v, forHTTPHeaderField: k)
        }
        req.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, response) = try await dataNoRedirect(for: req)
        try ensureSuccess(response: response, data: data)
        return try decoder.decode(AliasBindingRecord.self, from: data)
    }

    public func resolveAlias(alias: String, bearerToken: String? = nil) async throws -> AliasBindingRecord {
        var components = URLComponents(string: "\(relayBase)/aliases/resolve")
        components?.queryItems = [URLQueryItem(name: "alias", value: alias)]
        guard let url = components?.url else {
            throw SendClientError.unsafeURL("Invalid alias resolve URL")
        }
        var req = URLRequest(url: url)
        if let bearerToken {
            req.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        let (data, response) = try await dataNoRedirect(for: req)
        try ensureSuccess(response: response, data: data)
        return try decoder.decode(AliasBindingRecord.self, from: data)
    }

    public func resolveWellKnown(domain: String, enforceSsrf: Bool = true) async throws -> WellKnownSendDescriptor {
        let trimmed = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        let host = (trimmed.hasPrefix("web:") ? String(trimmed.dropFirst(4)) : trimmed)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let forbidden = CharacterSet(charactersIn: "/#?@\\:").union(.whitespacesAndNewlines)
        guard !host.isEmpty, host.rangeOfCharacter(from: forbidden) == nil else {
            throw SendClientError.unsafeURL("Invalid discovery domain: \(domain)")
        }
        let rawUrl = "https://\(host)/.well-known/sorane-send.json"
        guard let components = URLComponents(string: rawUrl),
              let parsedHost = components.host,
              parsedHost.lowercased() == host.lowercased(),
              let url = components.url
        else {
            throw SendClientError.unsafeURL("Invalid well-known URL for domain: \(host)")
        }
        if enforceSsrf && self.enforceSsrf {
            try await SsrfGuard.validateHttpsUrlAsync(rawUrl)
        }
        let (data, response) = try await dataNoRedirect(for: URLRequest(url: url))
        try ensureSuccess(response: response, data: data)
        guard let descJson = String(data: data, encoding: .utf8) else {
            throw SendClientError.malformedResponse("Non-UTF8 well-known descriptor")
        }
        do {
            try verifyWellKnownDescriptorJson(descJson: descJson)
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
        let desc = try decoder.decode(WellKnownSendDescriptor.self, from: data)
        let normalizedDescDomain = desc.domain.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        let normalizedHost = host.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        guard normalizedDescDomain == normalizedHost else {
            throw SendClientError.malformedResponse(
                "Well-known descriptor domain mismatch: expected \(normalizedHost), got \(normalizedDescDomain)"
            )
        }
        return desc
    }

    // MARK: - Blobs

    public func storageBuckets(identity: SendIdentity) async throws -> StorageBuckets {
        let data = try await authenticatedRequest(identity, "GET", "storage/buckets")
        return try decoder.decode(StorageBuckets.self, from: data)
    }

    public func registerStorageBucket(identity: SendIdentity, input: StorageBucketRegistration) async throws -> StorageBucket {
        let data = try await authenticatedRequest(identity, "POST", "storage/buckets", encoder.encode(input))
        return try decoder.decode(RegisteredStorageBucket.self, from: data).bucket
    }

    public func setDefaultStorageBucket(identity: SendIdentity, id: String?) async throws {
        let data = try JSONSerialization.data(withJSONObject: ["storage_id": id as Any? ?? NSNull()])
        _ = try await authenticatedRequest(identity, "PATCH", "storage/buckets", data)
    }

    public func disableStorageBucket(identity: SendIdentity, id: String) async throws {
        let data = try JSONSerialization.data(withJSONObject: ["storage_id": id])
        _ = try await authenticatedRequest(identity, "DELETE", "storage/buckets", data)
    }

    private func authenticatedRequest(_ identity: SendIdentity, _ method: String, _ path: String, _ body: Data? = nil, authenticate: Bool = true) async throws -> Data {
        guard let url = URL(string: "\(relayBase)/\(path)") else {
            throw SendClientError.unsafeURL("Invalid relay URL")
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpBody = body
        if body != nil { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        if authenticate {
            for (name, value) in try await authHeaders(for: identity) {
                request.setValue(value, forHTTPHeaderField: name)
            }
        }
        let (data, response) = try await dataNoRedirect(for: request)
        try ensureSuccess(response: response, data: data)
        return data
    }

    public func sendFile(
        sender: SendIdentity,
        recipientKeyHash: String,
        file: URL,
        mimeType: String = "application/octet-stream",
        storageId: String? = nil
    ) async throws -> SendResult {
        guard let length = try file.resourceValues(forKeys: [.fileSizeKey]).fileSize,
              let source = InputStream(url: file) else {
            throw SendClientError.malformedResponse("Unable to open attachment")
        }
        return try await sendStream(sender: sender, recipientKeyHash: recipientKeyHash, source: source,
                                    length: length, filename: file.lastPathComponent,
                                    mimeType: mimeType, storageId: storageId)
    }

    public func sendStream(
        sender: SendIdentity, recipientKeyHash: String, source: InputStream, length: Int,
        filename: String, mimeType: String = "application/octet-stream", storageId: String? = nil
    ) async throws -> SendResult {
        try Self.validateHex64(recipientKeyHash, label: "recipientKeyHash")
        let manifest = try await getManifestJson(keyHash: recipientKeyHash)
        guard (extractRelayUrls(fromManifestJson: manifest).first ?? relayBase) == relayBase else {
            throw SendClientError.malformedResponse("Select the recipient relay before sending a file")
        }
        guard length >= 0, UInt64(length) <= 10_000_000_000 else {
            throw SendClientError.malformedResponse("Invalid file size")
        }
        source.open()
        defer { source.close() }
        func read(_ count: Int) throws -> Data {
            if count == 0 { return Data() }
            var data = Data(count: count)
            let length = try data.withUnsafeMutableBytes { raw -> Int in
                let buffer = raw.bindMemory(to: UInt8.self)
                guard let start = buffer.baseAddress else { return 0 }
                var offset = 0
                while offset < count {
                    let result = source.read(start.advanced(by: offset), maxLength: count - offset)
                    if result == 0 { break }
                    if result < 0 { throw source.streamError ?? CocoaError(.fileReadUnknown) }
                    offset += result
                }
                return offset
            }
            data.count = length
            return data
        }
        let chunkSize = 5 * 1024 * 1024
        let count = max(1, (length + chunkSize - 1) / chunkSize)
        let docId = UUID().uuidString.lowercased()
        let blobId = (0..<32).map { _ in String(format: "%02x", UInt8.random(in: .min ... .max)) }.joined()

        func multipart(_ operation: String, _ body: [String: Any], authenticate: Bool = true) async throws -> [String: Any] {
            let input = try JSONSerialization.data(withJSONObject: body)
            let data = try await authenticatedRequest(sender, "POST", "blobs/multipart/" + operation, input, authenticate: authenticate)
            return (try JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
        }
        var initBody: [String: Any] = [
            "blob_id": blobId, "total_size_bytes": length + 16 * count,
            "part_size_bytes": chunkSize + 16, "recipients": [recipientKeyHash],
        ]
        initBody["storage_id"] = storageId
        let initialized = try await multipart("initiate", initBody)
        guard let uploadId = initialized["upload_id"] as? String else {
            throw SendClientError.malformedResponse("Missing upload ID")
        }
        var grant = initialized["part_grant"] as? String
        func presign(_ body: [String: Any]) async throws -> [String: Any] {
            if let token = grant {
                var granted = body
                granted["part_grant"] = token
                do {
                    let result = try await multipart("presign-part", granted, authenticate: false)
                    grant = result["part_grant"] as? String ?? grant
                    return result
                } catch SendClientError.relayStatus(status: 401, body: _) {
                    grant = nil
                }
            }
            let result = try await multipart("presign-part", body)
            grant = result["part_grant"] as? String
            return result
        }
        let upload = ["blob_id": blobId, "upload_id": uploadId]
        let encryptor = try ChunkEncryptorSession(docId: docId, chunkSize: UInt64(chunkSize))
        let ref: BlobRef
        do {
            var remaining = length
            var completed: [[String: Any]] = []
            for part in 1...count {
                try Task.checkCancellation()
                let size = min(remaining, chunkSize)
                let plain = try read(size)
                guard plain.count == size else {
                    throw SendClientError.malformedResponse("Attachment size changed")
                }
                remaining -= size
                let encrypted = try encryptor.encryptChunk(plainChunk: plain, isLast: part == count)
                var signBody: [String: Any] = upload
                signBody["part_number"] = part
                signBody["part_size_bytes"] = encrypted.count
                signBody["sha256_base64"] = Data(SHA256.hash(data: encrypted)).base64EncodedString()
                for attempt in 0...2 {
                    let signed = try await presign(signBody)
                    guard let raw = signed["upload_url"] as? String, let url = URL(string: raw) else {
                        throw SendClientError.malformedResponse("Missing upload URL")
                    }
                    if enforceSsrf {
                        try await SsrfGuard.validateHttpsUrlAsync(raw)
                    }
                    var request = URLRequest(url: url)
                    request.httpMethod = "PUT"
                    for (name, value) in signed["required_headers"] as? [String: String] ?? [:] {
                        request.setValue(value, forHTTPHeaderField: name)
                    }
                    do {
                        let (data, response) = try await session.upload(for: request, from: encrypted, delegate: noRedirectDelegate)
                        try ensureSuccess(response: response, data: data)
                        guard let etag = (response as? HTTPURLResponse)?.value(forHTTPHeaderField: "ETag") else {
                            throw SendClientError.malformedResponse("Missing ETag")
                        }
                        completed.append(["part_number": part, "etag": etag])
                        break
                    } catch {
                        let retryable: Bool
                        if Task.isCancelled {
                            retryable = false
                        } else if case let SendClientError.relayStatus(status: code, body: _) = error {
                            retryable = code == 403 || code == 429 || code >= 500
                        } else {
                            retryable = error is URLError
                        }
                        if !retryable || attempt == 2 { throw error }
                        try await Task.sleep(for: .milliseconds(200 << attempt))
                    }
                }
            }
            guard try read(1).isEmpty else {
                throw SendClientError.malformedResponse("Attachment size changed")
            }
            let original = try decoder.decode(BlobRef.self, from: Data(encryptor.finish(filename: filename, mimeType: mimeType).utf8))
            var body: [String: Any] = upload
            body["parts"] = completed
            for attempt in 0...2 {
                do {
                    _ = try await multipart("complete", body)
                    break
                } catch {
                    let retry: Bool
                    if case SendClientError.relayStatus(status: 502, body: _) = error {
                        retry = true
                    } else {
                        retry = error is URLError && !Task.isCancelled
                    }
                    if !retry || attempt == 2 { throw error }
                    try await Task.sleep(for: .milliseconds(250 << attempt))
                }
            }
            ref = BlobRef(blobId: blobId, plainSha256: original.plainSha256, blobKey: original.blobKey,
                          blobIv: original.blobIv, filename: original.filename, mimeType: original.mimeType,
                          size: original.size, chunkSize: original.chunkSize, chunkCount: original.chunkCount,
                          cipherSha256: original.blobId)
        } catch {
            let request = try? JSONSerialization.data(withJSONObject: upload)
            if let request {
                _ = try? await Task.detached {
                    try await self.authenticatedRequest(sender, "POST", "blobs/multipart/abort", request)
                }.value
            }
            throw error
        }
        return try await sendPayload(sender: sender, recipientKeyHash: recipientKeyHash, contentType: "application/json",
                                     payload: DeliveryPayload(kind: "document", filename: ref.filename, body: .blob(ref)),
                                     docId: docId, blobRelay: relayBase)
    }

    public func downloadBlobFromRef(
        recipient: SendIdentity,
        blobRef: BlobRef,
        docId: String,
        enforceSsrf: Bool = true,
        policy: PullPolicy? = nil,
        senderTrust: TrustLevel = .unknown
    ) async throws -> Data {
        var output = Data()
        try await readBlob(recipient: recipient, blobRef: blobRef, docId: docId,
                           enforceSsrf: enforceSsrf, policy: policy, senderTrust: senderTrust) {
            output.append($0)
        }
        return output
    }

    /// Writes to a temporary file and moves it into place after verification.
    public func downloadBlob(
        recipient: SendIdentity, blobRef: BlobRef, docId: String, destination: URL,
        policy: PullPolicy? = nil, senderTrust: TrustLevel = .unknown
    ) async throws {
        let temporary = destination.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
        guard FileManager.default.createFile(atPath: temporary.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        defer { try? FileManager.default.removeItem(at: temporary) }
        let file = try FileHandle(forWritingTo: temporary)
        defer { try? file.close() }
        try await readBlob(recipient: recipient, blobRef: blobRef, docId: docId,
                           enforceSsrf: true, policy: policy, senderTrust: senderTrust) {
            try file.write(contentsOf: $0)
        }
        try file.close()
        try FileManager.default.moveItem(at: temporary, to: destination)
    }

    private func readBlob(
        recipient: SendIdentity, blobRef: BlobRef, docId: String, enforceSsrf: Bool,
        policy: PullPolicy?, senderTrust: TrustLevel, write: (Data) throws -> Void
    ) async throws {
        if let policy,
           policy.quarantineUnknownSenders,
           senderTrust.rank < policy.minTrustLevel.rank
        {
            throw SendClientError.quarantined
        }

        try Self.validateHex64(blobRef.blobId, label: "blobId")
        let shouldCheckSsrf = enforceSsrf && self.enforceSsrf

        let downloadUrlStr: String
        var downloadAuthHeaders: [String: String] = [:]
        if blobRef.hostingMode == "sender_hosted" {
            guard let raw = blobRef.blobUrl else {
                throw SendClientError.malformedResponse("sender_hosted ref missing blob_url")
            }
            if shouldCheckSsrf {
                try await SsrfGuard.validateHttpsUrlAsync(raw)
            }
            downloadUrlStr = raw
        } else {
            let headers = try await authHeaders(for: recipient)
            guard let presignUrl = URL(string: "\(relayBase)/blobs/\(blobRef.blobId)/presign-download") else {
                throw SendClientError.unsafeURL("Invalid presign URL")
            }
            var req = URLRequest(url: presignUrl)
            for (k, v) in headers {
                req.setValue(v, forHTTPHeaderField: k)
            }
            let (data, response) = try await dataNoRedirect(for: req)
            if let http = response as? HTTPURLResponse, http.statusCode == 404 || http.statusCode == 501 {
                downloadAuthHeaders = try await authHeaders(for: recipient)
                downloadUrlStr = "\(relayBase)/blobs/\(blobRef.blobId)"
            } else {
                try ensureSuccess(response: response, data: data)
                guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let dlUrl = obj["download_url"] as? String
                else {
                    throw SendClientError.malformedResponse("Missing download_url")
                }
                if shouldCheckSsrf {
                    try await SsrfGuard.validateHttpsUrlAsync(dlUrl)
                }
                downloadUrlStr = dlUrl
            }
        }

        guard let dlUrl = URL(string: downloadUrlStr) else {
            throw SendClientError.unsafeURL("Invalid blob download URL")
        }
        var downloadReq = URLRequest(url: dlUrl)
        for (k, v) in downloadAuthHeaders {
            downloadReq.setValue(v, forHTTPHeaderField: k)
        }

        if blobRef.chunkSize == nil, blobRef.chunkCount == nil, blobRef.cipherSha256 == nil {
            guard blobRef.size <= 64 * 1024 * 1024,
                  let key = decodeBase64UrlUnpadded(blobRef.blobKey), key.count == 32,
                  let iv = decodeBase64UrlUnpadded(blobRef.blobIv), iv.count == 12 else {
                throw SendClientError.malformedResponse("Invalid single-shot blob")
            }
            let expected = Int(blobRef.size) + 16
            let (response, chunks, cleanup) = try await openBlobStream(for: downloadReq)
            defer { cleanup() }
            try ensureSuccess(response: response, data: Data())
            var encrypted = Data()
            encrypted.reserveCapacity(expected)
            for try await chunk in chunks {
                try Task.checkCancellation()
                guard encrypted.count + chunk.count <= expected else {
                    throw SendClientError.malformedResponse("Unexpected trailing blob bytes")
                }
                encrypted.append(chunk)
            }
            guard encrypted.count == expected,
                  SHA256.hash(data: encrypted).map({ String(format: "%02x", $0) }).joined() == blobRef.blobId else {
                throw SendClientError.malformedResponse("Encrypted blob hash mismatch")
            }
            let sealed = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv),
                                              ciphertext: encrypted.dropLast(16), tag: encrypted.suffix(16))
            let plain = try AES.GCM.open(sealed, using: SymmetricKey(data: key))
            guard SHA256.hash(data: plain).map({ String(format: "%02x", $0) }).joined() == blobRef.plainSha256 else {
                throw SendClientError.malformedResponse("Plaintext hash mismatch")
            }
            try write(plain)
            return
        }
        guard let chunkSize = blobRef.chunkSize, (1...64 * 1024 * 1024).contains(chunkSize) else {
            throw SendClientError.malformedResponse("Invalid blob chunk size")
        }
        let count = max(1, blobRef.size / chunkSize + (blobRef.size % chunkSize == 0 ? 0 : 1))
        guard count <= UInt32.max, blobRef.chunkCount == count else {
            throw SendClientError.malformedResponse("Invalid blob chunk count")
        }
        let blobRefJson = String(decoding: try encoder.encode(blobRef), as: UTF8.self)
        let dec = try ChunkDecryptorSession.fromBlobRefJson(blobRefJson: blobRefJson, docId: docId)
        let (response, chunks, cleanup) = try await openBlobStream(for: downloadReq)
        defer { cleanup() }
        try ensureSuccess(response: response, data: Data())
        var streamIterator = chunks.makeAsyncIterator()
        var pending = Data()
        var pendingOffset = 0
        var remaining = blobRef.size
        for _ in 0..<count {
            try Task.checkCancellation()
            let partSize = min(remaining, chunkSize)
            let needed = Int(partSize + 16)
            var encrypted = Data()
            encrypted.reserveCapacity(needed)
            while encrypted.count < needed {
                if pendingOffset < pending.count {
                    let take = min(needed - encrypted.count, pending.count - pendingOffset)
                    let start = pending.startIndex + pendingOffset
                    encrypted.append(pending[start..<(start + take)])
                    pendingOffset += take
                    if pendingOffset == pending.count {
                        pending.removeAll(keepingCapacity: true)
                        pendingOffset = 0
                    }
                } else {
                    guard let nextChunk = try await streamIterator.next() else {
                        throw SendClientError.malformedResponse("Truncated blob")
                    }
                    pending = nextChunk
                    pendingOffset = 0
                }
            }
            try write(dec.decryptChunk(encChunk: encrypted))
            remaining -= partSize
        }
        if pendingOffset < pending.count {
            throw SendClientError.malformedResponse("Unexpected trailing blob bytes")
        }
        while let extra = try await streamIterator.next() {
            if !extra.isEmpty {
                throw SendClientError.malformedResponse("Unexpected trailing blob bytes")
            }
        }
        try dec.finish()
    }

    private func openBlobStream(
        for request: URLRequest
    ) async throws -> (URLResponse, AsyncThrowingStream<Data, Error>, () -> Void) {
        let (stream, continuation) = AsyncThrowingStream.makeStream(of: Data.self, throwing: Error.self)
        let delegate = BlobStreamDelegate(dataContinuation: continuation)
        let streamSession = URLSession(configuration: session.configuration, delegate: delegate, delegateQueue: nil)
        let task = streamSession.dataTask(with: request)
        continuation.onTermination = { _ in
            task.cancel()
        }
        task.resume()
        do {
            let response = try await delegate.waitForResponse()
            return (response, stream, { streamSession.invalidateAndCancel() })
        } catch {
            streamSession.invalidateAndCancel()
            throw error
        }
    }

    // MARK: - Helpers

    private func ensureSuccess(response: URLResponse, data: Data) throws {
        guard let http = response as? HTTPURLResponse else {
            throw SendClientError.malformedResponse("Non-HTTP response")
        }
        guard (200..<300).contains(http.statusCode) else {
            let body = String(data: data, encoding: .utf8) ?? ""
            throw SendClientError.relayStatus(status: http.statusCode, body: body)
        }
    }

    private func extractRelayUrls(fromManifestJson manifestJson: String) -> [String] {
        guard let data = manifestJson.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let relays = obj["relays"] as? [[String: Any]]
        else {
            return [relayBase]
        }
        let sorted = relays
            .compactMap { r -> (UInt32, String)? in
                guard let prio = (r["priority"] as? NSNumber)?.uint32Value,
                      let url = r["url"] as? String
                else { return nil }
                return (prio, url.trimmingCharacters(in: CharacterSet(charactersIn: "/")))
            }
            .sorted { $0.0 < $1.0 }
            .map(\.1)
        return sorted.isEmpty ? [relayBase] : sorted
    }

    private func encodeBase64UrlUnpadded(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func decodeBase64UrlUnpadded(_ s: String) -> Data? {
        var base64 = s
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = base64.count % 4
        if rem > 0 {
            base64.append(String(repeating: "=", count: 4 - rem))
        }
        return Data(base64Encoded: base64)
    }
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

private final class BlobStreamDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var responseContinuation: CheckedContinuation<URLResponse, Error>?
    private var pendingResponse: Result<URLResponse, Error>?
    private var responseDelivered = false
    private let dataContinuation: AsyncThrowingStream<Data, Error>.Continuation

    init(dataContinuation: AsyncThrowingStream<Data, Error>.Continuation) {
        self.dataContinuation = dataContinuation
    }

    func waitForResponse() async throws -> URLResponse {
        try await withCheckedThrowingContinuation { cont in
            lock.lock()
            if let result = pendingResponse {
                pendingResponse = nil
                lock.unlock()
                cont.resume(with: result)
            } else {
                responseContinuation = cont
                lock.unlock()
            }
        }
    }

    private func deliverResponse(_ result: Result<URLResponse, Error>) {
        lock.lock()
        guard !responseDelivered else {
            lock.unlock()
            return
        }
        responseDelivered = true
        if let cont = responseContinuation {
            responseContinuation = nil
            lock.unlock()
            cont.resume(with: result)
        } else {
            pendingResponse = result
            lock.unlock()
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
    ) {
        deliverResponse(.success(response))
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        if !data.isEmpty {
            dataContinuation.yield(data)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error {
            deliverResponse(.failure(error))
            dataContinuation.finish(throwing: error)
        } else {
            deliverResponse(.failure(SendClientError.malformedResponse("Missing HTTP response")))
            dataContinuation.finish()
        }
    }
}
