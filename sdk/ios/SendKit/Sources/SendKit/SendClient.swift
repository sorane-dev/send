// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

public final class SendClient: @unchecked Sendable {
    private let session: URLSession
    private let relayBase: String
    private let decoder = JSONDecoder()
    private let encoder = JSONEncoder()

    public init(relayBase: String, session: URLSession = .shared) {
        self.relayBase = relayBase.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.session = session
    }

    // MARK: - Auth

    private func authHeaders(for identity: SendIdentity) async throws -> [String: String] {
        guard let url = URL(string: "\(relayBase)/challenge?recipient_bucket=\(identity.keyHash)") else {
            throw SendClientError.unsafeURL("Invalid challenge URL")
        }
        let (data, response) = try await session.data(from: url)
        try ensureSuccess(response: response, data: data)

        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let nonce = obj["nonce"] as? String
        else {
            throw SendClientError.malformedResponse("Missing challenge nonce")
        }

        let sigB64: String
        do {
            sigB64 = try signChallenge(
                bundleJson: identity.bundleJson,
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
        let nowSec = UInt64(Date().timeIntervalSince1970)
        let relays = [RelayEndpoint(priority: 1, url: relayBase, provider: "sorane-ios")]
        let relaysData = try encoder.encode(relays)
        guard let relaysJson = String(data: relaysData, encoding: .utf8) else {
            throw SendClientError.encodingError("Failed to encode relays")
        }

        let manifestJson: String
        do {
            manifestJson = try buildAndSignManifest(
                bundleJson: identity.bundleJson,
                seq: seq,
                nowSec: nowSec,
                ttlSec: ttlSec,
                relaysJson: relaysJson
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

        let (data, response) = try await session.data(for: req)
        try ensureSuccess(response: response, data: data)
        return manifestJson
    }

    public func getManifest(keyHash: String) async throws -> String {
        guard let url = URL(string: "\(relayBase)/manifests/\(keyHash)") else {
            throw SendClientError.unsafeURL("Invalid manifest URL")
        }
        let (data, response) = try await session.data(from: url)
        try ensureSuccess(response: response, data: data)
        guard let json = String(data: data, encoding: .utf8) else {
            throw SendClientError.malformedResponse("Non-UTF8 manifest response")
        }
        return json
    }

    // MARK: - Send & Inbox

    public func sendText(
        sender: SendIdentity,
        recipientKeyHash: String,
        text: String
    ) async throws -> SendResult {
        let manifestJson = try await getManifest(keyHash: recipientKeyHash)
        let nowSec = UInt64(Date().timeIntervalSince1970)
        let docId = "doc_\(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(24))"
        let payload = DeliveryPayload(kind: "text", body: .text(text))
        let payloadData = try encoder.encode(payload)
        guard let payloadJson = String(data: payloadData, encoding: .utf8) else {
            throw SendClientError.encodingError("Failed to encode payload")
        }

        let sealed: FfiSealedEnvelope
        do {
            sealed = try sealDeliveryEnvelope(
                senderBundleJson: sender.bundleJson,
                recipientManifestJson: manifestJson,
                docId: docId,
                contentType: "text/plain; charset=utf-8",
                payloadJson: payloadJson,
                docSha256: nil,
                nowSec: nowSec
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }

        let relayUrls = extractRelayUrls(fromManifestJson: manifestJson)
        var lastError: Error?

        for base in relayUrls {
            guard let url = URL(string: "\(base)/submit") else { continue }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/cose", forHTTPHeaderField: "Content-Type")
            req.setValue(recipientKeyHash, forHTTPHeaderField: "x-delivery-recipient-bucket")
            req.httpBody = Data(sealed.coseBytes)

            do {
                let (data, response) = try await session.data(for: req)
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

    public func fetchInbox(recipient: SendIdentity) async throws -> [InboxItem] {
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
            let (data, response) = try await session.data(for: req)
            try ensureSuccess(response: response, data: data)

            guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let items = obj["items"] as? [[String: Any]]
            else {
                throw SendClientError.malformedResponse("Missing inbox items array")
            }

            for item in items {
                guard let eid = item["envelope_id"] as? String,
                      let envStr = item["envelope"] as? String,
                      envStr.hasPrefix("sdd1:")
                else {
                    throw SendClientError.malformedResponse("Invalid inbox item format")
                }
                let b64 = String(envStr.dropFirst(5))
                guard let coseData = decodeBase64UrlUnpadded(b64) else {
                    throw SendClientError.malformedResponse("Invalid envelope base64url")
                }

                let opened: FfiOpenedEnvelope
                do {
                    opened = try openDeliveryEnvelope(
                        coseBytes: coseData,
                        recipientBundleJson: recipient.bundleJson,
                        expectedRecipientDid: recipient.did,
                        docSha256: nil,
                        nowSec: nowSec
                    )
                } catch {
                    throw SendClientError.ffiError(error.localizedDescription)
                }

                guard let payloadData = opened.payloadJson.data(using: .utf8) else {
                    throw SendClientError.malformedResponse("Invalid opened payload UTF-8")
                }
                let payload = try decoder.decode(DeliveryPayload.self, from: payloadData)
                let receivedAt = (item["received_at"] as? NSNumber)?.uint64Value ?? 0

                itemsOut.append(
                    InboxItem(
                        envelopeId: eid,
                        senderDid: opened.senderDid,
                        docId: opened.docId,
                        contentType: opened.contentType,
                        payload: payload,
                        receivedAt: receivedAt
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

    public func ackEnvelope(recipient: SendIdentity, envelopeId: String) async throws {
        let headers = try await authHeaders(for: recipient)
        let iso = ISO8601DateFormatter().string(from: Date())
        let vcJson: String
        do {
            vcJson = try issueDeliveryReceipt(
                bundleJson: recipient.bundleJson,
                envelopeId: envelopeId,
                status: "received",
                issuedAtIso: iso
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

        let bodyObj: [String: Any] = [
            "envelope_ids": [envelopeId],
            "recipient_receipts": [envelopeId: vcObj],
        ]
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (k, v) in headers {
            req.setValue(v, forHTTPHeaderField: k)
        }
        req.httpBody = try JSONSerialization.data(withJSONObject: bodyObj)

        let (data, response) = try await session.data(for: req)
        try ensureSuccess(response: response, data: data)
    }

    // MARK: - Aliases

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

        let (data, response) = try await session.data(for: req)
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
        let (data, response) = try await session.data(for: req)
        try ensureSuccess(response: response, data: data)
        return try decoder.decode(AliasBindingRecord.self, from: data)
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
