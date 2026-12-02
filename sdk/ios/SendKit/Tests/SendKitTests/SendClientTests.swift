// SPDX-License-Identifier: MIT OR Apache-2.0
import XCTest
@testable import SendKit

private final class MockURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class SendClientTests: XCTestCase {
    private func makeMockSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        return URLSession(configuration: config)
    }

    func testIdentityGenerationAndRestore() throws {
        let alice = try SendIdentity.generate()
        XCTAssertTrue(alice.did.hasPrefix("did:jwk:"))
        XCTAssertEqual(alice.keyHash.count, 64)

        let restored = try SendIdentity.restore(bundleJson: alice.bundleJson)
        XCTAssertEqual(restored, alice)
    }

    func testTofuVaultPinAndMismatchDetection() async throws {
        let alice = try SendIdentity.generate()
        let bob = try SendIdentity.generate()
        let vault = TofuVault()

        let pinned = try await vault.pinOrVerify(
            alias: "alice",
            did: alice.did,
            keyHash: alice.keyHash,
            relays: [RelayEndpoint(priority: 1, url: "https://relay.example.com", provider: "test")]
        )
        XCTAssertEqual(pinned.keyHash, alice.keyHash)

        do {
            _ = try await vault.pinOrVerify(
                alias: "alice",
                did: bob.did,
                keyHash: bob.keyHash,
                relays: []
            )
            XCTFail("Expected TOFU mismatch error")
        } catch let error as SendClientError {
            guard case .tofuKeyMismatch(let alias, _, _) = error else {
                XCTFail("Unexpected error: \(error)")
                return
            }
            XCTAssertEqual(alias, "alice")
        }
    }

    func testSendAndFetchInboxFlowWithMockRelay() async throws {
        let alice = try SendIdentity.generate()
        let bob = try SendIdentity.generate()
        let client = SendClient(relayBase: "https://relay.example.com", session: makeMockSession())

        var storedManifests: [String: Data] = [:]
        var storedEnvelopes: [(id: String, cose: Data)] = []

        MockURLProtocol.handler = { req in
            let url = req.url!
            let path = url.path
            let method = req.httpMethod ?? "GET"

            func ok(_ data: Data) -> (HTTPURLResponse, Data) {
                (HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!, data)
            }

            if method == "PUT", path.hasPrefix("/manifests/") {
                let bucket = String(path.dropFirst("/manifests/".count))
                let body = req.httpBody ?? Data()
                storedManifests[bucket] = body
                return ok(Data("{}".utf8))
            }
            if method == "GET", path.hasPrefix("/manifests/") {
                let bucket = String(path.dropFirst("/manifests/".count))
                return ok(storedManifests[bucket] ?? Data())
            }
            if method == "POST", path == "/submit" {
                let body = req.httpBody ?? Data()
                let eid = String(repeating: "a", count: 64)
                storedEnvelopes.append((eid, body))
                return ok(Data("{\"envelope_id\":\"\(eid)\"}".utf8))
            }
            if method == "GET", path == "/challenge" {
                return ok(Data("{\"nonce\":\"test-nonce\"}".utf8))
            }
            if method == "GET", path == "/inbox" {
                let items = storedEnvelopes.map { item -> [String: Any] in
                    let b64 = item.cose.base64EncodedString()
                        .replacingOccurrences(of: "+", with: "-")
                        .replacingOccurrences(of: "/", with: "_")
                        .replacingOccurrences(of: "=", with: "")
                    return [
                        "envelope_id": item.id,
                        "envelope": "sdd1:\(b64)",
                        "received_at": 1700000000,
                    ]
                }
                let data = try JSONSerialization.data(withJSONObject: ["items": items])
                return ok(data)
            }
            if method == "POST", path == "/inbox/ack" {
                return ok(Data("{\"acked\":1}".utf8))
            }

            return (HTTPURLResponse(url: url, statusCode: 404, httpVersion: nil, headerFields: nil)!, Data())
        }

        _ = try await client.publishManifest(identity: bob, seq: 1)
        let sendRes = try await client.sendText(sender: alice, recipientKeyHash: bob.keyHash, text: "Hello iOS!")
        XCTAssertEqual(sendRes.envelopeId.count, 64)

        let inbox = try await client.fetchInbox(recipient: bob)
        XCTAssertEqual(inbox.count, 1)
        XCTAssertEqual(inbox[0].senderDid, alice.did)
        XCTAssertEqual(inbox[0].payload.body, .text("Hello iOS!"))

        try await client.ackEnvelope(recipient: bob, envelopeId: inbox[0].envelopeId)
    }

    func testChunkedEncryptAndDecryptRoundtrip() throws {
        let encryptor = FfiChunkEncryptor(docId: "doc_ios_1", chunkSize: 16)
        let c0 = try encryptor.encryptChunk(plainChunk: Data("Hello ".utf8), isLast: false)
        let c1 = try encryptor.encryptChunk(plainChunk: Data("SendKit!".utf8), isLast: true)
        let blobRefJson = try encryptor.finish(filename: "msg.txt", mimeType: "text/plain")

        let decryptor = try FfiChunkDecryptor.fromRef(blobRefJson: blobRefJson, docId: "doc_ios_1")
        let p0 = try decryptor.decryptChunk(encChunk: c0)
        let p1 = try decryptor.decryptChunk(encChunk: c1)
        try decryptor.finish()

        XCTAssertEqual(String(data: Data(p0 + p1), encoding: .utf8), "Hello SendKit!")
    }
}
