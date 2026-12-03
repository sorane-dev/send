// SPDX-License-Identifier: MIT OR Apache-2.0
import CryptoKit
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

private func readRequestBody(_ req: URLRequest) -> Data {
    if let body = req.httpBody {
        return body
    }
    guard let stream = req.httpBodyStream else {
        return Data()
    }
    stream.open()
    defer { stream.close() }
    var data = Data()
    let bufSize = 4096
    let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: bufSize)
    defer { buf.deallocate() }
    while stream.hasBytesAvailable {
        let read = stream.read(buf, maxLength: bufSize)
        if read <= 0 { break }
        data.append(buf, count: read)
    }
    return data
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

        let restored = try SendIdentity.restore(identityJson: alice.identityJson)
        XCTAssertEqual(restored, alice)
    }

    func testDeliveryPayloadDecodesOptionalActorClaim() throws {
        let act = ActorClaim(
            actorType: "agent",
            actorDid: "did:example:agent",
            onBehalfOf: "did:example:sender",
            signingKeyId: "did:example:agent#key",
            delegationDigest: "digest",
            delegationVc: .string("credential")
        )
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        let withActor = DeliveryPayload(kind: "message", body: .text("hello"), act: act)
        let withoutActor = DeliveryPayload(kind: "message", body: .text("hello"))

        XCTAssertEqual(try decoder.decode(DeliveryPayload.self, from: encoder.encode(withActor)).act, act)
        XCTAssertNil(try decoder.decode(DeliveryPayload.self, from: encoder.encode(withoutActor)).act)
    }

    func testSsrfGuardRejectsUnsafeUrls() throws {
        XCTAssertThrowsError(try SsrfGuard.validateHttpsUrl("http://example.com/a"))
        XCTAssertThrowsError(try SsrfGuard.validateHttpsUrl("https://user:pass@example.com/a"))
        XCTAssertThrowsError(try SsrfGuard.validateHttpsUrl("https://example.com:8443/a"))
        XCTAssertThrowsError(try SsrfGuard.validateHttpsUrl("https://localhost/a"))
        XCTAssertThrowsError(try SsrfGuard.validateHttpsUrl("https://127.0.0.1/a"))
        XCTAssertThrowsError(try SsrfGuard.validateHttpsUrl("https://10.0.0.1/a"))
        XCTAssertThrowsError(try SsrfGuard.validateHttpsUrl("https://192.168.1.1/a"))
        XCTAssertThrowsError(try SsrfGuard.validateHttpsUrl("https://169.254.169.254/latest"))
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

    func testSendTextInlineOid4vpAndFetchInboxFlowWithMockRelay() async throws {
        let alice = try SendIdentity.generate()
        let bob = try SendIdentity.generate()
        let client = SendClient(relayBase: "https://relay.example.com", session: makeMockSession(), enforceSsrf: false)

        var storedManifests: [String: Data] = [:]
        var storedEnvelopes: [(id: String, cose: Data)] = []

        func readRequestBody(_ req: URLRequest) -> Data {
            if let body = req.httpBody {
                return body
            }
            guard let stream = req.httpBodyStream else {
                return Data()
            }
            stream.open()
            defer { stream.close() }
            var data = Data()
            let bufferSize = 4096
            var buffer = [UInt8](repeating: 0, count: bufferSize)
            while stream.hasBytesAvailable {
                let read = stream.read(&buffer, maxLength: bufferSize)
                if read <= 0 { break }
                data.append(buffer, count: read)
            }
            return data
        }

        MockURLProtocol.handler = { req in
            let url = req.url!
            let path = url.path
            let method = req.httpMethod ?? "GET"

            func ok(_ data: Data) -> (HTTPURLResponse, Data) {
                (HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!, data)
            }

            if method == "PUT", path.hasPrefix("/manifests/") {
                let bucket = String(path.dropFirst("/manifests/".count))
                storedManifests[bucket] = readRequestBody(req)
                return ok(Data("{}".utf8))
            }
            if method == "GET", path.hasPrefix("/manifests/") {
                let bucket = String(path.dropFirst("/manifests/".count))
                return ok(storedManifests[bucket] ?? Data())
            }
            if method == "POST", path == "/submit" {
                let body = readRequestBody(req)
                let eid = CryptoKit.SHA256.hash(data: body).map { String(format: "%02x", $0) }.joined()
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
                let bodyStr = String(data: readRequestBody(req), encoding: .utf8) ?? ""
                XCTAssertTrue(bodyStr.contains("RecipientReceiptCredential"))
                return ok(Data("{\"acked\":1}".utf8))
            }

            return (HTTPURLResponse(url: url, statusCode: 404, httpVersion: nil, headerFields: nil)!, Data())
        }

        _ = try await client.publishManifest(identity: bob, seq: 1)

        let textRes = try await client.sendText(sender: alice, recipientKeyHash: bob.keyHash, text: "Hello iOS!")
        XCTAssertEqual(textRes.envelopeId.count, 64)

        _ = try await client.sendInline(
            sender: alice,
            recipientKeyHash: bob.keyHash,
            bytes: Data("inline-doc".utf8),
            filename: "note.txt",
            mimeType: "text/plain"
        )

        let jweKey = try Oid4vpDcApiBridge.createEphemeralJweKey()
        let minimalDcql = try Oid4vpDcApiBridge.buildMinimalDcqlQuery(
            queryId: "mdl",
            docType: "org.iso.18013.5.1.mDL",
            claims: [DcqlClaimDto(namespace: "org.iso.18013.5.1", claimName: "family_name")]
        )
        let oidReq = Oid4vpRequestPayload(
            protocolName: "openid4vp-v1-unsigned",
            nonce: "nonce-vp-1",
            clientId: "https://verifier.example.com",
            dcqlQueryJson: minimalDcql,
            ephemeralPublicJwkJson: jweKey.publicJwkJson
        )
        let dcApiJson = try Oid4vpDcApiBridge.buildGetDigitalCredentialRequestJson(oidReq)
        XCTAssertTrue(dcApiJson.contains("nonce-vp-1"))
        _ = try await client.sendOid4vpRequest(sender: alice, recipientKeyHash: bob.keyHash, request: oidReq)

        let inbox = try await client.fetchInbox(recipient: bob)
        XCTAssertEqual(inbox.count, 3)
        XCTAssertEqual(inbox[0].payload.body, .text("Hello iOS!"))
        if case let .inline(bytesB64) = inbox[1].payload.body {
            XCTAssertEqual(inbox[1].payload.filename, "note.txt")
            XCTAssertEqual(inbox[1].contentType, "text/plain")
            XCTAssertFalse(bytesB64.isEmpty)
        } else {
            XCTFail("Expected inline payload")
        }
        if case let .oid4vpRequest(decodedReq) = inbox[2].payload.body {
            XCTAssertEqual(decodedReq.nonce, "nonce-vp-1")
        } else {
            XCTFail("Expected oid4vp.request payload")
        }

        try await client.ackEnvelope(recipient: bob, envelopeId: inbox[0].envelopeId)
    }

    func testDownloadVerifiesMultipleChunksWithSeparateStorageID() async throws {
        let session = makeMockSession()
        let client = SendClient(relayBase: "https://relay.example/api/delivery/v1", session: session, enforceSsrf: false)
        let recipient = try SendIdentity.generate()
        let docId = "swift-blob"
        let part1 = Data(repeating: 0x41, count: 1024)
        let part2 = Data("tail".utf8)
        let cipher = try ChunkEncryptorSession(docId: docId, chunkSize: 1024)
        let first = try cipher.encryptChunk(plainChunk: part1, isLast: false)
        let second = try cipher.encryptChunk(plainChunk: part2, isLast: true)
        let original = try JSONDecoder().decode(BlobRef.self,
            from: Data(cipher.finish(filename: "data.bin", mimeType: "application/octet-stream").utf8))
        let reference = BlobRef(
            blobId: String(repeating: "ac", count: 32), plainSha256: original.plainSha256,
            blobKey: original.blobKey, blobIv: original.blobIv, filename: original.filename,
            mimeType: original.mimeType, size: original.size, chunkSize: original.chunkSize,
            chunkCount: original.chunkCount, cipherSha256: original.blobId
        )
        MockURLProtocol.handler = { request in
            let url = try XCTUnwrap(request.url)
            let data: Data
            if url.path.hasSuffix("/challenge") {
                data = Data(#"{"nonce":"test-nonce"}"#.utf8)
            } else if url.path.hasSuffix("/presign-download") {
                data = Data(#"{"download_url":"https://storage.example/object"}"#.utf8)
            } else {
                XCTAssertEqual(url.host, "storage.example")
                data = first + second
            }
            return (try XCTUnwrap(HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)), data)
        }
        defer { MockURLProtocol.handler = nil }
        let plain = try await client.downloadBlobFromRef(recipient: recipient, blobRef: reference, docId: docId)
        XCTAssertEqual(plain, part1 + part2)
    }

    func testDownloadBlobQuarantineNonInterference() async throws {
        let bob = try SendIdentity.generate()
        var networkCalled = false
        MockURLProtocol.handler = { req in
            networkCalled = true
            return (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, Data())
        }
        let client = SendClient(relayBase: "https://relay.example.com", session: makeMockSession())
        let blobRef = BlobRef(
            blobId: String(repeating: "a", count: 64),
            plainSha256: String(repeating: "b", count: 64),
            blobKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            blobIv: "AAAAAAAAAAA",
            filename: "secret.pdf",
            mimeType: "application/pdf",
            size: 10,
            chunkSize: 10,
            chunkCount: 1,
            hostingMode: "sender_hosted",
            blobUrl: "https://169.254.169.254/latest/meta-data/"
        )
        let policy = PullPolicy(quarantineUnknownSenders: true, minTrustLevel: .tofu)

        do {
            _ = try await client.downloadBlobFromRef(
                recipient: bob,
                blobRef: blobRef,
                docId: "doc_q1",
                policy: policy,
                senderTrust: .unknown
            )
            XCTFail("Expected quarantined error")
        } catch let err as SendClientError {
            XCTAssertEqual(err, .quarantined)
        }
        XCTAssertFalse(networkCalled, "Quarantined download must not make any network request")
    }

    func testGetManifestRejectsTamperedAndMismatchedKeyHashManifest() async throws {
        let bob = try SendIdentity.generate()
        let attacker = try SendIdentity.generate()
        let client = SendClient(relayBase: "https://relay.example.com", session: makeMockSession(), enforceSsrf: false)
        let validJson = try buildAndSignManifest(
            identityJson: bob.identityJson,
            seq: 1,
            relaysJson: "[{\"priority\":1,\"url\":\"https://relay.example.com\",\"provider\":\"custom\"}]",
            nowSec: UInt64(Date().timeIntervalSince1970),
            ttlSec: 3600
        )
        let tamperedJson = validJson.replacingOccurrences(of: "https://relay.example.com", with: "https://evil.example.com")
        MockURLProtocol.handler = { req in
            (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, Data(tamperedJson.utf8))
        }
        do {
            _ = try await client.getManifestJson(keyHash: bob.keyHash)
            XCTFail("Expected tampered manifest rejection")
        } catch let err as SendClientError {
            guard case .ffiError = err else {
                XCTFail("Expected ffiError, got \(err)")
                return
            }
        }

        // Validly signed manifest for attacker returned when requesting bob's keyHash must be rejected!
        let attackerManifest = try buildAndSignManifest(
            identityJson: attacker.identityJson,
            seq: 1,
            relaysJson: "[{\"priority\":1,\"url\":\"https://relay.example.com\",\"provider\":\"custom\"}]",
            nowSec: UInt64(Date().timeIntervalSince1970),
            ttlSec: 3600
        )
        MockURLProtocol.handler = { req in
            (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, Data(attackerManifest.utf8))
        }
        do {
            _ = try await client.getManifestJson(keyHash: bob.keyHash)
            XCTFail("Expected manifest keyHash mismatch rejection")
        } catch let err as SendClientError {
            guard case .malformedResponse = err else {
                XCTFail("Expected malformedResponse, got \(err)")
                return
            }
        }
    }

    func testFlatAndLegacyDeliveryPayloadInteropAndTofuRollback() async throws {
        let decoder = JSONDecoder()
        let flatText = try decoder.decode(
            DeliveryPayload.self,
            from: Data(#"{"kind":"chat.message","text":"flat hi","call_id":"call-1"}"#.utf8)
        )
        XCTAssertEqual(flatText.body, .text("flat hi"))
        XCTAssertEqual(flatText.callId, "call-1")

        let legacyNested = try decoder.decode(
            DeliveryPayload.self,
            from: Data(#"{"kind":"text","body":{"type":"text","text":"legacy hi"}}"#.utf8)
        )
        XCTAssertEqual(legacyNested.body, .text("legacy hi"))

        let encodedFlat = String(decoding: try JSONEncoder().encode(flatText), as: UTF8.self)
        XCTAssertTrue(encodedFlat.contains("\"text\":\"flat hi\""))
        XCTAssertFalse(encodedFlat.contains("\"body\""))

        let alice = try SendIdentity.generate()
        let vault = TofuVault()
        _ = try await vault.pinOrVerify(alias: "alice", did: alice.did, keyHash: alice.keyHash, relays: [], manifestSeq: 5)
        do {
            _ = try await vault.pinOrVerify(alias: "alice", did: alice.did, keyHash: alice.keyHash, relays: [], manifestSeq: 4)
            XCTFail("Expected manifestSeq rollback rejection")
        } catch let err as SendClientError {
            guard case .malformedResponse = err else {
                XCTFail("Expected malformedResponse, got \(err)")
                return
            }
        }
    }

    func testTofuVaultStoreRoundtrip() async throws {
        let alice = try SendIdentity.generate()
        let store = InMemoryTofuVaultStore()
        let vault = TofuVault()
        _ = try await vault.pinOrVerify(
            alias: "alice",
            did: alice.did,
            keyHash: alice.keyHash,
            relays: [RelayEndpoint(priority: 1, url: "https://relay.example.com", provider: "custom")]
        )
        try await store.save(vault, account: "default")
        let loaded = try await store.load(account: "default")
        let entry = await loaded?.get(alias: "alice")
        XCTAssertEqual(entry?.keyHash, alice.keyHash)
    }

    func testStrictMyNumberPolicyAndX5ChainGuard() throws {
        let minimal = [DcqlClaimDto(namespace: "org.iso.18013.5.1.jp", claimName: "family_name")]
        let minimalDcql = try Oid4vpDcApiBridge.buildMinimalDcqlQuery(
            queryId: "id1",
            docType: "org.iso.18013.5.1.jp.MyNumberCard",
            claims: minimal
        )
        XCTAssertTrue(minimalDcql.contains("family_name"))

        let withMyNumber = minimal + [DcqlClaimDto(namespace: "org.iso.18013.5.1.jp", claimName: "individual_number")]
        XCTAssertThrowsError(
            try Oid4vpDcApiBridge.buildMinimalDcqlQuery(
                queryId: "id1",
                docType: "org.iso.18013.5.1.jp.MyNumberCard",
                claims: withMyNumber,
                statutoryBasis: nil
            )
        )

        let basis = StatutoryBasisDto(
            lawName: "番号法",
            provision: "第9条",
            purpose: "税務手続",
            authorizedVerifierId: "jp:gov:nta"
        )
        let strictDcql = try Oid4vpDcApiBridge.buildMinimalDcqlQuery(
            queryId: "id1",
            docType: "org.iso.18013.5.1.jp.MyNumberCard",
            claims: withMyNumber,
            statutoryBasis: basis
        )

        // Unsigned request with individual_number must be rejected on Holder side too
        let unsignedReq = Oid4vpRequestPayload(
            protocolName: "openid4vp-v1-unsigned",
            nonce: "n1",
            clientId: "https://verifier.example.com",
            dcqlQueryJson: strictDcql,
            statutoryBasis: basis
        )
        XCTAssertThrowsError(try Oid4vpDcApiBridge.validateRequestPolicy(unsignedReq))

        // Empty x5chain must be rejected
        XCTAssertThrowsError(
            try X5ChainVerifier.verifyAndExtractLeafP256Jwk(certChainDer: [], trustedIacaRoots: [])
        )
    }

    func testChunkedEncryptAndDecryptRoundtrip() throws {
        let encryptor = try ChunkEncryptorSession(docId: "doc_ios_1", chunkSize: 1024)
        let c0 = try encryptor.encryptChunk(plainChunk: Data(repeating: 0x42, count: 1024), isLast: false)
        let c1 = try encryptor.encryptChunk(plainChunk: Data("ndKit!".utf8), isLast: true)
        let blobRefJson = try encryptor.finish(filename: "msg.txt", mimeType: "text/plain")

        let decryptor = try ChunkDecryptorSession.fromBlobRefJson(blobRefJson: blobRefJson, docId: "doc_ios_1")
        let p0 = try decryptor.decryptChunk(encChunk: c0)
        let p1 = try decryptor.decryptChunk(encChunk: c1)
        try decryptor.finish()

        XCTAssertEqual(Data(p0 + p1), Data(repeating: 0x42, count: 1024) + Data("ndKit!".utf8))
    }

    func testProfileEAgentDelegationAndHitlApprovalRoundtrip() throws {
        let principal = try SendIdentity.generate()
        let agent = try SendIdentity.generate()
        let recipient = try SendIdentity.generate()
        let nowMs: UInt64 = 1_760_000_000_000

        let subject: [String: Any] = [
            "id": agent.did,
            "principal_did": principal.did,
            "signing_key_id": "#agent-ios-bot",
            "actor_type": "ai_agent",
            "agent_label": "iOS Delegated Agent",
            "scopes": ["oid4vp:request", "oid4vp:verify", "envelope:send"],
            "constraints": [
                "allowed_oid4vp_claims": ["org.iso.18013.5.1:age_over_20"],
                "allow_statutory_individual_number": false,
                "require_human_countersign_for": ["envelope:send"],
            ],
            "min_manifest_seq": 2,
        ]
        let subjectData = try JSONSerialization.data(withJSONObject: subject)
        let subjectJson = String(data: subjectData, encoding: .utf8)!

        let issued = try AgentDelegationBridge.issueDelegation(
            principalIdentityJson: principal.identityJson,
            subjectJson: subjectJson,
            validFromMs: nowMs - 1000,
            validUntilMs: nowMs + 3_600_000
        )
        let verified = try AgentDelegationBridge.verifyDelegation(
            delegationVcJson: issued.delegationVcJson,
            nowMs: nowMs,
            expectedPrincipalDid: principal.did,
            expectedActorDid: agent.did,
            expectedSigningKeyId: "#agent-ios-bot"
        )
        XCTAssertEqual(verified.delegationDigest, issued.delegationDigest)
        XCTAssertTrue(verified.scopes.contains("oid4vp:request"))

        let docSha = String(repeating: "a", count: 64)
        let req = AgentApprovalRequest(
            draftId: "draft-ios-1",
            recipientDid: recipient.did,
            docSha256: docSha,
            delegationDigest: issued.delegationDigest,
            agentLabel: "iOS Delegated Agent"
        )
        let approvalJson = try AgentDelegationBridge.issueHitlApproval(
            principalIdentityJson: principal.identityJson,
            request: req,
            approvedAtSec: 1_760_000_000
        )
        try AgentDelegationBridge.verifyHitlApproval(
            approvalJson: approvalJson,
            principalDid: principal.did,
            recipientDid: recipient.did,
            docSha256Hex: docSha,
            delegationDigestHex: issued.delegationDigest
        )

        let minimalAct = ActorClaim(
            actorType: "ai_agent",
            actorDid: agent.did,
            onBehalfOf: principal.did,
            signingKeyId: "#agent-ios-bot",
            delegationDigest: issued.delegationDigest,
            runtime: ActorRuntimeMeta(client: "send-ios", taskId: "task-1")
        )
        let encodedAct = try JSONEncoder().encode(minimalAct)
        XCTAssertEqual(try JSONDecoder().decode(ActorClaim.self, from: encodedAct), minimalAct)
    }

    func testOid4vpThumbprintSignJwtAndPemGuard() throws {
        let eph = try Oid4vpDcApiBridge.createEphemeralJweKey(kid: "eph-ios-1")
        let thumbprint = try Oid4vpDcApiBridge.computeJwkThumbprint(publicJwkJson: eph.publicJwkJson)
        XCTAssertEqual(thumbprint.count, 43)

        let signer = try SendIdentity.generate()
        let dcql = try Oid4vpDcApiBridge.buildMinimalDcqlQuery(
            queryId: "mdl",
            docType: "org.iso.18013.5.1.mDL",
            claims: [DcqlClaimDto(namespace: "org.iso.18013.5.1", claimName: "family_name")]
        )
        let jwt = try Oid4vpDcApiBridge.signRequestJwt(
            identity: signer,
            clientId: "https://verifier.example.com",
            nonce: "nonce-ios-1",
            dcqlQueryJson: dcql,
            ephemeralPublicJwkJson: eph.publicJwkJson
        )
        XCTAssertEqual(jwt.split(separator: ".").count, 3)

        let unencryptedCred = """
        {"protocol":"openid4vp-v1-unsigned","data":{"vp_token":{"mdl":"AQID"}}}
        """
        let extracted = try Oid4vpDcApiBridge.extractDeviceResponseCborWithEncryptionInfo(
            credentialJson: unencryptedCred,
            jweKeyJson: eph.keyJson,
            queryId: "mdl"
        )
        XCTAssertFalse(extracted.isEncrypted)
        XCTAssertEqual(extracted.cbor, Data([1, 2, 3]))

        #if canImport(Security)
        XCTAssertThrowsError(try X5ChainVerifier.parseX509Pem("not a pem"))
        #endif
    }

    func testDownloadBlobStreamPresignFallbackAndRedirectBlock() async throws {
        let identity = try SendIdentity.generate()
        let docId = "doc_ios_fallback"
        let part1 = Data(repeating: 0x43, count: 1024)
        let part2 = Data("ef".utf8)
        let encryptor = try ChunkEncryptorSession(docId: docId, chunkSize: 1024)
        let c0 = try encryptor.encryptChunk(plainChunk: part1, isLast: false)
        let c1 = try encryptor.encryptChunk(plainChunk: part2, isLast: true)
        let blobRefJson = try encryptor.finish(filename: "data.bin", mimeType: "application/octet-stream")
        let blobRef = try JSONDecoder().decode(BlobRef.self, from: Data(blobRefJson.utf8))
        let combined = Data(c0 + c1)

        MockURLProtocol.handler = { req in
            let path = req.url?.path ?? ""
            if path.hasSuffix("/challenge") {
                let res = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (res, Data("{\"nonce\":\"n-ios-fb\"}".utf8))
            }
            if path.hasSuffix("/presign-download") {
                let res = HTTPURLResponse(url: req.url!, statusCode: 501, httpVersion: nil, headerFields: nil)!
                return (res, Data("{\"error\":\"not_configured\"}".utf8))
            }
            if path.hasSuffix("/blobs/\(blobRef.blobId)") {
                XCTAssertNotNil(req.value(forHTTPHeaderField: "x-delivery-did"))
                let res = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (res, combined)
            }
            let res = HTTPURLResponse(url: req.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (res, Data())
        }

        let client = SendClient(relayBase: "https://relay.example.com/api/delivery/v1", session: makeMockSession(), enforceSsrf: false)
        let plain = try await client.downloadBlobFromRef(
            recipient: identity,
            blobRef: blobRef,
            docId: docId
        )
        XCTAssertEqual(plain, part1 + part2)
    }
}
