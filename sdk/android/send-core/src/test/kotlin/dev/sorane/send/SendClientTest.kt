package dev.sorane.send

import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class SendClientTest {
    private lateinit var server: MockWebServer

    @BeforeEach
    fun setUp() {
        server = MockWebServer()
        server.start()
    }

    @AfterEach
    fun tearDown() {
        server.shutdown()
    }

    @Test
    fun downloadVerifiesMultipleChunksWithSeparateStorageId() = runTest {
        val client = SendClient(server.url("/").toString())
        val identity = SendIdentity.generate()
        val docId = "android-blob"
        val part1 = ByteArray(1024) { 'a'.code.toByte() }
        val part2 = "ef".encodeToByteArray()
        val cipher = uniffi.send_crypto_ffi.ChunkEncryptorSession(docId, 1024uL)
        val first = cipher.encryptChunk(part1, false)
        val second = cipher.encryptChunk(part2, true)
        val hashed = kotlinx.serialization.json.Json.decodeFromString<BlobRef>(cipher.finish("data.bin", "application/octet-stream"))
        cipher.close()
        val reference = hashed.copy(blobId = "ac".repeat(32), cipherSha256 = hashed.blobId)
        server.enqueue(MockResponse().setBody("""{"nonce":"test-nonce"}"""))
        server.enqueue(MockResponse().setBody("""{"download_url":"${server.url("/encrypted")}"}"""))
        server.enqueue(MockResponse().setChunkedBody(okio.Buffer().write(first).write(second), 256))
        val output = java.io.ByteArrayOutputStream()
        client.downloadBlobTo(identity, reference, docId, output)
        assertTrue((part1 + part2).contentEquals(output.toByteArray()))
    }

    @Test
    fun endToEndSendAndFetchInboxWithRealCryptoFfi() = runTest {
        val manifests = mutableMapOf<String, String>()
        var storedEnvelopeBytes: ByteArray? = null
        var storedEnvelopeId: String? = null
        var ackReceived = false

        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path ?: ""
                return when {
                    path.startsWith("/manifests/") && request.method == "PUT" -> {
                        val bucket = path.removePrefix("/manifests/")
                        manifests[bucket] = request.body.readUtf8()
                        MockResponse().setResponseCode(200).setBody("""{"ok":true}""")
                    }
                    path.startsWith("/manifests/") && request.method == "GET" -> {
                        val bucket = path.removePrefix("/manifests/")
                        val body = manifests[bucket]
                            ?: return MockResponse().setResponseCode(404)
                        MockResponse().setResponseCode(200).setBody(body)
                    }
                    path == "/submit" && request.method == "POST" -> {
                        val bytes = request.body.readByteArray()
                        storedEnvelopeBytes = bytes
                        storedEnvelopeId = java.security.MessageDigest.getInstance("SHA-256")
                            .digest(bytes)
                            .joinToString("") { "%02x".format(it) }
                        MockResponse().setResponseCode(200).setBody("""{"ok":true}""")
                    }
                    path.startsWith("/challenge") && request.method == "GET" -> {
                        MockResponse().setResponseCode(200).setBody("""{"nonce":"test-nonce-123"}""")
                    }
                    path == "/inbox" && request.method == "GET" -> {
                        val b64 = Base64.getUrlEncoder().withoutPadding()
                            .encodeToString(storedEnvelopeBytes!!)
                        val body = """
                            {
                              "items": [
                                {
                                  "envelope_id": "0000000000000000000000000000000000000000000000000000000000000000",
                                  "envelope": "sdd1:not-valid-cose",
                                  "received_at": 1759999999
                                },
                                {
                                  "envelope_id": "$storedEnvelopeId",
                                  "envelope": "sdd1:$b64",
                                  "received_at": 1760000000
                                }
                              ]
                            }
                        """.trimIndent()
                        MockResponse().setResponseCode(200).setBody(body)
                    }
                    path == "/inbox/ack" && request.method == "POST" -> {
                        val ackBody = request.body.readUtf8()
                        assertTrue(ackBody.contains("RecipientReceiptCredential"))
                        ackReceived = true
                        MockResponse().setResponseCode(200).setBody("""{"acked":1}""")
                    }
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }

        val baseUrl = server.url("").toString().trimEnd('/')
        val client = SendClient(baseUrl)

        val alice = SendIdentity.generate()
        val bob = SendIdentity.generate()

        assertTrue(alice.did.startsWith("did:jwk:"))
        assertEquals(alice.keyHash, SendIdentity.keyHashFromDid(alice.did))

        client.publishManifest(bob, seq = 1L)

        val sendRes = client.sendText(alice, bob.keyHash, "hello from android kotlin sdk")
        assertTrue(sendRes.envelopeId.isNotEmpty())

        val inbox = client.fetchInbox(bob)
        assertEquals(1, inbox.size)
        val item = inbox.first()
        assertEquals(alice.did, item.senderDid)
        val textBody = item.payload.body as DeliveryBody.Text
        assertEquals("hello from android kotlin sdk", textBody.text)

        client.ackEnvelope(bob, item.envelopeId)
        assertTrue(ackReceived)
    }

    @Test
    fun getManifestRejectsKeyHashMismatchAndFlatPayloadRoundtrips() = runTest {
        val bob = SendIdentity.generate()
        val attacker = SendIdentity.generate()
        val attackerManifest = uniffi.send_crypto_ffi.buildAndSignManifest(
            identityJson = attacker.identityJson,
            seq = 1uL,
            relaysJson = """[{"priority":1,"url":"https://relay.example.com","provider":"custom"}]""",
            nowSec = (System.currentTimeMillis() / 1000L).toULong(),
            ttlSec = 3600uL,
        )
        server.enqueue(MockResponse().setResponseCode(200).setBody(attackerManifest))
        val client = SendClient(server.url("").toString().trimEnd('/'))
        assertFailsWith<SendException> {
            client.getManifestJson(bob.keyHash)
        }
        assertFailsWith<SendException> {
            client.getManifestJson("../traversal")
        }

        val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
        val flat = json.decodeFromString<DeliveryPayload>("""{"kind":"chat.message","text":"hi flat","call_id":"c1"}""")
        assertEquals("hi flat", (flat.body as DeliveryBody.Text).text)
        assertEquals("c1", flat.callId)
        val legacy = json.decodeFromString<DeliveryPayload>("""{"kind":"text","body":{"type":"text","text":"hi legacy"}}""")
        assertEquals("hi legacy", (legacy.body as DeliveryBody.Text).text)
        val reencoded = json.encodeToString(DeliveryPayload.serializer(), flat)
        assertTrue(reencoded.contains("\"text\":\"hi flat\""))
        assertTrue(!reencoded.contains("\"body\""))
    }

    @Test
    fun ssrfGuardRejectsUnsafeUrls() {
        assertFailsWith<SendException> {
            SsrfGuard.validateHttpsUrl("http://example.com/.well-known/sorane-send.json")
        }
        assertFailsWith<SendException> {
            SsrfGuard.validateHttpsUrl("https://127.0.0.1/blob")
        }
        assertFailsWith<SendException> {
            SsrfGuard.validateHttpsUrl("https://localhost/blob")
        }
        assertFailsWith<SendException> {
            SsrfGuard.validateHttpsUrl("https://metadata.google.internal/computeMetadata/v1/")
        }
        assertFailsWith<SendException> {
            SsrfGuard.validateHttpsUrl("https://example.com:8443/blob")
        }
        assertTrue(SsrfGuard.isBlockedIPv4(byteArrayOf(100, 64, 0, 1)))
        assertTrue(SsrfGuard.isBlockedIPv4(byteArrayOf(0, 0, 0, 0)))
        assertTrue(SsrfGuard.isBlockedIPv6(ByteArray(16).apply { this[0] = 0xFD.toByte(); this[15] = 1 }))
        assertTrue(
            SsrfGuard.isBlockedIPv6(
                byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF.toByte(), 0xFF.toByte(), 127, 0, 0, 1),
            ),
        )
    }

    @Test
    fun tofuVaultPinsAndDetectsMismatchAndSeqRollback() {
        val vault = TofuVault()
        vault.pinOrVerify("alice@example.com", "did:jwk:abc", "hash1", manifestSeq = 5L)
        vault.pinOrVerify("alice@example.com", "did:jwk:abc", "hash1", manifestSeq = 6L)

        assertFailsWith<SendException> {
            vault.pinOrVerify("alice@example.com", "did:jwk:abc", "hash1", manifestSeq = 4L)
        }
        assertFailsWith<SendException> {
            vault.pinOrVerify("alice@example.com", "did:jwk:xyz", "hash2")
        }
    }

    @Test
    fun oid4vpDcApiBridgeBuildsRequestAndTranscript() {
        val ephKey = Oid4vpDcApiBridge.createEphemeralJweKey("eph-1")
        assertTrue(ephKey.publicJwkJson.contains("P-256"))

        val dcql = Oid4vpDcApiBridge.buildMinimalDcqlQuery(
            queryId = "mdl",
            docType = "org.iso.18013.5.1.mDL",
            claims = listOf(DcqlClaimDto("org.iso.18013.5.1", "family_name")),
        )
        val req = Oid4vpRequestPayload(
            protocol = "openid4vp-v1-unsigned",
            nonce = "nonce-abc",
            clientId = "android:apk-key-hash:demo",
            dcqlQueryJson = dcql,
            ephemeralPublicJwkJson = ephKey.publicJwkJson,
        )
        val requestJson = Oid4vpDcApiBridge.buildGetDigitalCredentialRequestJson(req)
        assertTrue(requestJson.contains("openid4vp-v1-unsigned"))
        assertTrue(requestJson.contains("dcql_query"))
        assertTrue(requestJson.contains("vp_formats_supported"))
        assertTrue(requestJson.contains("mso_mdoc"))
        assertTrue(requestJson.contains("eph-1"))

        val thumbprint = Oid4vpDcApiBridge.computeJwkThumbprint(ephKey.publicJwkJson)
        assertEquals(43, thumbprint.length)

        val signer = SendIdentity.generate()
        val signedJwt = Oid4vpDcApiBridge.signRequestJwt(
            identity = signer,
            clientId = req.clientId,
            nonce = req.nonce,
            dcqlQueryJson = dcql,
            ephemeralPublicJwkJson = ephKey.publicJwkJson,
        )
        assertEquals(3, signedJwt.split('.').size)

        val transcript = uniffi.send_crypto_ffi.buildOid4vpMdocTranscript(
            clientId = req.clientId,
            nonce = req.nonce,
            jwkThumbprint = thumbprint,
            origin = req.clientId,
        )
        assertTrue(transcript.isNotEmpty())
    }

    @Test
    fun strictMyNumberPolicyAndX5ChainGuard() {
        val minimal = listOf(DcqlClaimDto("org.iso.18013.5.1.jp", "family_name"))
        val minimalDcql = Oid4vpDcApiBridge.buildMinimalDcqlQuery(
            queryId = "id1",
            docType = "org.iso.18013.5.1.jp.MyNumberCard",
            claims = minimal,
        )
        assertTrue(minimalDcql.contains("family_name"))

        val withMyNumber = minimal + DcqlClaimDto("org.iso.18013.5.1.jp", "individual_number")
        assertFailsWith<uniffi.send_crypto_ffi.CryptoFfiException> {
            Oid4vpDcApiBridge.buildMinimalDcqlQuery(
                queryId = "id1",
                docType = "org.iso.18013.5.1.jp.MyNumberCard",
                claims = withMyNumber,
                statutoryBasis = null,
            )
        }

        val basis = StatutoryBasisDto(
            lawName = "番号法",
            provision = "第9条",
            purpose = "税務手続",
            authorizedVerifierId = "jp:gov:nta",
        )
        val strictDcql = Oid4vpDcApiBridge.buildMinimalDcqlQuery(
            queryId = "id1",
            docType = "org.iso.18013.5.1.jp.MyNumberCard",
            claims = withMyNumber,
            statutoryBasis = basis,
        )

        // Unsigned request with individual_number must be rejected on Holder side too
        val unsignedReq = Oid4vpRequestPayload(
            protocol = "openid4vp-v1-unsigned",
            nonce = "n1",
            clientId = "android:apk-key-hash:test",
            dcqlQueryJson = strictDcql,
            statutoryBasis = basis,
        )
        assertFailsWith<uniffi.send_crypto_ffi.CryptoFfiException> {
            Oid4vpDcApiBridge.validateRequestPolicy(unsignedReq)
        }

        // Empty x5chain must be rejected
        assertFailsWith<SendException> {
            X5ChainVerifier.verifyAndExtractLeafP256Jwk(emptyList(), emptyList<java.security.cert.X509Certificate>())
        }
    }

    @Test
    fun oid4vpModelsSerializeInSnakeCaseForCrossSdkInterop() {
        val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
        val basis = StatutoryBasisDto(
            lawName = "MyNumberAct",
            provision = "Art9",
            purpose = "Tax",
            authorizedVerifierId = "jp:gov:nta",
        )
        val req = Oid4vpRequestPayload(
            protocol = "openid4vp-v1-signed",
            nonce = "n-1",
            clientId = "https://verifier.example.com",
            dcqlQueryJson = """{"credentials":[]}""",
            signedRequestJwt = "a.b.c",
            ephemeralPublicJwkJson = """{"kty":"EC"}""",
            statutoryBasis = basis,
        )
        val reqEncoded = json.encodeToString(Oid4vpRequestPayload.serializer(), req)
        assertTrue(reqEncoded.contains("\"client_id\""))
        assertTrue(reqEncoded.contains("\"dcql_query_json\""))
        assertTrue(reqEncoded.contains("\"signed_request_jwt\""))
        assertTrue(reqEncoded.contains("\"ephemeral_public_jwk_json\""))
        assertTrue(reqEncoded.contains("\"statutory_basis\""))
        assertTrue(reqEncoded.contains("\"law_name\""))
        assertTrue(reqEncoded.contains("\"authorized_verifier_id\""))
        assertEquals(req, json.decodeFromString(Oid4vpRequestPayload.serializer(), reqEncoded))

        val resp = Oid4vpResponsePayload(protocol = "openid4vp-v1-signed", credentialJson = """{"data":{}}""")
        val respEncoded = json.encodeToString(Oid4vpResponsePayload.serializer(), resp)
        assertTrue(respEncoded.contains("\"credential_json\""))
        assertEquals(resp, json.decodeFromString(Oid4vpResponsePayload.serializer(), respEncoded))

        val claim = DcqlClaimDto(namespace = "org.iso.18013.5.1", claimName = "family_name")
        val claimEncoded = json.encodeToString(DcqlClaimDto.serializer(), claim)
        assertTrue(claimEncoded.contains("\"claim_name\""))
        assertEquals(claim, json.decodeFromString(DcqlClaimDto.serializer(), claimEncoded))
    }

    @Test
    fun downloadBlobQuarantineRedirectBlockAndPresignFallback() = runTest {
        val client = SendClient(server.url("/").toString())
        val identity = SendIdentity.generate()
        val docId = "android-blob-sec"
        val cipher = uniffi.send_crypto_ffi.ChunkEncryptorSession(docId, 1024uL)
        val encChunk = cipher.encryptChunk("hello!".encodeToByteArray(), true)
        val blobRef = kotlinx.serialization.json.Json.decodeFromString<BlobRef>(
            cipher.finish("hello.txt", "text/plain"),
        )
        cipher.close()

        // 1. Quarantine must fail with ZERO network calls
        val beforeCount = server.requestCount
        assertFailsWith<QuarantinedException> {
            client.downloadBlobTo(
                recipient = identity,
                blobRef = blobRef,
                docId = docId,
                destination = java.io.ByteArrayOutputStream(),
                policy = PullPolicy(quarantineUnknownSenders = true, minTrustLevel = TrustLevel.TOFU),
                senderTrust = TrustLevel.UNKNOWN,
            )
        }
        assertEquals(beforeCount, server.requestCount)

        // 2. 302 redirect on download URL must NOT be followed
        server.enqueue(MockResponse().setBody("""{"nonce":"n-redir"}"""))
        server.enqueue(MockResponse().setBody("""{"download_url":"${server.url("/redirect")}"}"""))
        server.enqueue(
            MockResponse()
                .setResponseCode(302)
                .addHeader("Location", server.url("/secret").toString()),
        )
        val redirectErr = assertFailsWith<RelayStatusException> {
            client.downloadBlobTo(identity, blobRef, docId, java.io.ByteArrayOutputStream())
        }
        assertEquals(302, redirectErr.status)

        // 3. 501 on /presign-download falls back to authenticated GET /blobs/{blob_id}
        server.enqueue(MockResponse().setBody("""{"nonce":"n-presign"}"""))
        server.enqueue(MockResponse().setResponseCode(501).setBody("""{"error":"not_configured"}"""))
        server.enqueue(MockResponse().setBody("""{"nonce":"n-direct"}"""))
        server.enqueue(MockResponse().setResponseCode(200).setBody(okio.Buffer().write(encChunk)))
        val out = java.io.ByteArrayOutputStream()
        client.downloadBlobTo(identity, blobRef, docId, out)
        assertEquals("hello!", out.toString(Charsets.UTF_8.name()))
    }

    @Test
    fun profileEAgentDelegationAndHitlApprovalRoundtrip() {
        val principal = SendIdentity.generate()
        val agent = SendIdentity.generate()
        val recipient = SendIdentity.generate()
        val nowMs = 1_760_000_000_000UL

        val subjectJson = """
            {
              "id": "${agent.did}",
              "principal_did": "${principal.did}",
              "signing_key_id": "#agent-android-bot",
              "actor_type": "ai_agent",
              "agent_label": "Android Delegated Agent",
              "scopes": ["oid4vp:request", "oid4vp:verify", "envelope:send"],
              "constraints": {
                "allowed_oid4vp_claims": ["org.iso.18013.5.1:age_over_20"],
                "allow_statutory_individual_number": false,
                "require_human_countersign_for": ["envelope:send"]
              },
              "min_manifest_seq": 2
            }
        """.trimIndent()

        val issued = AgentDelegationBridge.issueDelegation(
            principalIdentityJson = principal.identityJson,
            subjectJson = subjectJson,
            validFromMs = nowMs - 1000UL,
            validUntilMs = nowMs + 3_600_000UL,
        )
        val verified = AgentDelegationBridge.verifyDelegation(
            delegationVcJson = issued.delegationVcJson,
            nowMs = nowMs,
            expectedPrincipalDid = principal.did,
            expectedActorDid = agent.did,
            expectedSigningKeyId = "#agent-android-bot",
        )
        assertEquals(issued.delegationDigest, verified.delegationDigest)
        assertTrue(verified.scopes.contains("oid4vp:request"))

        val docSha = "a".repeat(64)
        val approvalReq = AgentApprovalRequestDto(
            requestId = "req-android-1",
            draftId = "draft-android-1",
            agentDid = agent.did,
            recipientDid = recipient.did,
            docSha256 = docSha,
            delegationDigest = issued.delegationDigest,
            agentLabel = "Android Delegated Agent",
            requestedAt = 1_760_000_000L,
        )
        val approvalJson = AgentDelegationBridge.issueHitlApproval(
            principalIdentityJson = principal.identityJson,
            request = approvalReq,
            approvedAtSec = 1_760_000_000UL,
        )
        AgentDelegationBridge.verifyHitlApproval(
            approvalJson = approvalJson,
            principalDid = principal.did,
            recipientDid = recipient.did,
            docSha256Hex = docSha,
            delegationDigestHex = issued.delegationDigest,
        )

        val act = ActorClaimDto(
            actorType = "ai_agent",
            actorDid = agent.did,
            onBehalfOf = principal.did,
            signingKeyId = "#agent-android-bot",
            delegationDigest = issued.delegationDigest,
            runtime = ActorRuntimeMetaDto(client = "send-android", taskId = "task-1"),
        )
        val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
        val encoded = json.encodeToString(ActorClaimDto.serializer(), act)
        assertEquals(act, json.decodeFromString(ActorClaimDto.serializer(), encoded))
    }
}
