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
        val cipher = uniffi.send_crypto_ffi.ChunkEncryptorSession(docId, 4uL)
        val first = cipher.encryptChunk("abcd".encodeToByteArray(), false)
        val second = cipher.encryptChunk("ef".encodeToByteArray(), true)
        val hashed = kotlinx.serialization.json.Json.decodeFromString<BlobRef>(cipher.finish("data.bin", "application/octet-stream"))
        cipher.close()
        val reference = hashed.copy(blobId = "ac".repeat(32), cipherSha256 = hashed.blobId)
        server.enqueue(MockResponse().setBody("""{"nonce":"test-nonce"}"""))
        server.enqueue(MockResponse().setBody("""{"download_url":"${server.url("/encrypted")}"}"""))
        server.enqueue(MockResponse().setChunkedBody(okio.Buffer().write(first).write(second), 3))
        val output = java.io.ByteArrayOutputStream()
        client.downloadBlobTo(identity, reference, docId, output)
        assertEquals("abcdef", output.toString(Charsets.UTF_8.name()))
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
                        storedEnvelopeId = "env_test_1"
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
    fun tofuVaultPinsAndDetectsMismatch() {
        val vault = TofuVault()
        vault.pinOrVerify("alice@example.com", "did:jwk:abc", "hash1")
        vault.pinOrVerify("alice@example.com", "did:jwk:abc", "hash1")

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
            X5ChainVerifier.verifyAndExtractLeafP256Jwk(emptyList(), emptyList())
        }
    }
}
