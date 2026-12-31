// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import uniffi.send_crypto_ffi.assembleCoseSign1
import uniffi.send_crypto_ffi.buildAndSignManifest
import uniffi.send_crypto_ffi.openProcedureResponseJson
import uniffi.send_crypto_ffi.prepareCoseSign1Tbs
import uniffi.send_crypto_ffi.sealProcedureResponseWithForm
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Instant
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ProcedurePortalTest {
    private fun b64u(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    /** Signs a raw COSE_Sign1 token using an identity exported from Rust UniFFI + JVM ES256 signing. */
    private fun signCoseToken(prefix: String, identity: SendIdentity, payloadJson: String): String {
        val payloadBytes = payloadJson.toByteArray(Charsets.UTF_8)
        val tbs = prepareCoseSign1Tbs(
            alg = -7L,
            kid = "${identity.did}#root",
            externalAad = ByteArray(0),
            payload = payloadBytes,
        )
        val root = kotlinx.serialization.json.Json.parseToJsonElement(identity.exportJson())
            as kotlinx.serialization.json.JsonObject
        val signing = root.getValue("signing") as kotlinx.serialization.json.JsonObject
        val secretArr = signing.getValue("secret_bytes") as JsonArray
        val secretBytes = ByteArray(secretArr.size) { i ->
            (secretArr[i] as JsonPrimitive).content.toInt().toByte()
        }
        val sigBytes = signEs256FromSecret(secretBytes, tbs.sigStructure)
        val cose = assembleCoseSign1(tbs.protectedBytes, payloadBytes, sigBytes)
        return "$prefix${b64u(cose)}"
    }

    private fun signEs256FromSecret(dBytes: ByteArray, message: ByteArray): ByteArray {
        val ecParams = java.security.AlgorithmParameters.getInstance("EC").apply {
            init(java.security.spec.ECGenParameterSpec("secp256r1"))
        }.getParameterSpec(java.security.spec.ECParameterSpec::class.java)
        val privSpec = java.security.spec.ECPrivateKeySpec(java.math.BigInteger(1, dBytes), ecParams)
        val privKey = KeyFactory.getInstance("EC").generatePrivate(privSpec)
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(privKey)
            update(message)
            sign()
        }
        return derToRawRs(der, 32)
    }

    private fun derToRawRs(der: ByteArray, size: Int): ByteArray {
        var idx = 2
        if (der[1].toInt() and 0x80 != 0) idx = 2 + (der[1].toInt() and 0x7f)
        require(der[idx++] == 0x02.toByte())
        val rLen = der[idx++].toInt() and 0xff
        val r = der.copyOfRange(idx, idx + rLen)
        idx += rLen
        require(der[idx++] == 0x02.toByte())
        val sLen = der[idx++].toInt() and 0xff
        val s = der.copyOfRange(idx, idx + sLen)
        val n = java.math.BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
        val sInt = java.math.BigInteger(1, s)
        val sLow = (if (sInt > n.shiftRight(1)) n.subtract(sInt) else sInt).toByteArray()
        val out = ByteArray(size * 2)
        val rTrim = if (r.size > size) r.copyOfRange(r.size - size, r.size) else r
        val sTrim = if (sLow.size > size) sLow.copyOfRange(sLow.size - size, sLow.size) else sLow
        rTrim.copyInto(out, size - rTrim.size)
        sTrim.copyInto(out, size * 2 - sTrim.size)
        return out
    }

    private fun makeId(ownerHex: String, token: String): String {
        val ownerBytes = ownerHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        return b64u(ownerBytes + sha256(token.toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun parsesCanonicalGuidePortalAndSitePointerLinks() {
        val id = "A".repeat(86)
        assertEquals(
            ProcedurePortalLink.OnlinePortal(id),
            procedurePortalLink("https://send.sorane.dev/app/guide/#$id"),
        )
        val owner = "a".repeat(64)
        assertEquals(
            ProcedurePortalLink.SitePointer("https://example.lg.jp/portal", owner),
            procedurePortalLink("https://send.sorane.dev/app/guide/#site=example.lg.jp%2Fportal&owner=$owner"),
        )
        // Reject unsafe schemes, foreign hosts, query params, private hosts, and bad owner digests
        assertNull(procedurePortalLink("http://send.sorane.dev/app/guide/#$id"))
        assertNull(procedurePortalLink("https://evil.example/app/guide/#$id"))
        assertNull(procedurePortalLink("https://send.sorane.dev/app/guide/?x=1#$id"))
        assertNull(procedurePortalLink("https://send.sorane.dev/app/guide/#site=127.0.0.1&owner=$owner"))
        assertNull(procedurePortalLink("https://send.sorane.dev/app/guide/#site=example.lg.jp&owner=not-hex"))
        assertNull(procedurePortalLink("https://send.sorane.dev/app/guide/#site=example.lg.jp/..&owner=$owner"))
    }

    @Test
    fun deterministicCborMatchesCanonicalRfc8949VectorAndRejectsFloats() {
        val a = DeterministicCbor.encodeJson("""{"b":1,"a":2}""")
        val b = DeterministicCbor.encodeJson("""{"a":2,"b":1}""")
        assertContentEquals(a, b)
        assertContentEquals(
            byteArrayOf(0xa2.toByte(), 0x61, 0x61, 0x02, 0x61, 0x62, 0x01),
            a,
        )
        val decoded = DeterministicCbor.decodeToJson(a)
        assertTrue(decoded.contains("\"a\":2") && decoded.contains("\"b\":1"))
        assertFailsWith<Exception> {
            DeterministicCbor.encodeJson("""{"amount":1.5}""")
        }
        assertFailsWith<Exception> {
            DeterministicCbor.decodeToJson(byteArrayOf(0xa2.toByte(), 0x61, 0x62, 0x01, 0x61, 0x61, 0x02))
        }
    }

    @Test
    fun walletClaimMappingExcludesMyNumberStrictly() {
        assertEquals(
            "山田 太郎",
            WalletClaimMapping.extractSafeWalletClaim("full_name", name = "山田 太郎", dateOfBirth = "1990-01-01"),
        )
        assertEquals(
            "1990-01-01",
            WalletClaimMapping.extractSafeWalletClaim("date_of_birth", dateOfBirth = "1990-01-01"),
        )
        assertEquals(
            "東京都千代田区1-1",
            WalletClaimMapping.extractSafeWalletClaim("resident_address", address = "東京都千代田区1-1"),
        )
        assertNull(WalletClaimMapping.extractSafeWalletClaim("individual_number", name = "山田 太郎"))
        assertNull(WalletClaimMapping.extractSafeWalletClaim("my_number", name = "山田 太郎"))
        assertNull(WalletClaimMapping.extractSafeWalletClaim("personal_number", name = "山田 太郎"))
        assertFalse(WalletClaimMapping.isSafeClaim("individual_number"))
        assertTrue(WalletClaimMapping.isSafeClaim("full_name"))
    }

    @Test
    fun portalClientVerifiesDelegationClosedWorldConciergeAndPointerRollback() = runTest {
        val org = SendIdentity.generate()
        val dept = SendIdentity.generate()
        val otherDept = SendIdentity.generate()
        val now = Instant.now().epochSecond

        val server = MockWebServer()
        server.start()
        try {
            val base = server.url("/api/delivery/v1").toString().trimEnd('/')
            val deptFormJson = buildJsonObject {
                put("schema", "sorane.spot.form.v2")
                put("rosterId", "child-allowance-v1")
                put("title", "児童手当 認定請求")
                put("receiverDid", dept.did)
                put("relay", base)
                put("expiresAt", now + 3600)
                put("procedure", buildJsonObject { put("version", "1.0.0") })
                put("fields", JsonArray(listOf(
                    buildJsonObject {
                        put("id", "full_name")
                        put("label", "申請者氏名")
                        put("type", "text")
                        put("required", true)
                        put("from_id_claim", "full_name")
                    },
                )))
            }.toString()
            val deptFormToken = signCoseToken("sorane-spot:", dept, deptFormJson)
            val deptFormId = makeId(dept.keyHash, deptFormToken)

            val portalPayload = buildJsonObject {
                put("schema", "sorane.procedure.portal.v1")
                put("portal_id", "city-portal")
                put("version", "1.0.0")
                put("title", "そらね市 総合窓口")
                put("organizer_did", org.did)
                put("organizer_name", "そらね市")
                put("welcome_message", "ご相談ください。")
                put("quick_prompts", JsonArray(listOf(JsonPrimitive("児童手当"))))
                put("faqs", JsonArray(listOf(
                    buildJsonObject {
                        put("id", "faq-child")
                        put("question", "児童手当の申請窓口はどこですか")
                        put("answer", "児童・福祉課（委任窓口）です。")
                        put("keywords", JsonArray(listOf(JsonPrimitive("児童手当"))))
                        put("related_procedure_ids", JsonArray(listOf(JsonPrimitive("child-proc"))))
                    },
                )))
                put("triage_questions", JsonArray(listOf(
                    buildJsonObject {
                        put("id", "has_child")
                        put("prompt", "対象児童がいますか？")
                        put("type", "boolean")
                    },
                )))
                put("delegated_departments", JsonArray(listOf(
                    buildJsonObject {
                        put("department_id", "welfare-dept")
                        put("department_name", "児童・福祉課")
                        put("department_did", dept.did)
                        put("allowed_procedure_ids", JsonArray(listOf(JsonPrimitive("child-proc"))))
                        put("expires_at", now + 1800)
                    },
                )))
                put("procedures", JsonArray(listOf(
                    buildJsonObject {
                        put("procedure_id", "child-proc")
                        put("title", "児童手当 認定請求")
                        put("summary", "児童・福祉課への給付申請")
                        put("department_id", "welfare-dept")
                        put("triggers", JsonArray(listOf(JsonPrimitive("児童手当"))))
                        put("eligibility", buildJsonObject {
                            put("question", "has_child")
                            put("equals", true)
                        })
                        put("match_reason", "児童手当の対象")
                        put("form_ref", buildJsonObject {
                            put("kind", "online_form_id")
                            put("value", deptFormId)
                        })
                    },
                )))
                put("fallback_guidance", buildJsonObject {
                    put("out_of_scope_message", "対象外のご相談です。")
                })
                put("issued_at", now - 60)
                put("expires_at", now + 3600)
            }.toString()
            val portalToken = signCoseToken("sorane-portal:", org, portalPayload)
            val portalId = makeId(org.keyHash, portalToken)

            val pointerBody = buildJsonObject {
                put("schema", "sorane.procedure.portal.pointer.v1")
                put("organizer_did", org.did)
                put("seq", 3)
                put("portal_id", portalId)
                put("updated_at", now)
            }.toString()
            val pointerToken = signCoseToken("sorane-portal-ptr:", org, pointerBody)
            val pointerProof = pointerToken.removePrefix("sorane-portal-ptr:")
            val pointerResponse = buildJsonObject {
                put("schema", "sorane.procedure.portal.pointer.v1")
                put("organizer_did", org.did)
                put("seq", 3)
                put("portal_id", portalId)
                put("updated_at", now)
                put("proof", pointerProof)
            }.toString()

            val siteBase = server.url("").toString().trimEnd('/')
            val client = ProcedurePortalClient(relayBase = base)

            // 1. Open via site pointer (seq = 3 >= minSeq = 2)
            server.enqueue(MockResponse().setBody(pointerResponse))
            server.enqueue(MockResponse().setBody(buildJsonObject {
                put("did", org.did)
                put("token", portalToken)
            }.toString()))
            val openedSite = client.openFromSite(siteBase, org.keyHash, minSeq = 2L, nowSec = now, allowLocalHttp = true)
            assertEquals(3L, openedSite.seq)
            val portal = openedSite.portal

            // 2. Closed-world concierge turn (matched, needs_input, out-of-scope)
            val needsInput = portal.runConciergeTurn("児童手当を申請したい", emptyMap())
            assertFalse(needsInput.outOfScope)
            assertEquals(listOf("has_child"), needsInput.nextQuestions.map { it.id })
            assertEquals(PortalEligibilityStatus.NEEDS_INPUT, needsInput.recommendations.single().status)

            val matched = portal.runConciergeTurn("児童手当", mapOf("has_child" to JsonPrimitive(true)))
            assertEquals(PortalEligibilityStatus.MATCHED, matched.recommendations.single().status)

            val outOfScope = portal.runConciergeTurn("パスポート更新の手数料", emptyMap())
            assertTrue(outOfScope.outOfScope)
            assertTrue(outOfScope.recommendations.isEmpty())
            assertNotNull(outOfScope.fallbackGuidance)

            // 3. Delegated target resolution + expiry enforcement
            val target = portal.expectedSignerForProcedure("child-proc", now)
            assertTrue(target.delegated)
            assertEquals(dept.did, target.signerDid)
            assertEquals("児童・福祉課", target.departmentName)
            assertFailsWith<IllegalArgumentException> {
                portal.expectedSignerForProcedure("child-proc", now + 2000)
            }

            // 4. Pointer seq rollback rejected fail-closed (seq = 3 < minSeq = 4)
            server.enqueue(MockResponse().setBody(pointerResponse))
            assertFailsWith<IllegalArgumentException> {
                client.openFromSite(siteBase, org.keyHash, minSeq = 4L, nowSec = now, allowLocalHttp = true)
            }

            // 5. Cross-department form substitution rejected at parse time
            val badPayload = portalPayload.replace(deptFormId, makeId(otherDept.keyHash, deptFormToken))
            assertFailsWith<IllegalArgumentException> {
                OpenProcedurePortal.fromVerifiedJson(badPayload, org.did, now)
            }
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun applicationPayloadPinRoundTripAndSealWithForm() {
        val now = 1_780_000_000L
        val org = SendIdentity.generate()
        val manifestJson = buildAndSignManifest(
            org.exportJson(),
            1UL,
            """[{"priority":1,"url":"https://send.sorane.dev/api/delivery/v1","provider":"cloudflare"}]""",
            now.toULong(),
            3600UL,
        )
        val formJson = buildJsonObject {
            put("id", "spot-android-1")
            put("rosterId", "roster_android_01")
            put("receiverDid", org.did)
            put("procedure", buildJsonObject {
                put("id", "android-sample-v1")
                put("version", "1.0.0")
            })
            put("fields", JsonArray(listOf(
                buildJsonObject { put("id", "full_name"); put("type", "text"); put("required", true); put("sensitivity", "general") },
                buildJsonObject { put("id", "birth_date"); put("type", "date"); put("required", true); put("sensitivity", "general") },
                buildJsonObject { put("id", "child_count"); put("type", "number"); put("required", true); put("sensitivity", "general") },
                buildJsonObject { put("id", "has_consent"); put("type", "boolean"); put("required", true); put("sensitivity", "general") },
                buildJsonObject { put("id", "my_number_secret"); put("type", "text"); put("required", false); put("sensitivity", "restricted") },
            )))
        }.toString()
        val answersJson = buildJsonObject {
            put("full_name", "Sorane Taro")
            put("birth_date", "1990-04-01")
            put("child_count", 2)
            put("has_consent", true)
            put("individual_number", "123456789012")
            put("my_number_secret", "must-not-appear")
        }.toString()

        val pinJson = DeterministicCbor.buildApplicationPayloadPin(formJson, answersJson, "ent_android_1", now)
        val verifiedJson = DeterministicCbor.verifyApplicationPayloadPin(formJson, pinJson)
        assertTrue(verifiedJson.contains("\"procedure_id\":\"android-sample-v1\""))
        assertTrue(verifiedJson.contains("\"field_count\":4"))
        assertFalse(verifiedJson.contains("individual_number"))
        assertFalse(verifiedJson.contains("my_number_secret"))

        assertFailsWith<Exception> {
            DeterministicCbor.verifyApplicationPayloadPin(formJson, """{"schema":"bad"}""")
        }
        assertFailsWith<Exception> {
            DeterministicCbor.buildApplicationPayloadPin(
                formJson,
                """{"full_name":"Taro","birth_date":"1990-04-01","child_count":1.5,"has_consent":true}""",
                "ent_float",
                now,
            )
        }

        val sealed = sealProcedureResponseWithForm(
            manifestJson,
            formJson,
            "a".repeat(64),
            "roster_android_01",
            "ent_android_1",
            answersJson,
            (now + 5).toULong(),
        )
        val openedJson = openProcedureResponseJson(sealed.coseBytes, org.exportJson(), (now + 10).toULong())
        val openedObj = kotlinx.serialization.json.Json.parseToJsonElement(openedJson) as kotlinx.serialization.json.JsonObject
        val embeddedPinJson = openedObj.getValue("application_payload_cbor").toString()
        val embeddedVerified = DeterministicCbor.verifyApplicationPayloadPin(formJson, embeddedPinJson)
        assertTrue(embeddedVerified.contains("\"procedure_id\":\"android-sample-v1\""))
    }
}
