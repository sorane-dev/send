// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send

import kotlinx.coroutines.test.runTest
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class MikakiIntakeClientTest {
    private val b64 = Base64.getUrlEncoder().withoutPadding()
    private val txId = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    private val dg1 = ByteArray(MikakiIntakeContract.DG1_BYTES) { 0x61 }
    private val sod = ByteArray(16) { 0x77 }
    private val dg11 = ByteArray(12) { 0x6b }

    private fun requestJson(includeDg11: Boolean = false): String {
        val dg11Field = if (includeDg11) ""","dg11":"${b64.encodeToString(dg11)}"""" else ""
        return """{"evidence":{"dg1":"${b64.encodeToString(dg1)}","sod":"${b64.encodeToString(sod)}"$dg11Field},"mode":"link_only"}"""
    }

    @Test
    fun validatesIssuerOriginStrictly() {
        assertEquals("https://app.mikaki.org", MikakiIntakeContract.validateIssuerOrigin("https://app.mikaki.org"))
        assertEquals("https://app.mikaki.org", MikakiIntakeContract.validateIssuerOrigin("https://app.mikaki.org/"))
        for (bad in listOf(
            "",
            "http://app.mikaki.org",
            "https://127.0.0.1",
            "https://localhost",
            "https://service.local",
            "https://service.internal",
            "https://app.mikaki.org:8443",
            "https://app.mikaki.org/identity",
            "https://app.mikaki.org?a=1",
            "https://app.mikaki.org#frag",
            "https://user@app.mikaki.org",
            "https://APP.MIKAKI.ORG",
            "https://app.mikaki.org ",
        )) {
            val ex = assertFailsWith<MikakiIntakeException>("expected rejection for $bad") {
                MikakiIntakeContract.validateIssuerOrigin(bad)
            }
            assertEquals(MikakiIntakeErrorReason.INVALID_ISSUER_ORIGIN, ex.reason)
        }
    }

    @Test
    fun validatesRequestJsonAndBlocksDg2OrHolderJwk() {
        assertFalse(MikakiIntakeContract.validateRequestJson(requestJson(includeDg11 = false)))
        assertTrue(MikakiIntakeContract.validateRequestJson(requestJson(includeDg11 = true)))

        val withDg2 = """{"evidence":{"dg1":"${b64.encodeToString(dg1)}","sod":"${b64.encodeToString(sod)}","dg2":"AAAA"},"mode":"link_only"}"""
        val withHolder = """{"evidence":{"dg1":"${b64.encodeToString(dg1)}","sod":"${b64.encodeToString(sod)}"},"mode":"link_only","holder_jwk":{}}"""
        val badDg1 = """{"evidence":{"dg1":"${b64.encodeToString(ByteArray(92))}","sod":"${b64.encodeToString(sod)}"},"mode":"link_only"}"""
        val bigSod = """{"evidence":{"dg1":"${b64.encodeToString(dg1)}","sod":"${b64.encodeToString(ByteArray(MikakiIntakeContract.MAX_SOD_BYTES + 1))}"},"mode":"link_only"}"""
        val bigDg11 = """{"evidence":{"dg1":"${b64.encodeToString(dg1)}","sod":"${b64.encodeToString(sod)}","dg11":"${b64.encodeToString(ByteArray(MikakiIntakeContract.MAX_DG11_BYTES + 1))}"},"mode":"link_only"}"""
        val padded = """{"evidence":{"dg1":"${b64.encodeToString(dg1)}","sod":"AQ=="},"mode":"link_only"}"""

        for (bad in listOf(withDg2, withHolder, badDg1, bigSod, bigDg11, padded)) {
            val ex = assertFailsWith<MikakiIntakeException> {
                MikakiIntakeContract.validateRequestJson(bad)
            }
            assertEquals(MikakiIntakeErrorReason.INVALID_EVIDENCE, ex.reason)
        }
    }

    @Test
    fun mockServerRoundtripAndZeroPiiErrors() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val origin = server.url("/").toString().trimEnd('/')
            val client = MikakiIntakeClient.forLocalTest(origin, OkHttpClient())

            // DG1-only success
            server.enqueue(
                MockResponse(
                    code = 200,
                    body = """{"transaction_id":"$txId","mode":"link_only","approval_url":"$origin/identity/passport/approve?tx=$txId","expires_in":600,"checked_data_groups":[1]}""",
                ),
            )
            val dg1Only = client.submitPassportLinkOnly(requestJson(includeDg11 = false))
            assertEquals(listOf(1), dg1Only.checkedDataGroups)
            assertEquals("$origin/identity/passport/approve?tx=$txId", dg1Only.approvalUrl)

            // DG1+DG11 success
            server.enqueue(
                MockResponse(
                    code = 200,
                    body = """{"transaction_id":"$txId","mode":"link_only","approval_url":"$origin/identity/passport/approve?tx=$txId","expires_in":600,"checked_data_groups":[1,11]}""",
                ),
            )
            val withDg11 = client.submitPassportLinkOnly(requestJson(includeDg11 = true))
            assertEquals(listOf(1, 11), withDg11.checkedDataGroups)

            // Foreign approval_url rejected
            server.enqueue(
                MockResponse(
                    code = 200,
                    body = """{"transaction_id":"$txId","mode":"link_only","approval_url":"https://evil.example/identity/passport/approve?tx=$txId","expires_in":600,"checked_data_groups":[1]}""",
                ),
            )
            assertEquals(
                MikakiIntakeErrorReason.INVALID_RESPONSE,
                assertFailsWith<MikakiIntakeException> {
                    client.submitPassportLinkOnly(requestJson(includeDg11 = false))
                }.reason,
            )

            // Server claiming DG11 when client only sent DG1 rejected
            server.enqueue(
                MockResponse(
                    code = 200,
                    body = """{"transaction_id":"$txId","mode":"link_only","approval_url":"$origin/identity/passport/approve?tx=$txId","expires_in":600,"checked_data_groups":[1,11]}""",
                ),
            )
            assertEquals(
                MikakiIntakeErrorReason.INVALID_RESPONSE,
                assertFailsWith<MikakiIntakeException> {
                    client.submitPassportLinkOnly(requestJson(includeDg11 = false))
                }.reason,
            )

            // Status mappings never leak response bodies or PII markers
            for ((code, expected) in listOf(
                400 to MikakiIntakeErrorReason.INVALID_EVIDENCE,
                404 to MikakiIntakeErrorReason.FEATURE_UNAVAILABLE,
                422 to MikakiIntakeErrorReason.VERIFICATION_FAILED,
                429 to MikakiIntakeErrorReason.RATE_LIMITED,
                503 to MikakiIntakeErrorReason.SERVICE_UNAVAILABLE,
            )) {
                server.enqueue(MockResponse(code = code, body = """{"error":"secret-pii-marker"}"""))
                val ex = assertFailsWith<MikakiIntakeException> {
                    client.submitPassportLinkOnly(requestJson(includeDg11 = false))
                }
                assertEquals(expected, ex.reason)
                assertEquals(code, ex.httpStatus)
                assertFalse(ex.message.orEmpty().contains("secret-pii-marker"))
            }
        } finally {
            server.close()
        }
    }

    @Test
    fun enforcesExternalIssuerSeparationAndExactCompletionCue() {
        assertEquals(
            "https://auth.mikaki.org",
            MikakiIntakeContract.validateExternalIssuerOrigin(MikakiIntakeContract.DEFAULT_MIKAKI_ISSUER_ORIGIN),
        )
        assertEquals(
            MikakiIntakeErrorReason.INVALID_ISSUER_ORIGIN,
            assertFailsWith<MikakiIntakeException> {
                MikakiIntakeContract.validateExternalIssuerOrigin("https://send.sorane.dev")
            }.reason,
        )
        assertTrue(MikakiIntakeContract.isMikakiLinkCompletionUrl("https://send.sorane.dev/identity/complete"))
        for (bad in listOf(
            "https://send.sorane.dev/identity/complete/",
            "https://send.sorane.dev/identity/complete?tx=1",
            "https://send.sorane.dev/identity/complete#frag",
            "http://send.sorane.dev/identity/complete",
            "https://SEND.SORANE.DEV/identity/complete",
            "https://auth.mikaki.org/identity/complete",
        )) {
            assertFalse(MikakiIntakeContract.isMikakiLinkCompletionUrl(bad), "expected false for $bad")
        }
    }
}
