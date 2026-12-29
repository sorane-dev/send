// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MyNumberPresentationRequestsTest {
    private val query = """
        {"credentials":[
          {"meta":{"doctype_value":"org.iso.18013.5.1.mDL"},"claims":[{"path":["mdl","family_name"]}]},
          {"meta":{"doctype_value":"$MY_NUMBER_MDOC_TYPE"},"claims":[{"path":["myna","name"]}]},
          {"meta":{"doctype_value":"$MY_NUMBER_MDOC_TYPE"},"claims":[
            {"path":["myna","name"]},{"claim_name":"individual_number"}
          ]}
        ]}
    """.trimIndent()

    @Test
    fun previewsOnlyMyNumberClaimsFromAllMatchingQueries() {
        val request = """{"dcql_query_json":${JsonPrimitive(query)},"statutory_basis":{"purpose":"テスト用の本人確認"}}"""
        val preview = pendingMyNumberPresentationRequests(listOf(thread(message(1, request)))).single()

        assertEquals("申請先", preview.peer.displayName)
        assertEquals(listOf("氏名", "個人番号（12桁）"), preview.claims.map { it.label })
        assertTrue(preview.claims.last().sensitive)
        assertEquals("テスト用の本人確認", preview.purpose)
        assertEquals("org.iso.18013.5.1.mDL", CredentialPayloadCodec.parseOid4vpRequest(request).docType)
    }

    @Test
    fun showsOnlyUnansweredIncomingRequestsWithNewestFirst() {
        val request = """{"dcql_query":$query}"""
        val other = """{"credentials":[{"meta":{"doctype_value":"org.iso.18013.5.1.mDL"}}]}"""
        val all = thread(
            message(1, request),
            message(2, request).copy(direction = "out"),
            message(3, request).copy(fulfilled = true),
            message(4, other),
            message(5, "invalid"),
            message(6, request).copy(kind = "text"),
            message(7, request),
        )

        assertEquals(listOf(7L, 1L), pendingMyNumberPresentationRequests(listOf(all)).map { it.timestampMs })
    }

    private fun thread(vararg messages: ThreadMessage) =
        ConversationThread(ThreadPeer(peerId = "peer", displayName = "申請先"), messages.toList())

    private fun message(timestamp: Long, payload: String) = ThreadMessage(
        id = timestamp.toString(),
        peerId = "peer",
        direction = "in",
        kind = "oid4vp.request",
        rawPayloadJson = payload,
        timestampMs = timestamp,
    )
}
