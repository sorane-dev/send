// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MyNumberDisclosureTest {
    @Test
    fun permitsOnlyExactSupportedClaimsFromMyNumberNamespace() {
        val namespace = "jp.go.digital.mynumber.1"
        val request = ParsedCredentialRequest(
            docType = namespace,
            claims = listOf(
                RequestedClaimSpec("name", "氏名", false, namespace),
                RequestedClaimSpec("family_name", "姓", false, namespace),
                RequestedClaimSpec("address", "住所", false, "other"),
                RequestedClaimSpec("portrait", "顔写真", false, namespace),
            ),
            requestsIndividualNumber = false,
        )
        assertEquals(setOf("name"), CredentialPayloadCodec.myNumberDisclosureKeys(request))
        assertTrue(CredentialPayloadCodec.myNumberDisclosureKeys(request.copy(requestsIndividualNumber = true)).isEmpty())
        assertTrue(CredentialPayloadCodec.myNumberDisclosureKeys(request.copy(docType = null)).isEmpty())
    }

    @Test
    fun recognizesIndividualNumberAliases() {
        for (key in listOf("individualNumber", "ns:my-number", "jp.go.digital.mynumber.1.personal_number", "kojin_bango")) {
            assertTrue(CredentialPayloadCodec.isSensitiveClaimKey(key))
        }
    }
}
