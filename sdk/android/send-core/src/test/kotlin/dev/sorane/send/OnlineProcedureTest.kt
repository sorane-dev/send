// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlinx.serialization.json.JsonPrimitive

class OnlineProcedureTest {
    @Test
    fun acceptsOnlyCanonicalSendFormLinks() {
        val id = "A".repeat(86)
        val link = "https://send.sorane.dev/app/form/#$id"
        assertEquals(id, onlineProcedureId(link))
        assertNull(onlineProcedureId(link.replace("send.sorane.dev", "send.sorane.dev.invalid")))
        assertNull(onlineProcedureId(link.replace("https://", "http://")))
        assertNull(onlineProcedureId(link.replace("/#", "/?anything#")))
        assertNull(onlineProcedureId(link.dropLast(1) + "B"))
    }

    @Test
    fun anOptionalPhoneRemainsAbsentUntilEntered() {
        val phone = ProcedureQuestion("phone", "連絡先電話番号", "text", false, null, "tel", emptyList())
        assertNull(phone.validate(null))
        assertNull(phone.validate(JsonPrimitive(" ")))
        assertEquals(JsonPrimitive("0120-000-000"), phone.validate(JsonPrimitive("0120-000-000")))
        assertFailsWith<IllegalArgumentException> { phone.copy(required = true).validate(null) }
    }
}
