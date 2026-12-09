// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.android

import dev.sorane.send.android.PhysicalCardReadException.Reason
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import uniffi.send_crypto_ffi.PassportDg1
import uniffi.send_crypto_ffi.PassportReadException

class PhysicalCardTest {
    @Test
    fun myNumberReadsBasicAttributesAcrossMultipleApdus() {
        val address = "東京都千代田区".repeat(13)
        val attributes = tlv(0xff20,
            tlv(0xdf22, "山田 太郎".encodeToByteArray()) +
                tlv(0xdf23, address.encodeToByteArray()) +
                tlv(0xdf24, "19800301".encodeToByteArray()) +
                tlv(0xdf25, "1".encodeToByteArray()),
        )
        val card = ScriptedCard(
            myNumberSelect to success(),
            selectFile(0x11) to success(),
            verify("1234") to success(),
            apdu(0, 0xb0, 0x82, 0, 0) to success(attributes.copyOfRange(0, 256)),
            apdu(0, 0xb0, 1, 0, 0) to success(attributes.copyOfRange(256, attributes.size)),
        )
        val result = readJapaneseCard(PhysicalCardKind.MY_NUMBER_CARD, "1234", card)
        assertEquals("山田 太郎", result.name)
        assertEquals(address, result.address)
        assertEquals("1980-03-01", result.dateOfBirth)
        assertEquals("M", result.sex)
        assertEquals(true, result.myNumberInputPinAvailable)
        card.assertComplete()
    }

    @Test
    fun wrongPinIsNeverRetriedAndReportsRemainingAttempts() {
        val card = ScriptedCard(
            myNumberSelect to success(),
            selectFile(0x11) to success(),
            verify("1234") to apdu(0x63, 0xc2),
        )
        val error = assertThrows(PhysicalCardReadException::class.java) {
            readJapaneseCard(PhysicalCardKind.MY_NUMBER_CARD, "1234", card)
        }
        assertEquals(Reason.INCORRECT_PIN, error.reason)
        assertEquals(2, error.remainingAttempts)
        card.assertComplete()
    }

    @Test
    fun myNumberUsesOneCodeForTheTextAndFrontPhotoFiles() {
        val codeB = "55030120301234"
        val attributes = tlv(0xff20,
            tlv(0xdf22, "山田 太郎".encodeToByteArray()) + tlv(0xdf24, "19800301".encodeToByteArray()),
        )
        val photo = apdu(0xff, 0x4f, 0xff, 0x51)
        val front = tlv(0xff20, tlv(0xdf25, apdu(1, 2)) + tlv(0xdf27, photo))
        val card = ScriptedCard(
            myNumberSelect to success(),
            verify(codeB, 0x95) to success(),
            apdu(0, 0xb0, 0x82, 0, 0) to success(attributes),
            selectFile(0x11) to success(),
            verifyStatus() to apdu(0x63, 0xc3),
            myNumberFrontSelect to success(),
            selectFile(0x12) to success(),
            verify(codeB) to success(),
            selectFile(2) to success(),
            readBinary to success(front),
        )
        val result = readJapaneseCard(PhysicalCardKind.MY_NUMBER_CARD, codeB, card, true, null)
        assertEquals("山田 太郎", result.attributes.name)
        assertEquals(true, result.attributes.myNumberInputPinAvailable)
        assertArrayEquals(photo, result.portrait)
        card.assertComplete()
    }

    @Test
    fun myNumberDetectsDisabledOrFaceAuthPinWithoutFailingRead() {
        val codeB = "55030120301234"
        val attributes = tlv(0xff20,
            tlv(0xdf22, "山田 花子".encodeToByteArray()) + tlv(0xdf24, "19800301".encodeToByteArray()),
        )
        val photo = apdu(0xff, 0x4f, 0xff, 0x51)
        val front = tlv(0xff20, tlv(0xdf27, photo))
        val card = ScriptedCard(
            myNumberSelect to success(),
            verify(codeB, 0x95) to success(),
            apdu(0, 0xb0, 0x82, 0, 0) to success(attributes),
            selectFile(0x11) to success(),
            verifyStatus() to apdu(0x63, 0xc0),
            myNumberFrontSelect to success(),
            selectFile(0x12) to success(),
            verify(codeB) to success(),
            selectFile(2) to success(),
            readBinary to success(front),
        )
        val result = readJapaneseCard(PhysicalCardKind.MY_NUMBER_CARD, codeB, card, true, null)
        assertEquals(false, result.attributes.myNumberInputPinAvailable)
        assertArrayEquals(photo, result.portrait)
        card.assertComplete()
    }

    @Test
    fun myNumberTreatsUnexpectedPinProbeStatusAsUnknownWithoutFailingRead() {
        val codeB = "55030120301234"
        val attributes = tlv(0xff20,
            tlv(0xdf22, "山田 花子".encodeToByteArray()) + tlv(0xdf24, "19800301".encodeToByteArray()),
        )
        val photo = apdu(0xff, 0x4f, 0xff, 0x51)
        val front = tlv(0xff20, tlv(0xdf27, photo))
        val card = ScriptedCard(
            myNumberSelect to success(),
            verify(codeB, 0x95) to success(),
            apdu(0, 0xb0, 0x82, 0, 0) to success(attributes),
            selectFile(0x11) to apdu(0x6f, 0x00),
            myNumberFrontSelect to success(),
            selectFile(0x12) to success(),
            verify(codeB) to success(),
            selectFile(2) to success(),
            readBinary to success(front),
        )
        val result = readJapaneseCard(PhysicalCardKind.MY_NUMBER_CARD, codeB, card, true, null)
        assertEquals(null, result.attributes.myNumberInputPinAvailable)
        assertArrayEquals(photo, result.portrait)
        card.assertComplete()
    }

    @Test
    fun myNumberDoesNotSubmitAFourDigitPinAsCodeB() {
        val card = ScriptedCard()
        val error = assertThrows(PhysicalCardReadException::class.java) {
            readJapaneseCard(PhysicalCardKind.MY_NUMBER_CARD, "1234", card, true, null)
        }
        assertEquals(Reason.INVALID_ACCESS_CODE, error.reason)
        card.assertComplete()
    }

    @Test
    fun wrongCardDoesNotReceivePin() {
        val card = ScriptedCard(myNumberSelect to apdu(0x6a, 0x82))
        val error = assertThrows(PhysicalCardReadException::class.java) {
            readJapaneseCard(PhysicalCardKind.MY_NUMBER_CARD, "1234", card)
        }
        assertEquals(Reason.WRONG_CARD, error.reason)
        card.assertComplete()
    }

    @Test
    fun licenceRequiresPinUnlessItsPublicFlagExplicitlyAllowsDefaultPin() {
        val card = ScriptedCard(
            licenceSelect to success(),
            selectMf to success(),
            selectFile(0x0a) to success(),
            readBinary to success(apdu(5, 1, 1)),
        )
        val error = assertThrows(PhysicalCardReadException::class.java) {
            readJapaneseCard(PhysicalCardKind.DRIVING_LICENCE, null, card)
        }
        assertEquals(Reason.PIN_REQUIRED, error.reason)
        card.assertComplete()
    }

    @Test
    fun lockedLicencePinStopsTheRead() {
        val card = ScriptedCard(
            licenceSelect to success(),
            selectMf to success(),
            selectFile(1) to success(),
            verify("1234") to apdu(0x69, 0x84),
        )
        val error = assertThrows(PhysicalCardReadException::class.java) {
            readJapaneseCard(PhysicalCardKind.DRIVING_LICENCE, "1234", card)
        }
        assertEquals(Reason.PIN_BLOCKED, error.reason)
        card.assertComplete()
    }

    @Test
    fun licenceReadsCommonFileAndPreservesFieldsWithExternalGlyphs() {
        val eucJp = charset("EUC-JP")
        val name = "山田　太".toByteArray(eucJp).map { (it.toInt() and 0x7f).toByte() }.toByteArray()
        val attributes = tlv(0x12, name + apdu(0xff, 0xf1)) +
            tlv(0x16, "3550301".encodeToByteArray()) +
            tlv(0x1b, "5100301".encodeToByteArray())
        val card = ScriptedCard(
            licenceSelect to success(),
            selectMf to success(),
            selectFile(0x0a) to success(),
            readBinary to success(apdu(5, 1, 0)),
            selectFile(1) to success(),
            verify("****") to success(),
            licenceSelect to success(),
            selectFile(1) to success(),
            readBinary to success(attributes),
        )
        val result = readJapaneseCard(PhysicalCardKind.DRIVING_LICENCE, null, card)
        assertEquals("山田　太?", result.name)
        assertEquals("1980-03-01", result.dateOfBirth)
        assertEquals("2028-03-01", result.expiryDate)
        card.assertComplete()
    }

    @Test
    fun licenceReadsPhotoAfterBothPinsWithoutReadingDomicile() {
        val photo = apdu(0xff, 0x4f, 0xff, 0x51)
        val card = ScriptedCard(
            *licencePin1Script(),
            selectMf to success(),
            selectFile(2) to success(),
            verify("5678") to success(),
            licencePhotoSelect to success(),
            selectFile(1) to success(),
            readBinary to success(tlv(0x5f40, photo) + apdu(0xff, 0xff)),
        )
        val result = readJapaneseCard(PhysicalCardKind.DRIVING_LICENCE, "1234", card, true, "5678")
        assertEquals("1980-03-01", result.attributes.dateOfBirth)
        assertArrayEquals(photo, result.portrait)
        card.assertComplete()
    }

    @Test
    fun incorrectLicencePin2IsReportedWithoutRetryingOrReadingPhoto() {
        val card = ScriptedCard(
            *licencePin1Script(),
            selectMf to success(),
            selectFile(2) to success(),
            verify("5678") to apdu(0x63, 0xc1),
        )
        val error = assertThrows(PhysicalCardReadException::class.java) {
            readJapaneseCard(PhysicalCardKind.DRIVING_LICENCE, "1234", card, true, "5678")
        }
        assertEquals(2, error.failedPinNumber)
        assertEquals(Reason.INCORRECT_PIN, error.reason)
        assertEquals(1, error.remainingAttempts)
        card.assertComplete()
    }

    @Test
    fun rejectsUnreadableSavedPassportWithoutReturningCardAttributes() {
        val evidence = byteArrayOf(1, 2, 3)
        assertNull(readSavedPassport(evidence) { throw PassportReadException.InvalidData() })
        assertArrayEquals(byteArrayOf(1, 2, 3), evidence)
        assertThrows(IllegalStateException::class.java) {
            readSavedPassport(evidence) { error("Unexpected bridge failure") }
        }
    }

    @Test
    fun loadsSavedPassportAttributesWithoutAttachingRawEvidence() {
        val passport = requireNotNull(readSavedPassport(byteArrayOf(1)) {
            PassportDg1("EXAMPLE PERSON", "1990-01-01", "2030-01-01", null, "UTO")
        })
        assertEquals(PhysicalCardKind.PASSPORT, passport.kind)
        assertEquals("EXAMPLE PERSON", passport.name)
        assertFalse(passport.hasPassportEvidence)
    }

    @Test
    fun passportChecksPrintedMrzBeforeStartingNfc() {
        assertEquals(passportMrz, parsePassportAccessKey(" $passportMrz\n"))
        assertFalse(PhysicalCardKind.PASSPORT.acceptsAccessCode(passportMrz.dropLast(1) + "1"))
    }

    @Test
    fun myNumberReadsIndividualNumberOnlyWhenExplicitlyOptedIn() {
        val attributes = tlv(
            0xff20,
            tlv(0xdf22, "空音 太郎".encodeToByteArray()) + tlv(0xdf24, "19920514".encodeToByteArray()),
        )
        val ef0001 = tlv(0xff10, "123456789012".encodeToByteArray()) + apdu(0xff, 0)
        val card = ScriptedCard(
            myNumberSelect to success(),
            selectFile(0x11) to success(),
            verify("1234") to success(),
            apdu(0, 0xb0, 0x82, 0, 0) to success(attributes),
            apdu(0, 0xb0, 0x81, 0, 0) to success(ef0001),
        )
        val result = readJapaneseCard(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            pin = "1234",
            card = card,
            includePortrait = false,
            licencePin2 = null,
            includeIndividualNumber = true,
            myNumberInputPin = null,
        )
        assertEquals("空音 太郎", result.attributes.name)
        assertEquals("123456789012", result.attributes.individualNumber)
        card.assertComplete()
    }

    @Test
    fun myNumberReadsPortraitAndIndividualNumberWithCodeBAndPin() {
        val codeB = "55030120301234"
        val attributes = tlv(
            0xff20,
            tlv(0xdf22, "空音 太郎".encodeToByteArray()) + tlv(0xdf24, "19920514".encodeToByteArray()),
        )
        val ef0001 = tlv(0x10, tlv(0x01, "123456789012".encodeToByteArray()))
        val photo = apdu(0xff, 0x4f, 0xff, 0x51)
        val front = tlv(0xff20, tlv(0xdf27, photo))
        val card = ScriptedCard(
            myNumberSelect to success(),
            verify(codeB, 0x95) to success(),
            apdu(0, 0xb0, 0x82, 0, 0) to success(attributes),
            selectFile(0x11) to success(),
            verify("1234") to success(),
            apdu(0, 0xb0, 0x81, 0, 0) to success(ef0001),
            myNumberFrontSelect to success(),
            selectFile(0x12) to success(),
            verify(codeB) to success(),
            selectFile(2) to success(),
            readBinary to success(front),
        )
        val result = readJapaneseCard(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            pin = codeB,
            card = card,
            includePortrait = true,
            licencePin2 = null,
            includeIndividualNumber = true,
            myNumberInputPin = "1234",
        )
        assertEquals("123456789012", result.attributes.individualNumber)
        assertArrayEquals(photo, result.portrait)
        card.assertComplete()
    }

    @Test
    fun myNumberWalletReadsNumberAndPortraitWithOnlyTheInputSupportPin() {
        val number = "123456789012"
        val attributes = tlv(0xff20, tlv(0xdf22, "空音 太郎".encodeToByteArray()) +
            tlv(0xdf24, "19920514".encodeToByteArray())) + apdu(0xff, 0)
        val portrait = apdu(0xff, 0x4f, 0xff, 0x51)
        val card = ScriptedCard(
            myNumberSelect to success(),
            selectFile(0x11) to success(),
            verify("1234") to success(),
            apdu(0, 0xb0, 0x82, 0, 0) to success(attributes),
            apdu(0, 0xb0, 0x81, 0, 0) to success(tlv(0xff10, number.encodeToByteArray()) + apdu(0xff, 0)),
            myNumberFrontSelect to success(),
            selectFile(0x13) to success(),
            verify(number) to success(),
            selectFile(2) to success(),
            readBinary to success(tlv(0xff20, tlv(0xdf27, portrait)) + apdu(0xff, 0)),
        )
        val result = readJapaneseCard(
            PhysicalCardKind.MY_NUMBER_CARD, "1234", card,
            includePortrait = true, licencePin2 = null, includeIndividualNumber = true, forPersonalWallet = true,
        )
        assertEquals(number, result.attributes.individualNumber)
        assertEquals(true, result.attributes.isPersonalWalletCopy)
        assertArrayEquals(portrait, result.portrait)
        card.assertComplete()
    }

    private class ScriptedCard(vararg exchanges: Pair<ByteArray, ByteArray>) : CardTransport {
        private val script = ArrayDeque(exchanges.toList())

        override fun exchange(command: ByteArray): ByteArray {
            val (expected, response) = script.removeFirst()
            assertArrayEquals(expected, command)
            return response
        }

        fun assertComplete() = assertEquals(0, script.size)
    }

    private companion object {
        const val passportMrz = "L898902C36UTO7408122F1204159ZE184226B<<<<<10"
        val myNumberSelect = apdu(0, 0xa4, 4, 0x0c, 10, 0xd3, 0x92, 0x10, 0, 0x31, 0, 1, 1, 4, 8)
        val myNumberFrontSelect = apdu(0, 0xa4, 4, 0x0c, 10, 0xd3, 0x92, 0x10, 0, 0x31, 0, 1, 1, 4, 2)
        val licenceSelect = apdu(0, 0xa4, 4, 0x0c, 16, 0xa0, 0, 0, 2, 0x31, 1) + ByteArray(10)
        val licencePhotoSelect = apdu(0, 0xa4, 4, 0x0c, 16, 0xa0, 0, 0, 2, 0x31, 2) + ByteArray(10)
        val selectMf = apdu(0, 0xa4, 0, 0)
        val readBinary = apdu(0, 0xb0, 0, 0, 0)

        fun success(data: ByteArray = byteArrayOf()) = data + apdu(0x90, 0)
        fun selectFile(id: Int) = apdu(0, 0xa4, 2, 0x0c, 2, 0, id)
        fun verify(pin: String, reference: Int = 0x80) = apdu(0, 0x20, 0, reference, pin.length) + pin.encodeToByteArray()
        fun verifyStatus(reference: Int = 0x80) = apdu(0, 0x20, 0, reference)
        fun licencePin1Script() = arrayOf(
            licenceSelect to success(),
            selectMf to success(),
            selectFile(1) to success(),
            verify("1234") to success(),
            licenceSelect to success(),
            selectFile(1) to success(),
            readBinary to success(tlv(0x12, apdu(0x3b, 0x33)) + tlv(0x16, "3550301".encodeToByteArray())),
        )
        fun tlv(tag: Int, value: ByteArray): ByteArray {
            val id = if (tag > 255) apdu(tag shr 8, tag) else apdu(tag)
            val length = when (value.size) {
                in 0..127 -> apdu(value.size)
                in 128..255 -> apdu(0x81, value.size)
                else -> apdu(0x82, value.size shr 8, value.size)
            }
            return id + length + value
        }
    }
}
