// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import javax.crypto.AEADBadTagException

class PortraitVaultCipherTest {
    private val credentialId = "Y2FyZC1waG90by12YXVsdA"
    private val prf = ByteArray(32) { it.toByte() }
    private val myNumber = PhysicalCardKind.MY_NUMBER_CARD
    private val licence = PhysicalCardKind.DRIVING_LICENCE

    @Test
    fun keepsBothPhotoSlotsAndSupportsReplacingAndRemovingOne() {
        val first = "synthetic portrait A".encodeToByteArray()
        val second = "synthetic portrait B".encodeToByteArray()
        val replacement = "synthetic portrait C".encodeToByteArray()
        val encrypted = PortraitVaultCipher.seal(credentialId, prf, mapOf(myNumber to first, licence to second))
        val envelope = PortraitVaultCipher.parse(encrypted)
        assertEquals(credentialId, envelope.credentialId)
        val opened = PortraitVaultCipher.open(envelope, prf)
        assertArrayEquals(first, opened[myNumber])
        assertArrayEquals(second, opened[licence])
        opened[myNumber] = replacement
        opened.remove(licence)
        val updated = PortraitVaultCipher.parse(PortraitVaultCipher.seal(credentialId, prf, opened))
        val reloaded = PortraitVaultCipher.open(updated, prf)
        assertEquals(setOf(myNumber), reloaded.keys)
        assertArrayEquals(replacement, reloaded[myNumber])
    }

    @Test
    fun addsAndRemovesPassportEvidenceWithoutLosingLegacyPhotos() {
        val portrait = byteArrayOf(1, 2, 3)
        val passport = PhysicalCardKind.PASSPORT
        val evidence = byteArrayOf(4, 5, 6)
        val initial = PortraitVaultCipher.seal(credentialId, prf, mapOf(myNumber to portrait))
        val records = PortraitVaultCipher.open(PortraitVaultCipher.parse(initial), prf)
        records[passport] = evidence
        val updated = PortraitVaultCipher.seal(credentialId, prf, records)
        val reopened = PortraitVaultCipher.open(PortraitVaultCipher.parse(updated), prf)
        assertArrayEquals(portrait, reopened[myNumber])
        assertArrayEquals(evidence, reopened.remove(passport))
        val removed = PortraitVaultCipher.seal(credentialId, prf, reopened)
        assertEquals(setOf(myNumber), PortraitVaultCipher.open(PortraitVaultCipher.parse(removed), prf).keys)
    }

    @Test
    fun sealsWithFreshSaltAndNonceAndRejectsAWrongPrf() {
        val photos = mapOf(licence to byteArrayOf(1, 2, 3))
        val first = PortraitVaultCipher.parse(PortraitVaultCipher.seal(credentialId, prf, photos))
        val next = PortraitVaultCipher.parse(PortraitVaultCipher.seal(credentialId, prf, photos))
        assertFalse(first.salt.contentEquals(next.salt))
        assertFalse(first.nonce.contentEquals(next.nonce))
        assertThrows(AEADBadTagException::class.java) { PortraitVaultCipher.open(first, ByteArray(32)) }
    }

    @Test
    fun authenticatesCredentialIdAndEncryptedImageBytes() {
        val original = PortraitVaultCipher.seal(credentialId, prf, mapOf(myNumber to byteArrayOf(1)))
        val editedId = original.copyOf().also { it[6] = 'X'.code.toByte() }
        val editedCiphertext = original.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        for (edited in listOf(editedId, editedCiphertext)) {
            assertThrows(AEADBadTagException::class.java) {
                PortraitVaultCipher.open(PortraitVaultCipher.parse(edited), prf)
            }
        }
    }

    @Test
    fun rejectsMissingPrfAndInvalidEnvelope() {
        assertThrows(IllegalArgumentException::class.java) {
            PortraitVaultCipher.seal(credentialId, ByteArray(0), mapOf(myNumber to byteArrayOf(1)))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortraitVaultCipher.parse(byteArrayOf(1, 2, 3))
        }
    }
}
