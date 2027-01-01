// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.android

import uniffi.send_crypto_ffi.MikakiPassportLinkOnlyPayload
import uniffi.send_crypto_ffi.PassportDg1
import uniffi.send_crypto_ffi.PassportReadException
import uniffi.send_crypto_ffi.PassportTransport
import uniffi.send_crypto_ffi.extractMikakiPassportLinkOnlyFromCbor
import uniffi.send_crypto_ffi.inspectPassportEvidence
import uniffi.send_crypto_ffi.readPassportDg1
import uniffi.send_crypto_ffi.readPassportEvidence
import uniffi.send_crypto_ffi.readPassportMikakiLinkOnly

private val mrzWeights = intArrayOf(7, 3, 1)

private fun mrzCheckDigit(value: String): Char {
    val sum = value.withIndex().sumOf { (index, character) ->
        val digit = when (character) {
            in '0'..'9' -> character - '0'
            in 'A'..'Z' -> character - 'A' + 10
            else -> 0
        }
        digit * mrzWeights[index % mrzWeights.size]
    }
    return '0' + sum % 10
}

internal fun parsePassportAccessKey(input: String): String? {
    val line = input.trim()
    if (line.length != 44 || line.any { it !in 'A'..'Z' && it !in '0'..'9' && it != '<' }) return null
    val number = line.substring(0, 9)
    val birth = line.substring(13, 19)
    val expiry = line.substring(21, 27)
    fun validDate(date: String): Boolean {
        if (date.any { it !in '0'..'9' }) return false
        val month = date.substring(2, 4).toInt()
        val day = date.substring(4, 6).toInt()
        return month in 1..12 && day in 1..31
    }
    if (number.all { it == '<' } || !validDate(birth) || !validDate(expiry)) return null
    if (mrzCheckDigit(number) != line[9] ||
        mrzCheckDigit(birth) != line[19] ||
        mrzCheckDigit(expiry) != line[27] ||
        mrzCheckDigit(line.substring(0, 10) + line.substring(13, 20) + line.substring(21, 43)) != line[43]
    ) return null
    return line
}

internal fun readPassport(
    mrzLine2: String,
    card: CardTransport,
    maxTransceiveLength: Int,
    collectEvidence: Boolean,
): PhysicalCardData {
    var transportError: PhysicalCardReadException? = null
    val transport = object : PassportTransport {
        override fun transceive(command: ByteArray): ByteArray? {
            return try {
                card.exchange(command)
            } catch (error: PhysicalCardReadException) {
                transportError = error
                null
            } finally {
                command.fill(0)
            }
        }
    }

    val (dg1, evidence) = try {
        if (collectEvidence) {
            val read = readPassportEvidence(mrzLine2, transport, maxTransceiveLength.toUInt())
            read.attributes to read.cbor
        } else {
            readPassportDg1(mrzLine2, transport, maxTransceiveLength.toUInt()) to null
        }
    } catch (error: PassportReadException) {
        transportError?.let { throw it }
        val reason = when (error) {
            is PassportReadException.AccessFailed -> PhysicalCardReadException.Reason.PASSPORT_ACCESS_FAILED
            is PassportReadException.InvalidData -> PhysicalCardReadException.Reason.INVALID_CARD_DATA
            is PassportReadException.UnsupportedPace -> PhysicalCardReadException.Reason.UNSUPPORTED_PASSPORT
        }
        throw PhysicalCardReadException(reason)
    }
    return dg1.toCardData().also { it.passportEvidence = evidence }
}

internal fun PassportDg1.toCardData(): PhysicalCardData = PhysicalCardData(
    PhysicalCardKind.PASSPORT,
    name,
    birthDate,
    sex = sex,
    nationality = nationality,
    expiryDate = expiryDate,
)

internal fun readSavedPassport(
    evidence: ByteArray,
    inspect: (ByteArray) -> PassportDg1 = ::inspectPassportEvidence,
): PhysicalCardData? = try {
    inspect(evidence).toCardData()
} catch (_: PassportReadException.InvalidData) {
    null
}

/**
 * Reads only `EF.DG1`, `EF.SOD`, and optional `EF.DG11` for Mikaki's `link_only` intake contract.
 * Never selects or reads `EF.DG2` portraits.
 */
internal fun readPassportForMikakiLinkOnly(
    mrzLine2: String,
    card: CardTransport,
    maxTransceiveLength: Int,
): MikakiPassportLinkOnlyPayload {
    var transportError: PhysicalCardReadException? = null
    val transport = object : PassportTransport {
        override fun transceive(command: ByteArray): ByteArray? {
            return try {
                card.exchange(command)
            } catch (error: PhysicalCardReadException) {
                transportError = error
                null
            } finally {
                command.fill(0)
            }
        }
    }
    return try {
        readPassportMikakiLinkOnly(mrzLine2, transport, maxTransceiveLength.toUInt())
    } catch (error: PassportReadException) {
        transportError?.let { throw it }
        val reason = when (error) {
            is PassportReadException.AccessFailed -> PhysicalCardReadException.Reason.PASSPORT_ACCESS_FAILED
            is PassportReadException.InvalidData -> PhysicalCardReadException.Reason.INVALID_CARD_DATA
            is PassportReadException.UnsupportedPace -> PhysicalCardReadException.Reason.UNSUPPORTED_PASSPORT
        }
        throw PhysicalCardReadException(reason)
    }
}

/**
 * Extracts `EF.DG1`, `EF.SOD`, and optional `EF.DG11` from a local CBOR passport copy,
 * strictly stripping `EF.DG2` portraits and all other data groups.
 */
fun extractMikakiPassportLinkOnly(
    evidence: ByteArray,
    extract: (ByteArray) -> MikakiPassportLinkOnlyPayload = ::extractMikakiPassportLinkOnlyFromCbor,
): MikakiPassportLinkOnlyPayload? = try {
    extract(evidence)
} catch (_: PassportReadException.InvalidData) {
    null
}
