// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.android

import android.graphics.Bitmap
import java.nio.ByteBuffer
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction
import java.time.LocalDate
import java.time.format.DateTimeFormatter

enum class PhysicalCardKind {
    MY_NUMBER_CARD, DRIVING_LICENCE, PASSPORT;

    /** Check the access input before enabling NFC or sending a VERIFY command. */
    fun acceptsAccessCode(
        input: String?,
        includePortrait: Boolean = false,
        licencePin2: String? = null,
        includeIndividualNumber: Boolean = false,
        myNumberInputPin: String? = null,
    ): Boolean = acceptsAccessCode(input, includePortrait, licencePin2, includeIndividualNumber, myNumberInputPin, false)

    internal fun acceptsAccessCode(
        input: String?,
        includePortrait: Boolean,
        licencePin2: String?,
        includeIndividualNumber: Boolean,
        myNumberInputPin: String?,
        forPersonalWallet: Boolean,
    ): Boolean = when (this) {
        MY_NUMBER_CARD -> licencePin2 == null &&
            input.isDigits(if (includePortrait && !forPersonalWallet) 14 else 4) &&
            if (includePortrait && !forPersonalWallet && includeIndividualNumber) {
                myNumberInputPin.isDigits(4)
            } else {
                myNumberInputPin == null
            }
        DRIVING_LICENCE -> !forPersonalWallet && !includeIndividualNumber && myNumberInputPin == null &&
            (input == null || input.isDigits(4)) &&
            if (includePortrait && input != null) licencePin2.isDigits(4) else licencePin2 == null
        PASSPORT -> !forPersonalWallet && !includePortrait && !includeIndividualNumber && myNumberInputPin == null &&
            licencePin2 == null && input != null && parsePassportAccessKey(input) != null
    }
}

private fun String?.isDigits(length: Int): Boolean = this?.length == length && all { it in '0'..'9' }

/** Chip data for local display. This record carries no issuer or holder verification. */
class PhysicalCardData internal constructor(
    val kind: PhysicalCardKind,
    val name: String,
    val dateOfBirth: String,
    val address: String? = null,
    val sex: String? = null,
    val nationality: String? = null,
    val expiryDate: String? = null,
    /**
     * For My Number Card reads: true when the 4-digit input-support PIN (EF0011) is active,
     * false when it is disabled/blocked (e.g. face-auth My Number Card), or null if not probed/unknown.
     */
    val myNumberInputPinAvailable: Boolean? = null,
    /**
     * Optional 12-digit Individual Number (個人番号, EF0001), retained only on explicit opt-in.
     */
    val individualNumber: String? = null,
    internal val isPersonalWalletCopy: Boolean = false,
) {
    /** Locally decoded face image when a portrait was requested and present. */
    var portrait: Bitmap? = null
        internal set

    internal var passportEvidence: ByteArray? = null
    val hasPassportEvidence: Boolean get() = passportEvidence != null

    fun clearPassportEvidence() {
        passportEvidence?.fill(0)
        passportEvidence = null
    }
}

class PhysicalCardReadException internal constructor(
    val reason: Reason,
    val remainingAttempts: Int? = null,
    val failedPinNumber: Int? = null,
) : Exception(reason.name) {
    enum class Reason {
        INVALID_ACCESS_CODE, NFC_UNAVAILABLE, NFC_DISABLED, TIMED_OUT, WRONG_CARD,
        INCORRECT_PIN, PIN_BLOCKED, PIN_REQUIRED, CONNECTION_LOST,
        UNSUPPORTED_PASSPORT, PASSPORT_ACCESS_FAILED, INVALID_CARD_DATA,
    }
}

internal fun interface CardTransport {
    fun exchange(command: ByteArray): ByteArray
}

private const val OK = 0x9000
private const val END_OF_FILE = 0x6282
private const val MAX_CARD_FILE = 4096

internal fun apdu(vararg bytes: Int): ByteArray = ByteArray(bytes.size) { bytes[it].toByte() }
internal fun ByteArray.unsigned(index: Int): Int = this[index].toInt() and 0xff

internal fun ByteArray.statusWord(): Int {
    if (size < 2) invalidCardData()
    return (unsigned(size - 2) shl 8) or unsigned(size - 1)
}

internal fun invalidCardData(): Nothing =
    throw PhysicalCardReadException(PhysicalCardReadException.Reason.INVALID_CARD_DATA)

private fun CardTransport.selectFile(id: Int) {
    if (exchange(apdu(0, 0xa4, 2, 0x0c, 2, id shr 8, id)).statusWord() != OK) invalidCardData()
}

private fun CardTransport.selectApplication(aid: ByteArray) {
    // Select the full application name before submitting any PIN.
    val response = exchange(apdu(0, 0xa4, 4, 0x0c, aid.size) + aid)
    if (response.statusWord() != OK) {
        throw PhysicalCardReadException(PhysicalCardReadException.Reason.WRONG_CARD)
    }
}

private fun CardTransport.verifyPin(pin: String, reference: Int = 0x80, pinNumber: Int? = null) {
    val command = apdu(0, 0x20, 0, reference, pin.length) + ByteArray(pin.length)
    pin.forEachIndexed { index, digit -> command[5 + index] = digit.code.toByte() }
    val status = try {
        exchange(command).statusWord()
    } finally {
        command.fill(0)
    }
    when {
        status == OK -> Unit
        status == 0x6983 || status == 0x6984 || status == 0x63c0 ->
            throw PhysicalCardReadException(PhysicalCardReadException.Reason.PIN_BLOCKED, failedPinNumber = pinNumber)
        status and 0xfff0 == 0x63c0 ->
            throw PhysicalCardReadException(PhysicalCardReadException.Reason.INCORRECT_PIN, status and 0xf, pinNumber)
        status == 0x6300 ->
            throw PhysicalCardReadException(PhysicalCardReadException.Reason.INCORRECT_PIN, failedPinNumber = pinNumber)
        else -> invalidCardData()
    }
}

internal fun CardTransport.readBinary(shortFileId: Int? = null, maxLength: Int = MAX_CARD_FILE): ByteArray {
    val result = ByteArray(maxLength)
    var offset = 0
    try {
        while (true) {
            val high = if (offset == 0 && shortFileId != null) 0x80 or shortFileId else offset shr 8
            val command = apdu(0, 0xb0, high, offset and 0xff, 0)
            var response = exchange(command)
            var requested = 256
            try {
                if (response.statusWord() shr 8 == 0x6c) {
                    command[4] = response.last()
                    requested = response.unsigned(response.lastIndex).takeIf { it != 0 } ?: 256
                    response.fill(0)
                    response = exchange(command)
                }
                val status = response.statusWord()
                if (status == 0x6b00 && offset > 0 && response.size == 2) return result.copyOf(offset)
                if (status != OK && status != END_OF_FILE) invalidCardData()
                val length = response.size - 2
                if (length > requested || offset + length > result.size) invalidCardData()
                response.copyInto(result, offset, endIndex = length)
                offset += length
                if (status == END_OF_FILE || length < requested) return result.copyOf(offset)
            } finally {
                response.fill(0)
            }
        }
    } finally {
        result.fill(0)
    }
}

internal fun readJapaneseCard(kind: PhysicalCardKind, pin: String?, card: CardTransport): PhysicalCardData =
    readJapaneseCard(kind, pin, card, includePortrait = false, licencePin2 = null).attributes

internal class JapaneseCardRead(val attributes: PhysicalCardData, val portrait: ByteArray?)

internal fun readJapaneseCard(
    kind: PhysicalCardKind,
    pin: String?,
    card: CardTransport,
    includePortrait: Boolean,
    licencePin2: String?,
    includeIndividualNumber: Boolean = false,
    myNumberInputPin: String? = null,
    forPersonalWallet: Boolean = false,
): JapaneseCardRead {
    if (!kind.acceptsAccessCode(pin, includePortrait, licencePin2, includeIndividualNumber, myNumberInputPin, forPersonalWallet)) {
        throw PhysicalCardReadException(PhysicalCardReadException.Reason.INVALID_ACCESS_CODE)
    }
    var myNumberInputPinAvailable: Boolean? = null
    var individualNumber: String? = null
    val useCodeB = includePortrait && !forPersonalWallet
    val bytes = when (kind) {
        PhysicalCardKind.MY_NUMBER_CARD -> with(card) {
            selectApplication(apdu(0xd3, 0x92, 0x10, 0x00, 0x31, 0x00, 0x01, 0x01, 0x04, 0x08))
            if (useCodeB) {
                verifyPin(checkNotNull(pin), reference = 0x95)
            } else {
                selectFile(0x0011)
                verifyPin(checkNotNull(pin))
                myNumberInputPinAvailable = true
            }
            // EF0002 contains the basic 4 attributes.
            val basicAttributes = readBinary(shortFileId = 2)
            try {
                if (includeIndividualNumber || (forPersonalWallet && includePortrait)) {
                    if (useCodeB) {
                        selectFile(0x0011)
                        verifyPin(checkNotNull(myNumberInputPin))
                        myNumberInputPinAvailable = true
                    }
                    val numberFile = readBinary(shortFileId = 1, maxLength = 256)
                    try {
                        individualNumber = parseMyNumberIndividualNumber(numberFile)
                    } finally {
                        numberFile.fill(0)
                    }
                } else if (useCodeB) {
                    myNumberInputPinAvailable = probeMyNumberInputPinAvailability()
                }
                basicAttributes
            } catch (error: Exception) {
                basicAttributes.fill(0)
                throw error
            }
        }
        PhysicalCardKind.DRIVING_LICENCE -> with(card) {
            val df1 = licenceAid(1)
            selectApplication(df1)
            // The PIN file is below MF, while the printable details are below DF1.
            selectLicenceMasterFile()
            if (pin == null) {
                // MF/EF02 is publicly readable. Use DPIN only on a card explicitly issued without a PIN.
                selectFile(0x000a)
                if (!readBinary().contentEquals(apdu(0x05, 1, 0))) {
                    throw PhysicalCardReadException(PhysicalCardReadException.Reason.PIN_REQUIRED)
                }
            }
            selectFile(1)
            verifyPin(pin ?: "****", pinNumber = 1)
            selectApplication(df1)
            selectFile(1)
            readBinary()
        }
        PhysicalCardKind.PASSPORT -> error("Expected a Japanese IC card")
    }
    val attributes = try {
        when (kind) {
            PhysicalCardKind.MY_NUMBER_CARD -> parseMyNumberAttributes(
                bytes,
                myNumberInputPinAvailable = myNumberInputPinAvailable,
                individualNumber = if (includeIndividualNumber) individualNumber else null,
                isPersonalWalletCopy = forPersonalWallet,
            )
            else -> parseDrivingLicenceAttributes(bytes)
        }
    } finally {
        bytes.fill(0)
    }
    val portrait = if (!includePortrait) null else when (kind) {
        PhysicalCardKind.MY_NUMBER_CARD -> if (forPersonalWallet) {
            card.readMyNumberPortrait(checkNotNull(individualNumber), useCodeA = true)
        } else {
            card.readMyNumberPortrait(checkNotNull(pin))
        }
        PhysicalCardKind.DRIVING_LICENCE -> card.readLicencePortrait(licencePin2 ?: "****")
        PhysicalCardKind.PASSPORT -> error("Expected a Japanese IC card")
    }
    return JapaneseCardRead(attributes, portrait)
}

/**
 * Read-only ISO 7816-4 status check of EF0011 (4-digit input-support PIN) inside the already-selected
 * My Number Card input-support application. Sends an empty VERIFY (00 20 00 80) which never decrements
 * the retry counter. Returns false when the PIN is disabled/blocked (e.g., face-auth My Number Card),
 * true when active, or null if undetermined.
 */
private fun CardTransport.probeMyNumberInputPinAvailability(): Boolean? {
    val selectSw = try {
        exchange(apdu(0, 0xa4, 2, 0x0c, 2, 0x00, 0x11)).statusWord()
    } catch (error: PhysicalCardReadException) {
        if (error.reason == PhysicalCardReadException.Reason.INVALID_CARD_DATA) return null
        throw error
    }
    when (selectSw) {
        OK -> Unit
        0x6a82, 0x6983, 0x6984 -> return false
        else -> return null
    }
    val statusSw = try {
        exchange(apdu(0, 0x20, 0, 0x80)).statusWord()
    } catch (error: PhysicalCardReadException) {
        if (error.reason == PhysicalCardReadException.Reason.INVALID_CARD_DATA) return null
        throw error
    }
    return when {
        statusSw == 0x63c0 || statusSw == 0x6983 || statusSw == 0x6984 -> false
        statusSw == OK || (statusSw and 0xfff0 == 0x63c0 && statusSw and 0x0f > 0) -> true
        else -> null
    }
}

private fun licenceAid(file: Int): ByteArray =
    apdu(0xa0, 0, 0, 0x02, 0x31, file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)

private fun CardTransport.selectLicenceMasterFile() {
    if (exchange(apdu(0, 0xa4, 0, 0)).statusWord() != OK) invalidCardData()
}

private fun CardTransport.readMyNumberPortrait(code: String, useCodeA: Boolean = false): ByteArray? {
    // EF0013 is the Code A credential for the front and back. Request only the front.
    selectApplication(apdu(0xd3, 0x92, 0x10, 0, 0x31, 0, 1, 1, 4, 2))
    selectFile(if (useCodeA) 0x0013 else 0x0012)
    try {
        verifyPin(code)
    } catch (error: PhysicalCardReadException) {
        if (useCodeA && (error.reason == PhysicalCardReadException.Reason.INCORRECT_PIN ||
                error.reason == PhysicalCardReadException.Reason.PIN_BLOCKED)) {
            invalidCardData()
        }
        throw error
    }
    selectFile(2)
    return readBinary(maxLength = 16_384).extractPortrait(0xdf27, maxSize = 12_288)
}

private fun CardTransport.readLicencePortrait(pin2: String): ByteArray? {
    // As in the NPA sequence, PIN 1 has already been verified for DF1.
    selectLicenceMasterFile()
    selectFile(2)
    verifyPin(pin2, pinNumber = 2)
    selectApplication(licenceAid(2))
    selectFile(1)
    return readBinary().extractPortrait(0x5f40, maxSize = 2000)
}

private fun ByteArray.extractPortrait(photoTag: Int, maxSize: Int): ByteArray? {
    var start = 0
    var end = 0
    var found = false
    try {
        val fields = if (photoTag == 0xdf27) myNumberFileValue(0x20) else indices
        readTlv(this, fields.first, fields.last + 1, berTags = true) { tag, from, to ->
            if (tag == photoTag) {
                if (found || to - from > maxSize) invalidCardData()
                found = true
                start = from
                end = to
            }
        }
        return if (end > start) copyOfRange(start, end) else null
    } finally {
        fill(0)
    }
}

/** The driving licence format uses a fixed one-byte T field, including tag 0x1f. */
private fun readTlv(
    data: ByteArray, start: Int, end: Int, berTags: Boolean,
    depth: Int = 0, visit: (tag: Int, from: Int, to: Int) -> Unit,
) {
    if (depth > 4) invalidCardData()
    var position = start
    while (position < end) {
        val first = data.unsigned(position++)
        if (first == 0 || (first == 0xff && (!berTags || position == end || data.unsigned(position) == 0xff))) continue
        var tag = first
        if (berTags && first and 0x1f == 0x1f) {
            if (position >= end) invalidCardData()
            val second = data.unsigned(position++)
            if (second and 0x80 != 0) invalidCardData()
            tag = (first shl 8) or second
        }
        if (position >= end) invalidCardData()
        var length = data.unsigned(position++)
        if (length >= 0x80) {
            val count = length and 0x7f
            if (count !in 1..2 || position + count > end) invalidCardData()
            length = 0
            repeat(count) { length = (length shl 8) or data.unsigned(position++) }
        }
        if (length > end - position) invalidCardData()
        val next = position + length
        if (berTags && first and 0x20 != 0) readTlv(data, position, next, true, depth + 1, visit)
        else visit(tag, position, next)
        position = next
    }
}

private fun decode(data: ByteArray, from: Int, to: Int, charset: Charset): String =
    charset.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(data, from, to - from))
        .toString().trim()

// My Number files can contain FF/00 filler after their outer BER-TLV object.
private fun ByteArray.myNumberFileValue(tag: Int): IntRange {
    if (size < 2 || unsigned(0) != 0xff || unsigned(1) != tag) return indices
    if (size < 3) invalidCardData()

    var start = 3
    var length = unsigned(2)
    if (length >= 0x80) {
        val lengthBytes = length and 0x7f
        if (lengthBytes !in 1..2 || start + lengthBytes > size) invalidCardData()
        length = 0
        repeat(lengthBytes) { length = (length shl 8) or unsigned(start++) }
    }
    val end = start + length
    if (end > size || (end until size).any { unsigned(it) != 0 && unsigned(it) != 0xff }) {
        invalidCardData()
    }
    return start until end
}

internal fun parseMyNumberIndividualNumber(data: ByteArray): String {
    val value = data.myNumberFileValue(0x10)
    if (value.count() == 12 && value.all { data[it].toInt() in '0'.code..'9'.code }) {
        return String(data, value.first, 12, Charsets.US_ASCII)
    }
    var digits: String? = null
    fun accept(from: Int, to: Int) {
        if (to - from != 12) return
        if (digits != null || (from until to).any { data[it].toInt() !in '0'.code..'9'.code }) {
            invalidCardData()
        }
        digits = String(data, from, 12, Charsets.US_ASCII)
    }
    readTlv(data, value.first, value.last + 1, berTags = true) { tag, from, to ->
        when (tag) {
            0x10 -> if (to - from == 12) {
                accept(from, to)
            } else {
                readTlv(data, from, to, berTags = true, depth = 1) { innerTag, innerFrom, innerTo ->
                    if (innerTag == 0x01 || innerTag == 0xdf11) accept(innerFrom, innerTo)
                }
            }
            0x01, 0xdf11 -> accept(from, to)
        }
    }
    return digits ?: invalidCardData()
}

internal fun parseMyNumberAttributes(
    data: ByteArray,
    myNumberInputPinAvailable: Boolean? = null,
    individualNumber: String? = null,
    isPersonalWalletCopy: Boolean = false,
): PhysicalCardData {
    var name: String? = null
    var birth: String? = null
    var address: String? = null
    var sex: String? = null
    val fields = data.myNumberFileValue(0x20)
    readTlv(data, fields.first, fields.last + 1, berTags = true) { tag, from, to ->
        when (tag) {
            0xdf22 -> name = decode(data, from, to, Charsets.UTF_8)
            0xdf23 -> address = decode(data, from, to, Charsets.UTF_8).ifBlank { null }
            0xdf24 -> if (to - from >= 8) {
                birth = LocalDate.parse(decode(data, from, from + 8, Charsets.US_ASCII), DateTimeFormatter.BASIC_ISO_DATE).toString()
            }
            0xdf25 -> if (from < to) {
                sex = when (data.unsigned(from).toChar()) {
                    '1' -> "M"
                    '2' -> "F"
                    '3' -> "X"
                    else -> null
                }
            }
        }
    }
    return PhysicalCardData(
        PhysicalCardKind.MY_NUMBER_CARD,
        name?.takeIf { it.isNotBlank() } ?: invalidCardData(),
        birth ?: invalidCardData(),
        address = address,
        sex = sex,
        myNumberInputPinAvailable = myNumberInputPinAvailable,
        individualNumber = individualNumber,
        isPersonalWalletCopy = isPersonalWalletCopy,
    )
}

private fun licenceText(data: ByteArray, from: Int, to: Int): String {
    if ((to - from) % 2 != 0) invalidCardData()
    val euc = ByteArray(to - from)
    return try {
        var length = 0
        for (index in from until to step 2) {
            val row = data.unsigned(index)
            val cell = data.unsigned(index + 1)
            when {
                // External or missing glyphs have no character mapping in EF01.
                row == 0xff && (cell in 0xf1..0xf7 || cell == 0xfa) -> euc[length++] = '?'.code.toByte()
                row in 0x21..0x7e && cell in 0x21..0x7e -> {
                    // JIS X 0208 rows and cells occupy the same positions in EUC-JP with bit 8 set.
                    euc[length++] = (row or 0x80).toByte()
                    euc[length++] = (cell or 0x80).toByte()
                }
                else -> invalidCardData()
            }
        }
        String(euc, 0, length, Charset.forName("EUC-JP")).trim()
    } finally {
        euc.fill(0)
    }
}

private fun licenceDate(data: ByteArray, from: Int, to: Int): String? {
    if (to - from != 7) return null
    val raw = decode(data, from, to, Charsets.US_ASCII)
    if (raw.length != 7 || raw.any { it !in '0'..'9' } || raw.substring(1, 3) == "00") return null
    val yearBase = when (raw[0]) {
        '1' -> 1867
        '2' -> 1911
        '3' -> 1925
        '4' -> 1988
        '5' -> 2018
        else -> return null
    }
    return LocalDate.of(yearBase + raw.substring(1, 3).toInt(), raw.substring(3, 5).toInt(), raw.substring(5).toInt()).toString()
}

internal fun parseDrivingLicenceAttributes(data: ByteArray): PhysicalCardData {
    var name: String? = null
    var birth: String? = null
    var address: String? = null
    var expiry: String? = null
    readTlv(data, 0, data.size, berTags = false) { tag, from, to ->
        when (tag) {
            0x12 -> name = licenceText(data, from, to)
            0x16 -> birth = licenceDate(data, from, to)
            0x17 -> address = licenceText(data, from, to).ifBlank { null }
            0x1b -> expiry = licenceDate(data, from, to)
        }
    }
    return PhysicalCardData(
        PhysicalCardKind.DRIVING_LICENCE,
        name?.takeIf { it.isNotBlank() } ?: invalidCardData(),
        birth ?: invalidCardData(),
        address = address,
        expiryDate = expiry,
    )
}
