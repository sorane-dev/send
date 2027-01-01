// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.android

import android.app.Activity
import android.graphics.Bitmap
import android.nfc.NfcAdapter
import android.nfc.tech.IsoDep
import android.os.Bundle
import com.gemalto.jp2.JP2Decoder
import dev.sorane.send.android.PhysicalCardReadException.Reason
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.send_crypto_ffi.MikakiPassportLinkOnlyPayload
import java.io.IOException
import kotlin.coroutines.resumeWithException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** One foreground NFC read session. Callers cancel the coroutine when leaving the foreground. */
class PhysicalCardReader(private val activity: Activity) {
    private val adapter = NfcAdapter.getDefaultAdapter(activity)
    private var reading = false

    val availability: Reason?
        get() = when {
            adapter == null -> Reason.NFC_UNAVAILABLE
            !adapter.isEnabled -> Reason.NFC_DISABLED
            else -> null
        }

    suspend fun read(
        kind: PhysicalCardKind,
        accessCode: String?,
        includePortrait: Boolean = false,
        licencePin2: String? = null,
        includeIndividualNumber: Boolean = false,
        myNumberInputPin: String? = null,
    ): PhysicalCardData = read(
        kind = kind,
        accessCode = accessCode,
        includePortrait = includePortrait,
        licencePin2 = licencePin2,
        includeIndividualNumber = includeIndividualNumber,
        myNumberInputPin = myNumberInputPin,
        forPersonalWallet = false,
        collectPassportEvidence = false,
    )

    /** Reads a personal wallet copy using the four-digit input-support PIN. */
    suspend fun readMyNumberForWallet(inputPin: String): PhysicalCardData = read(
        kind = PhysicalCardKind.MY_NUMBER_CARD,
        accessCode = inputPin,
        includePortrait = true,
        licencePin2 = null,
        includeIndividualNumber = true,
        myNumberInputPin = null,
        forPersonalWallet = true,
        collectPassportEvidence = false,
    )

    suspend fun readPassportForStorage(mrzLine: String): PhysicalCardData =
        read(PhysicalCardKind.PASSPORT, mrzLine, false, null, false, null, false, true)

    /**
     * Reads only `EF.DG1`, `EF.SOD`, and optional `EF.DG11` for Mikaki's `link_only` intake contract.
     * Never selects or reads `EF.DG2` portraits.
     */
    suspend fun readPassportForMikakiLinkOnly(mrzLine: String): MikakiPassportLinkOnlyPayload =
        withContext(Dispatchers.Main.immediate) {
            if (!PhysicalCardKind.PASSPORT.acceptsAccessCode(mrzLine)) {
                throw PhysicalCardReadException(Reason.INVALID_ACCESS_CODE)
            }
            val parsedMrz = parsePassportAccessKey(mrzLine)
                ?: throw PhysicalCardReadException(Reason.INVALID_ACCESS_CODE)
            availability?.let { throw PhysicalCardReadException(it) }
            check(!reading) { "A card read session is already active" }
            reading = true
            try {
                withTimeoutOrNull(45_000) {
                    readMikakiPassportOnce(checkNotNull(adapter), parsedMrz)
                }
                    ?: throw PhysicalCardReadException(Reason.TIMED_OUT)
            } finally {
                reading = false
            }
        }

    private suspend fun read(
        kind: PhysicalCardKind,
        accessCode: String?,
        includePortrait: Boolean,
        licencePin2: String?,
        includeIndividualNumber: Boolean,
        myNumberInputPin: String?,
        forPersonalWallet: Boolean,
        collectPassportEvidence: Boolean,
    ): PhysicalCardData =
        withContext(Dispatchers.Main.immediate) {
            if (!kind.acceptsAccessCode(accessCode, includePortrait, licencePin2, includeIndividualNumber, myNumberInputPin, forPersonalWallet)) {
                throw PhysicalCardReadException(Reason.INVALID_ACCESS_CODE)
            }
            availability?.let { throw PhysicalCardReadException(it) }
            check(!reading) { "A card read session is already active" }
            reading = true
            try {
                withTimeoutOrNull(45_000) {
                    readOnce(
                        checkNotNull(adapter),
                        kind,
                        accessCode,
                        includePortrait,
                        licencePin2,
                        includeIndividualNumber,
                        myNumberInputPin,
                        forPersonalWallet,
                        collectPassportEvidence,
                    )
                }
                    ?: throw PhysicalCardReadException(Reason.TIMED_OUT)
            } finally {
                reading = false
            }
        }

    private suspend fun readOnce(
        nfc: NfcAdapter,
        kind: PhysicalCardKind,
        accessCode: String?,
        includePortrait: Boolean,
        licencePin2: String?,
        includeIndividualNumber: Boolean,
        myNumberInputPin: String?,
        forPersonalWallet: Boolean,
        collectPassportEvidence: Boolean,
    ): PhysicalCardData {
        val claimed = AtomicBoolean()
        val stopped = AtomicBoolean()
        val resumed = AtomicBoolean()
        val active = AtomicReference<IsoDep?>()
        val passportMrzLine = if (kind == PhysicalCardKind.PASSPORT) parsePassportAccessKey(checkNotNull(accessCode)) else null
        try {
            return suspendCancellableCoroutine { continuation ->
                continuation.invokeOnCancellation { stopped.set(true) }
                val callback = NfcAdapter.ReaderCallback { tag ->
                    val iso = IsoDep.get(tag) ?: return@ReaderCallback
                    if (!claimed.compareAndSet(false, true)) return@ReaderCallback
                    active.set(iso)
                    val outcome = runCatching {
                        if (stopped.get()) throw PhysicalCardReadException(Reason.CONNECTION_LOST)
                        iso.connect()
                        iso.timeout = 5_000
                        val transport = CardTransport { command ->
                            if (stopped.get()) throw PhysicalCardReadException(Reason.CONNECTION_LOST)
                            try {
                                iso.transceive(command)
                            } catch (_: IOException) {
                                throw PhysicalCardReadException(Reason.CONNECTION_LOST)
                            }
                        }
                        if (passportMrzLine != null) {
                            readPassport(passportMrzLine, transport, iso.maxTransceiveLength, collectPassportEvidence)
                        } else {
                            val data = readJapaneseCard(
                                kind = kind,
                                pin = accessCode,
                                card = transport,
                                includePortrait = includePortrait,
                                licencePin2 = licencePin2,
                                includeIndividualNumber = includeIndividualNumber,
                                myNumberInputPin = myNumberInputPin,
                                forPersonalWallet = forPersonalWallet,
                            )
                            active.getAndSet(null)?.let { runCatching { it.close() } }
                            data.portrait?.let { bytes ->
                                try {
                                    if (!stopped.get()) data.attributes.portrait = decodeCardPortrait(bytes)
                                } finally {
                                    bytes.fill(0)
                                }
                            }
                            if (forPersonalWallet && data.attributes.portrait == null) invalidCardData()
                            data.attributes
                        }
                    }.recoverCatching { error ->
                        throw when (error) {
                            is PhysicalCardReadException -> error
                            is IOException -> PhysicalCardReadException(Reason.CONNECTION_LOST)
                            is Exception -> PhysicalCardReadException(Reason.INVALID_CARD_DATA)
                            else -> error
                        }
                    }
                    active.getAndSet(null)?.let { runCatching { it.close() } }
                    outcome.fold(
                        onSuccess = { data ->
                            if (resumed.compareAndSet(false, true)) {
                                continuation.resume(data) { _, discarded, _ -> discarded.clearPassportEvidence() }
                            } else {
                                data.clearPassportEvidence()
                            }
                        },
                        onFailure = { err ->
                            if (resumed.compareAndSet(false, true)) {
                                continuation.resumeWithException(err)
                            }
                        },
                    )
                }
                try {
                    nfc.enableReaderMode(
                        activity, callback,
                        NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
                        Bundle().apply { putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, 250) },
                    )
                } catch (_: IllegalStateException) {
                    if (resumed.compareAndSet(false, true)) {
                        continuation.resumeWith(Result.failure(PhysicalCardReadException(availability ?: Reason.NFC_UNAVAILABLE)))
                    }
                }
            }
        } finally {
            stopped.set(true)
            runCatching { nfc.disableReaderMode(activity) }
            withContext(NonCancellable + Dispatchers.IO) {
                active.getAndSet(null)?.let { runCatching { it.close() } }
            }
        }
    }

    private suspend fun readMikakiPassportOnce(
        nfc: NfcAdapter,
        passportMrzLine: String,
    ): MikakiPassportLinkOnlyPayload {
        val claimed = AtomicBoolean()
        val stopped = AtomicBoolean()
        val resumed = AtomicBoolean()
        val active = AtomicReference<IsoDep?>()
        try {
            return suspendCancellableCoroutine { continuation ->
                continuation.invokeOnCancellation { stopped.set(true) }
                val callback = NfcAdapter.ReaderCallback { tag ->
                    val iso = IsoDep.get(tag) ?: return@ReaderCallback
                    if (!claimed.compareAndSet(false, true)) return@ReaderCallback
                    active.set(iso)
                    val outcome = runCatching {
                        if (stopped.get()) throw PhysicalCardReadException(Reason.CONNECTION_LOST)
                        iso.connect()
                        iso.timeout = 5_000
                        val transport = CardTransport { command ->
                            if (stopped.get()) throw PhysicalCardReadException(Reason.CONNECTION_LOST)
                            try {
                                iso.transceive(command)
                            } catch (_: IOException) {
                                throw PhysicalCardReadException(Reason.CONNECTION_LOST)
                            }
                        }
                        dev.sorane.send.android.readPassportForMikakiLinkOnly(
                            passportMrzLine,
                            transport,
                            iso.maxTransceiveLength,
                        )
                    }.recoverCatching { error ->
                        throw when (error) {
                            is PhysicalCardReadException -> error
                            is IOException -> PhysicalCardReadException(Reason.CONNECTION_LOST)
                            is Exception -> PhysicalCardReadException(Reason.INVALID_CARD_DATA)
                            else -> error
                        }
                    }
                    active.getAndSet(null)?.let { runCatching { it.close() } }
                    outcome.fold(
                        onSuccess = { payload ->
                            if (resumed.compareAndSet(false, true)) {
                                continuation.resume(payload) { _, _, _ -> }
                            }
                        },
                        onFailure = { err ->
                            if (resumed.compareAndSet(false, true)) {
                                continuation.resumeWithException(err)
                            }
                        },
                    )
                }
                try {
                    nfc.enableReaderMode(
                        activity, callback,
                        NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
                        Bundle().apply { putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, 250) },
                    )
                } catch (_: IllegalStateException) {
                    if (resumed.compareAndSet(false, true)) {
                        continuation.resumeWith(Result.failure(PhysicalCardReadException(availability ?: Reason.NFC_UNAVAILABLE)))
                    }
                }
            }
        } finally {
            stopped.set(true)
            runCatching { nfc.disableReaderMode(activity) }
            withContext(NonCancellable + Dispatchers.IO) {
                active.getAndSet(null)?.let { runCatching { it.close() } }
            }
        }
    }
}

internal fun decodeCardPortrait(bytes: ByteArray): Bitmap? {
    if (!JP2Decoder.isJPEG2000(bytes)) return null
    val decoder = JP2Decoder(bytes)
    val header = decoder.readHeader() ?: return null
    if (header.width !in 1..1024 || header.height !in 1..1024) return null
    return decoder.decode()
}
