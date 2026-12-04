// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.android

import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialCancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import uniffi.send_crypto_ffi.inspectPassportEvidence
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** Local vault for two card photos and one passport record. */
class PasskeyPortraitStore(
    context: Context,
    private val rpId: String = DEFAULT_RP_ID,
) {
    private val appContext = context.applicationContext
    private val file = File(context.noBackupFilesDir, "physical-card-portraits.v1")

    init {
        require(rpId.isNotBlank()) { "Passkey RP ID must not be blank" }
    }

    class PrfUnavailableException : Exception()
    class PromptCancelledException : Exception()
    class ImportNotEligibleException(val decision: CardImportDecision) : Exception(decision.reason.name)

    fun checkImportEligibility(
        kind: PhysicalCardKind,
        cardData: PhysicalCardData? = null,
        userAttestedCardSubstituteUnavailable: Boolean = false,
    ): CardImportDecision = PhysicalCardImportPolicy.evaluate(
        kind = kind,
        deviceSupport = PhysicalCardImportPolicy.detectAndroidDeviceSupport(appContext),
        cardData = cardData,
        userAttestedUnavailable = userAttestedCardSubstituteUnavailable,
    )

    suspend fun save(
        activity: Activity,
        kind: PhysicalCardKind,
        portrait: Bitmap,
        cardData: PhysicalCardData? = null,
        userAttestedCardSubstituteUnavailable: Boolean = false,
    ) {
        require(kind != PhysicalCardKind.PASSPORT)
        val decision = checkImportEligibility(kind, cardData, userAttestedCardSubstituteUnavailable)
        if (!decision.allowed) {
            throw ImportNotEligibleException(decision)
        }
        accessVault(activity, create = true) { credential, prf, photos ->
            val encoded = PortraitBuffer()
            try {
                check(portrait.compress(Bitmap.CompressFormat.PNG, 100, encoded))
                photos.put(kind, encoded.toByteArray())?.fill(0)
                writeVault(PortraitVaultCipher.seal(credential, prf, photos))
            } finally {
                encoded.clear()
            }
        }
    }

    suspend fun savePassport(activity: Activity, passport: PhysicalCardData) {
        val evidence = checkNotNull(passport.passportEvidence).copyOf()
        try {
            accessVault(activity, create = true) { credential, prf, records ->
                // The operation's finally block clears every map entry.
                records.put(PhysicalCardKind.PASSPORT, evidence)?.fill(0)
                writeVault(PortraitVaultCipher.seal(credential, prf, records))
            }
        } finally {
            evidence.fill(0)
        }
    }

    class SavedCards(
        val portraits: Map<PhysicalCardKind, Bitmap>,
        val passport: PhysicalCardData?,
    )

    suspend fun load(activity: Activity): Map<PhysicalCardKind, Bitmap> =
        accessVault(activity, create = false) { _, _, records -> decodePhotos(records) }.orEmpty()

    suspend fun loadCards(activity: Activity): SavedCards =
        accessVault(activity, create = false) { _, _, records ->
            SavedCards(
                decodePhotos(records),
                records[PhysicalCardKind.PASSPORT]?.let { inspectPassportEvidence(it).toCardData() },
            )
        } ?: SavedCards(emptyMap(), null)

    private fun decodePhotos(records: Map<PhysicalCardKind, ByteArray>): Map<PhysicalCardKind, Bitmap> =
        records.filterKeys { it != PhysicalCardKind.PASSPORT }.mapValues { (_, encoded) ->
            val size = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(encoded, 0, encoded.size, size)
            check(size.outWidth in 1..1024 && size.outHeight in 1..1024)
            checkNotNull(BitmapFactory.decodeByteArray(encoded, 0, encoded.size))
        }

    suspend fun delete(activity: Activity, kind: PhysicalCardKind) {
        accessVault(activity, create = false) { credential, prf, photos ->
            photos.remove(kind)?.let { removed ->
                removed.fill(0)
                writeVault(PortraitVaultCipher.seal(credential, prf, photos))
            }
        }
    }

    private suspend fun <T> accessVault(
        activity: Activity,
        create: Boolean,
        operation: (String, ByteArray, MutableMap<PhysicalCardKind, ByteArray>) -> T,
    ): T? = mutex.withLock {
        val envelope = withContext(Dispatchers.IO) { readVault() }
        if (envelope == null && !create) return@withLock null
        val passkey = PortraitPasskey(activity, rpId)
        val (credential, prf) = try {
            val id = envelope?.credentialId ?: passkey.create()
            id to passkey.evaluate(id)
        } catch (_: CreateCredentialCancellationException) {
            throw PromptCancelledException()
        } catch (_: GetCredentialCancellationException) {
            throw PromptCancelledException()
        }
        try {
            withContext(Dispatchers.IO) {
                val photos = envelope?.let { PortraitVaultCipher.open(it, prf) } ?: mutableMapOf()
                try {
                    ensureActive()
                    operation(credential, prf, photos)
                } finally {
                    photos.values.forEach { it.fill(0) }
                }
            }
        } finally {
            prf.fill(0)
        }
    }

    private fun readVault(): PortraitVaultCipher.Envelope? {
        val input = try {
            file.inputStream()
        } catch (error: FileNotFoundException) {
            if (!Files.notExists(file.toPath())) throw error
            return null
        }
        return input.use {
            require(it.channel.size() in 1..PortraitVaultCipher.MAX_FILE_BYTES.toLong())
            PortraitVaultCipher.parse(it.readBytes())
        }
    }

    private fun writeVault(bytes: ByteArray) {
        val pending = File(file.parentFile, "${file.name}.pending")
        try {
            pending.outputStream().use { output ->
                output.write(bytes)
                output.fd.sync()
            }
            Files.move(pending.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } finally {
            pending.delete()
        }
    }

    private class PortraitBuffer : ByteArrayOutputStream() {
        fun clear() = buf.fill(0)
    }

    companion object {
        const val DEFAULT_RP_ID = "send.sorane.dev"
        private val mutex = Mutex()
    }
}

private class PortraitPasskey(
    private val activity: Activity,
    private val rpId: String,
) {
    private val manager = CredentialManager.create(activity)

    suspend fun create(): String {
        if (Build.VERSION.SDK_INT < 28) throw PasskeyPortraitStore.PrfUnavailableException()
        val challenge = randomId()
        val request = JSONObject()
            .put("challenge", challenge)
            .put("rp", JSONObject().put("id", rpId).put("name", "Sorane Send"))
            .put("user", JSONObject()
                .put("id", randomId()).put("name", "card-photos").put("displayName", "Sorane Send 顔写真"))
            .put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key").put("alg", -7)))
            .put("authenticatorSelection", JSONObject().put("residentKey", "required").put("userVerification", "required"))
            .put("attestation", "none")
            .put("extensions", JSONObject().put("prf", JSONObject()))
        val response = manager.createCredential(activity, CreatePublicKeyCredentialRequest(request.toString()))
        check(response is CreatePublicKeyCredentialResponse)
        val json = JSONObject(response.registrationResponseJson)
        verifyClientData(json, challenge, "webauthn.create")
        val id = json.getString("rawId")
        require(PortraitVaultCipher.validCredentialId(id))
        return id
    }

    suspend fun evaluate(credentialId: String): ByteArray {
        if (Build.VERSION.SDK_INT < 28) throw PasskeyPortraitStore.PrfUnavailableException()
        val challenge = randomId()
        val request = JSONObject()
            .put("challenge", challenge).put("rpId", rpId).put("userVerification", "required")
            .put("allowCredentials", JSONArray().put(JSONObject().put("type", "public-key").put("id", credentialId)))
            .put("extensions", JSONObject().put("prf", JSONObject()
                .put("eval", JSONObject().put("first", encode("sorane.send.android.portrait-vault.prf.v1".encodeToByteArray())))))
        val option = GetPublicKeyCredentialOption(request.toString())
        val credential = manager.getCredential(activity, GetCredentialRequest(listOf(option))).credential
        check(credential is PublicKeyCredential)
        val json = JSONObject(credential.authenticationResponseJson)
        require(json.getString("rawId") == credentialId)
        verifyClientData(json, challenge, "webauthn.get")
        val data = decode(json.getJSONObject("response").getString("authenticatorData"))
        val rpHash = sha256(rpId.encodeToByteArray())
        require(data.size >= 37 && MessageDigest.isEqual(rpHash, data.copyOfRange(0, 32)))
        // Require user presence and verification in this assertion.
        require(data[32].toInt() and 0x05 == 0x05)
        val first = json.optJSONObject("clientExtensionResults")
            ?.optJSONObject("prf")?.optJSONObject("results")?.optString("first")
        if (first.isNullOrEmpty()) throw PasskeyPortraitStore.PrfUnavailableException()
        return decode(first).also {
            if (it.size != 32) {
                it.fill(0)
                throw PasskeyPortraitStore.PrfUnavailableException()
            }
        }
    }

    @RequiresApi(28)
    private fun verifyClientData(json: JSONObject, challenge: String, type: String) {
        require(json.getString("type") == "public-key")
        val encoded = json.getJSONObject("response").getString("clientDataJSON")
        val client = JSONObject(decode(encoded).decodeToString())
        require(client.getString("type") == type && client.getString("challenge") == challenge)
        require(!client.optBoolean("crossOrigin"))
        val signing = activity.packageManager.getPackageInfo(
            activity.packageName, PackageManager.GET_SIGNING_CERTIFICATES,
        ).signingInfo
        val origin = client.getString("origin")
        require(signing?.apkContentsSigners?.any {
            origin == "android:apk-key-hash:" + encode(sha256(it.toByteArray()))
        } == true)
    }

    private companion object {
        val random = SecureRandom()
        fun randomId(): String = encode(ByteArray(32).also { random.nextBytes(it) })
        fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value)
        fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}
