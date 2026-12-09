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
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** Local vault for identity document cards (portraits, attributes, optional Individual Number, and passport evidence). */
class PasskeyPortraitStore(
    context: Context,
    private val rpId: String = DEFAULT_RP_ID,
) {
    private val appContext = context.applicationContext
    private val file = File(context.noBackupFilesDir, "physical-card-portraits.v1")
    private val indexPrefs = appContext.getSharedPreferences("sorane_wallet_card_index", Context.MODE_PRIVATE)

    init {
        require(rpId.isNotBlank()) { "Passkey RP ID must not be blank" }
    }

    class IncompleteMyNumberCardException : Exception()
    class PrfUnavailableException : Exception()
    class PromptCancelledException : Exception()
    class ImportNotEligibleException(val decision: CardImportDecision) : Exception(decision.reason.name)

    /** Non-PII summary used to render locked card silhouettes before Passkey authentication. */
    data class StoredCardSummary(
        val kind: PhysicalCardKind,
        val hasPortrait: Boolean,
        val hasIndividualNumber: Boolean,
        val hasPassportEvidence: Boolean,
    )

    /** Decrypted card details held in memory only while the user is viewing the unlocked wallet. */
    data class SavedCardProfile(
        val kind: PhysicalCardKind,
        val name: String? = null,
        val dateOfBirth: String? = null,
        val address: String? = null,
        val sex: String? = null,
        val nationality: String? = null,
        val expiryDate: String? = null,
        val individualNumber: String? = null,
        val portrait: Bitmap? = null,
        val hasPassportEvidence: Boolean = false,
    )

    fun hasVaultFile(): Boolean = file.exists()

    /** Returns non-PII card presence summaries for the locked Wallet view. */
    fun storedCardIndex(): List<StoredCardSummary> {
        if (!file.exists()) return emptyList()
        val raw = indexPrefs.getString(KEY_INDEX_JSON, null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    val kind = runCatching { PhysicalCardKind.valueOf(obj.getString("kind")) }.getOrNull()
                        ?: continue
                    add(
                        StoredCardSummary(
                            kind = kind,
                            hasPortrait = obj.optBoolean("hasPortrait", false),
                            hasIndividualNumber = obj.optBoolean("hasIndividualNumber", false),
                            hasPassportEvidence = obj.optBoolean("hasPassportEvidence", false),
                        ),
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun checkImportEligibility(
        kind: PhysicalCardKind,
        cardData: PhysicalCardData? = null,
        userAttestedCardSubstituteUnavailable: Boolean = false,
        forIndividualNumberSubmission: Boolean = false,
    ): CardImportDecision = PhysicalCardImportPolicy.evaluate(
        kind = kind,
        deviceSupport = PhysicalCardImportPolicy.detectAndroidDeviceSupport(appContext),
        cardData = cardData,
        userAttestedUnavailable = userAttestedCardSubstituteUnavailable,
        forIndividualNumberSubmission = forIndividualNumberSubmission,
    )

    suspend fun save(
        activity: Activity,
        kind: PhysicalCardKind,
        portrait: Bitmap,
        cardData: PhysicalCardData? = null,
        userAttestedCardSubstituteUnavailable: Boolean = false,
        forIndividualNumberSubmission: Boolean = false,
    ) {
        require(kind != PhysicalCardKind.PASSPORT)
        if (kind == PhysicalCardKind.MY_NUMBER_CARD) {
            if (cardData?.kind != kind || cardData.portrait !== portrait) throw IncompleteMyNumberCardException()
            saveCard(activity, cardData)
            return
        }
        val decision = checkImportEligibility(
            kind = kind,
            cardData = cardData,
            userAttestedCardSubstituteUnavailable = userAttestedCardSubstituteUnavailable,
            forIndividualNumberSubmission = forIndividualNumberSubmission,
        )
        if (!decision.allowed) {
            throw ImportNotEligibleException(decision)
        }
        accessVaultPayload(activity, create = true) { credential, prf, payload ->
            val encoded = PortraitBuffer()
            try {
                check(portrait.compress(Bitmap.CompressFormat.PNG, 100, encoded))
                payload.records.put(kind, encoded.toByteArray())?.fill(0)
                val metaMap = decodeMetadataMap(payload.metadataJson)
                if (cardData != null) {
                    metaMap[kind] = cardDataToJson(cardData)
                }
                val newMetaBytes = encodeMetadataMap(metaMap)
                try {
                    writeVault(PortraitVaultCipher.sealPayload(credential, prf, payload.records, newMetaBytes))
                    persistNonPiiIndex(payload.records, metaMap)
                } finally {
                    newMetaBytes?.fill(0)
                }
            } finally {
                encoded.clear()
            }
        }
    }

    /**
     * Saves a complete PIN-read My Number Card or a driving licence into the Passkey PRF vault.
     */
    @Suppress("UNUSED_PARAMETER")
    suspend fun saveCard(
        activity: Activity,
        cardData: PhysicalCardData,
        userAttestedCardSubstituteUnavailable: Boolean = false,
        forIndividualNumberSubmission: Boolean = false,
    ) {
        if (cardData.kind == PhysicalCardKind.PASSPORT) {
            savePassport(activity, cardData)
            return
        }
        val portrait = cardData.portrait
        if (cardData.kind == PhysicalCardKind.MY_NUMBER_CARD &&
            (!cardData.isPersonalWalletCopy || cardData.individualNumber == null || portrait == null)
        ) {
            throw IncompleteMyNumberCardException()
        }
        val metadata = cardDataToJson(cardData)
        accessVaultPayload(activity, create = true) { credential, prf, payload ->
            if (portrait != null) {
                val encoded = PortraitBuffer()
                try {
                    check(portrait.compress(Bitmap.CompressFormat.PNG, 100, encoded))
                    payload.records.put(cardData.kind, encoded.toByteArray())?.fill(0)
                } finally {
                    encoded.clear()
                }
            }
            val metaMap = decodeMetadataMap(payload.metadataJson)
            metaMap[cardData.kind] = metadata
            val newMetaBytes = encodeMetadataMap(metaMap)
            try {
                writeVault(PortraitVaultCipher.sealPayload(credential, prf, payload.records, newMetaBytes))
                persistNonPiiIndex(payload.records, metaMap)
            } finally {
                newMetaBytes?.fill(0)
            }
        }
    }

    suspend fun savePassport(activity: Activity, passport: PhysicalCardData) {
        val evidence = checkNotNull(passport.passportEvidence).copyOf()
        try {
            accessVaultPayload(activity, create = true) { credential, prf, payload ->
                // The operation's finally block clears every map entry.
                payload.records.put(PhysicalCardKind.PASSPORT, evidence)?.fill(0)
                val metaMap = decodeMetadataMap(payload.metadataJson)
                writeVault(PortraitVaultCipher.sealPayload(credential, prf, payload.records, payload.metadataJson))
                persistNonPiiIndex(payload.records, metaMap)
            }
        } finally {
            evidence.fill(0)
        }
    }

    class SavedCards internal constructor(
        val portraits: Map<PhysicalCardKind, Bitmap>,
        val passport: PhysicalCardData?,
        val profiles: Map<PhysicalCardKind, SavedCardProfile>,
        val hasUnreadablePassport: Boolean,
    ) {
        constructor(
            portraits: Map<PhysicalCardKind, Bitmap>,
            passport: PhysicalCardData?,
            profiles: Map<PhysicalCardKind, SavedCardProfile> = emptyMap(),
        ) : this(portraits, passport, profiles, false)
    }

    suspend fun load(activity: Activity): Map<PhysicalCardKind, Bitmap> =
        accessVaultPayload(activity, create = false) { _, _, payload -> decodePhotos(payload.records) }.orEmpty()

    suspend fun loadCards(activity: Activity): SavedCards =
        accessVaultPayload(activity, create = false) { _, _, payload ->
            val portraits = decodePhotos(payload.records)
            val passportEvidence = payload.records[PhysicalCardKind.PASSPORT]
            val passport = passportEvidence?.let { readSavedPassport(it) }
            val metaMap = decodeMetadataMap(payload.metadataJson)
            persistNonPiiIndex(payload.records, metaMap)
            val profiles = linkedMapOf<PhysicalCardKind, SavedCardProfile>()
            for (kind in listOf(PhysicalCardKind.MY_NUMBER_CARD, PhysicalCardKind.DRIVING_LICENCE)) {
                val meta = metaMap[kind]
                val photo = portraits[kind]
                if (meta != null || photo != null) {
                    profiles[kind] = SavedCardProfile(
                        kind = kind,
                        name = meta?.optString("name")?.takeIf { it.isNotBlank() },
                        dateOfBirth = meta?.optString("dateOfBirth")?.takeIf { it.isNotBlank() },
                        address = meta?.optString("address")?.takeIf { it.isNotBlank() },
                        sex = meta?.optString("sex")?.takeIf { it.isNotBlank() },
                        expiryDate = meta?.optString("expiryDate")?.takeIf { it.isNotBlank() },
                        individualNumber = meta?.optString("individualNumber")?.takeIf { it.isNotBlank() },
                        portrait = photo,
                    )
                }
            }
            if (passport != null) {
                profiles[PhysicalCardKind.PASSPORT] = SavedCardProfile(
                    kind = PhysicalCardKind.PASSPORT,
                    name = passport.name,
                    dateOfBirth = passport.dateOfBirth,
                    sex = passport.sex,
                    nationality = passport.nationality,
                    expiryDate = passport.expiryDate,
                    portrait = passport.portrait,
                    hasPassportEvidence = true,
                )
            }
            SavedCards(portraits, passport, profiles, passportEvidence != null && passport == null)
        } ?: SavedCards(emptyMap(), null, emptyMap())

    private fun decodePhotos(records: Map<PhysicalCardKind, ByteArray>): Map<PhysicalCardKind, Bitmap> =
        records.filterKeys { it != PhysicalCardKind.PASSPORT }.mapValues { (_, encoded) ->
            val size = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(encoded, 0, encoded.size, size)
            check(size.outWidth in 1..1024 && size.outHeight in 1..1024)
            checkNotNull(BitmapFactory.decodeByteArray(encoded, 0, encoded.size))
        }

    suspend fun delete(activity: Activity, kind: PhysicalCardKind) {
        accessVaultPayload(activity, create = false) { credential, prf, payload ->
            val removedBin = payload.records.remove(kind)
            removedBin?.fill(0)
            val metaMap = decodeMetadataMap(payload.metadataJson)
            val removedMeta = metaMap.remove(kind)
            if (removedBin != null || removedMeta != null) {
                val newMetaBytes = encodeMetadataMap(metaMap)
                try {
                    writeVault(PortraitVaultCipher.sealPayload(credential, prf, payload.records, newMetaBytes))
                    persistNonPiiIndex(payload.records, metaMap)
                } finally {
                    newMetaBytes?.fill(0)
                }
            }
        }
    }

    private fun cardDataToJson(cardData: PhysicalCardData): JSONObject = JSONObject().apply {
        put("name", cardData.name)
        put("dateOfBirth", cardData.dateOfBirth)
        cardData.address?.let { put("address", it) }
        cardData.sex?.let { put("sex", it) }
        cardData.nationality?.let { put("nationality", it) }
        cardData.expiryDate?.let { put("expiryDate", it) }
        cardData.individualNumber?.let { put("individualNumber", it) }
    }

    private fun decodeMetadataMap(raw: ByteArray?): MutableMap<PhysicalCardKind, JSONObject> {
        val result = mutableMapOf<PhysicalCardKind, JSONObject>()
        if (raw == null || raw.isEmpty()) return result
        val root = JSONObject(raw.decodeToString())
        for (kind in PhysicalCardKind.entries) {
            val obj = root.optJSONObject(kind.name)
            if (obj != null) result[kind] = obj
        }
        return result
    }

    private fun encodeMetadataMap(map: Map<PhysicalCardKind, JSONObject>): ByteArray? {
        if (map.isEmpty()) return null
        val root = JSONObject()
        map.forEach { (kind, obj) -> root.put(kind.name, obj) }
        return root.toString().encodeToByteArray()
    }

    private fun persistNonPiiIndex(
        records: Map<PhysicalCardKind, ByteArray>,
        metaMap: Map<PhysicalCardKind, JSONObject>,
    ) {
        val arr = JSONArray()
        for (kind in PhysicalCardKind.entries) {
            val hasRecord = records.containsKey(kind)
            val meta = metaMap[kind]
            if (!hasRecord && meta == null) continue
            arr.put(
                JSONObject()
                    .put("kind", kind.name)
                    .put("hasPortrait", kind != PhysicalCardKind.PASSPORT && hasRecord)
                    .put("hasIndividualNumber", !meta?.optString("individualNumber").isNullOrBlank())
                    .put("hasPassportEvidence", kind == PhysicalCardKind.PASSPORT && hasRecord),
            )
        }
        indexPrefs.edit().putString(KEY_INDEX_JSON, arr.toString()).apply()
    }

    private suspend fun <T> accessVaultPayload(
        activity: Activity,
        create: Boolean,
        operation: (String, ByteArray, PortraitVaultCipher.VaultPayload) -> T,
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
                val payload = envelope?.let { PortraitVaultCipher.openPayload(it, prf) }
                    ?: PortraitVaultCipher.VaultPayload(mutableMapOf(), null)
                try {
                    ensureActive()
                    operation(credential, prf, payload)
                } finally {
                    payload.clear()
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
        private const val KEY_INDEX_JSON = "stored_card_index_v1"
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
            .put("rp", JSONObject().put("id", rpId).put("name", "soraneSend"))
            .put("user", JSONObject()
                .put("id", randomId()).put("name", "card-photos").put("displayName", "soraneSend 顔写真"))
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
