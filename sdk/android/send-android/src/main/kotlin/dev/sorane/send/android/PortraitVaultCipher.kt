// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.android

import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object PortraitVaultCipher {
    const val MAX_PHOTO_BYTES = 5 * 1024 * 1024
    const val MAX_PASSPORT_BYTES = 2 * 1024 * 1024
    const val MAX_METADATA_BYTES = 256 * 1024
    const val MAX_FILE_BYTES = 2 * MAX_PHOTO_BYTES + MAX_PASSPORT_BYTES + MAX_METADATA_BYTES + 4096
    private const val MAGIC_V1 = 0x53505631 // SPV1
    private const val MAGIC_V2 = 0x53505632 // SPV2
    private const val MAGIC_V3 = 0x53505633 // SPV3
    private val portraitKinds = listOf(PhysicalCardKind.MY_NUMBER_CARD, PhysicalCardKind.DRIVING_LICENCE)
    private const val SALT_BYTES = 32
    private const val NONCE_BYTES = 12
    private const val TAG_BYTES = 16
    private val random = SecureRandom()
    private val info = "sorane.send.android.portrait-vault.aes256.v1".encodeToByteArray()

    internal class Envelope(
        val magic: Int,
        val credentialId: String,
        val salt: ByteArray,
        val nonce: ByteArray,
        val headerSize: Int,
        val bytes: ByteArray,
    )

    internal class VaultPayload(
        val records: MutableMap<PhysicalCardKind, ByteArray>,
        var metadataJson: ByteArray? = null,
    ) {
        fun clear() {
            records.values.forEach { it.fill(0) }
            records.clear()
            metadataJson?.fill(0)
            metadataJson = null
        }
    }

    fun parse(bytes: ByteArray): Envelope {
        require(bytes.size in 1..MAX_FILE_BYTES)
        val buffer = ByteBuffer.wrap(bytes)
        require(buffer.remaining() >= 6)
        val magic = buffer.int
        require(magic == MAGIC_V1 || magic == MAGIC_V2 || magic == MAGIC_V3)
        val idSize = buffer.short.toInt()
        require(idSize in 1..1366 && buffer.remaining() >= idSize + SALT_BYTES + NONCE_BYTES + TAG_BYTES + 8)
        val id = ByteArray(idSize).also { buffer.get(it) }.decodeToString()
        require(validCredentialId(id))
        val salt = ByteArray(SALT_BYTES).also { buffer.get(it) }
        val nonce = ByteArray(NONCE_BYTES).also { buffer.get(it) }
        return Envelope(magic, id, salt, nonce, buffer.position(), bytes)
    }

    fun seal(credentialId: String, prf: ByteArray, photos: Map<PhysicalCardKind, ByteArray>): ByteArray =
        sealPayload(credentialId, prf, photos, metadataJson = null)

    fun sealPayload(
        credentialId: String,
        prf: ByteArray,
        photos: Map<PhysicalCardKind, ByteArray>,
        metadataJson: ByteArray?,
    ): ByteArray {
        require(validCredentialId(credentialId))
        require(photos.all { (kind, bytes) -> bytes.size in 1..recordLimit(kind) })
        require(metadataJson == null || metadataJson.size in 1..MAX_METADATA_BYTES)
        val magic = when {
            metadataJson != null -> MAGIC_V3
            photos.containsKey(PhysicalCardKind.PASSPORT) -> MAGIC_V2
            else -> MAGIC_V1
        }
        val kinds = recordKinds(magic)
        val extraSize = if (magic == MAGIC_V3) 4 + (metadataJson?.size ?: 0) else 0
        val plaintext = ByteBuffer.allocate(4 * kinds.size + photos.values.sumOf { it.size } + extraSize).apply {
            for (kind in kinds) {
                val record = photos[kind]
                putInt(record?.size ?: 0)
                record?.let { put(it) }
            }
            if (magic == MAGIC_V3) {
                putInt(metadataJson?.size ?: 0)
                metadataJson?.let { put(it) }
            }
        }.array()
        val id = credentialId.encodeToByteArray()
        val salt = ByteArray(SALT_BYTES).also { random.nextBytes(it) }
        val nonce = ByteArray(NONCE_BYTES).also { random.nextBytes(it) }
        val header = ByteBuffer.allocate(6 + id.size + salt.size + nonce.size)
            .putInt(magic).putShort(id.size.toShort()).put(id).put(salt).put(nonce).array()
        return try {
            val cipher = cipher(Cipher.ENCRYPT_MODE, prf, salt, nonce)
            cipher.updateAAD(header)
            header + cipher.doFinal(plaintext)
        } finally {
            plaintext.fill(0)
        }
    }

    fun open(envelope: Envelope, prf: ByteArray): MutableMap<PhysicalCardKind, ByteArray> {
        val payload = openPayload(envelope, prf)
        payload.metadataJson?.fill(0)
        return payload.records
    }

    fun openPayload(envelope: Envelope, prf: ByteArray): VaultPayload {
        val cipher = cipher(Cipher.DECRYPT_MODE, prf, envelope.salt, envelope.nonce)
        cipher.updateAAD(envelope.bytes, 0, envelope.headerSize)
        val plaintext = cipher.doFinal(envelope.bytes, envelope.headerSize, envelope.bytes.size - envelope.headerSize)
        val photos = mutableMapOf<PhysicalCardKind, ByteArray>()
        var metadataJson: ByteArray? = null
        try {
            val buffer = ByteBuffer.wrap(plaintext)
            for (kind in recordKinds(envelope.magic)) {
                require(buffer.remaining() >= 4)
                val size = buffer.int
                require(size in 0..recordLimit(kind) && size <= buffer.remaining())
                if (size != 0) photos[kind] = ByteArray(size).also { buffer.get(it) }
            }
            if (envelope.magic == MAGIC_V3) {
                require(buffer.remaining() >= 4)
                val metaSize = buffer.int
                require(metaSize in 0..MAX_METADATA_BYTES && metaSize <= buffer.remaining())
                if (metaSize != 0) metadataJson = ByteArray(metaSize).also { buffer.get(it) }
            }
            require(!buffer.hasRemaining())
            return VaultPayload(photos, metadataJson)
        } catch (error: Exception) {
            photos.values.forEach { it.fill(0) }
            metadataJson?.fill(0)
            throw error
        } finally {
            plaintext.fill(0)
        }
    }

    private fun recordKinds(magic: Int): List<PhysicalCardKind> =
        if (magic == MAGIC_V2 || magic == MAGIC_V3) portraitKinds + PhysicalCardKind.PASSPORT else portraitKinds

    private fun recordLimit(kind: PhysicalCardKind): Int =
        if (kind == PhysicalCardKind.PASSPORT) MAX_PASSPORT_BYTES else MAX_PHOTO_BYTES

    fun validCredentialId(id: String): Boolean =
        id.length in 1..1366 && id.all { it in '0'..'9' || it in 'A'..'Z' || it in 'a'..'z' || it == '-' || it == '_' }

    private fun cipher(mode: Int, prf: ByteArray, salt: ByteArray, nonce: ByteArray): Cipher {
        require(prf.size == 32)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val extract = mac.doFinal(prf)
        try {
            mac.init(SecretKeySpec(extract, "HmacSHA256"))
            mac.update(info)
            mac.update(1)
            val key = mac.doFinal()
            try {
                return Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
                }
            } finally {
                key.fill(0)
            }
        } finally {
            extract.fill(0)
        }
    }
}
