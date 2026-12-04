package dev.sorane.send.android

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import dev.sorane.send.SendIdentity
import dev.sorane.send.TofuVault

/**
 * Android Keystore-backed encrypted storage for [SendIdentity] and [TofuVault].
 */
class AndroidSendStorage(context: Context, prefsName: String = "sorane_send_vault") {
    private val masterKey: MasterKey = MasterKey.Builder(context.applicationContext)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val prefs: SharedPreferences = EncryptedSharedPreferences.create(
        context.applicationContext,
        prefsName,
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )

    fun loadOrCreateIdentity(): SendIdentity {
        val existing = prefs.getString(KEY_IDENTITY, null)
        if (existing != null) {
            return SendIdentity.fromJson(existing)
        }
        val created = SendIdentity.generate()
        saveIdentity(created)
        return created
    }

    fun saveIdentity(identity: SendIdentity) {
        prefs.edit().putString(KEY_IDENTITY, identity.exportJson()).apply()
    }

    fun loadTofuVault(): TofuVault {
        val raw = prefs.getString(KEY_TOFU_VAULT, null) ?: return TofuVault()
        return TofuVault.fromJson(raw)
    }

    fun saveTofuVault(vault: TofuVault) {
        prefs.edit().putString(KEY_TOFU_VAULT, vault.toJson()).apply()
    }

    fun loadEncryptedString(key: String): String? = prefs.getString(key, null)

    fun saveEncryptedString(key: String, value: String) {
        prefs.edit().putString(key, value).apply()
    }

    fun loadOid4vpSessionsJson(): String? = prefs.getString(KEY_OID4VP_SESSIONS, null)

    fun saveOid4vpSessionsJson(json: String) {
        prefs.edit().putString(KEY_OID4VP_SESSIONS, json).apply()
    }

    companion object {
        private const val KEY_IDENTITY = "identity_bundle_json"
        private const val KEY_TOFU_VAULT = "tofu_vault_json"
        private const val KEY_OID4VP_SESSIONS = "oid4vp_sessions_json"
    }
}
