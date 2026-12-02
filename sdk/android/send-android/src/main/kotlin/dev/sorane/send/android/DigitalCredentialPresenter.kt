package dev.sorane.send.android

import android.content.Context
import androidx.credentials.CredentialManager
import androidx.credentials.DigitalCredential
import androidx.credentials.ExperimentalDigitalCredentialApi
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetDigitalCredentialOption
import dev.sorane.send.Oid4vpDcApiBridge
import dev.sorane.send.Oid4vpRequestPayload
import dev.sorane.send.Oid4vpResponsePayload
import dev.sorane.send.SendException

/**
 * Bridges Android's CredentialManager Digital Credentials API (OpenID4VP over W3C DC API)
 * with Sorane Send's [Oid4vpRequestPayload] and [Oid4vpResponsePayload].
 */
class DigitalCredentialPresenter(private val context: Context) {
    private val credentialManager: CredentialManager = CredentialManager.create(context)

    @OptIn(ExperimentalDigitalCredentialApi::class)
    suspend fun presentCredential(
        activityContext: Context,
        request: Oid4vpRequestPayload,
    ): Oid4vpResponsePayload {
        // Client-side fail-safe: reject unsigned or unauthorized Individual Number requests
        // before invoking the OS wallet UI.
        Oid4vpDcApiBridge.validateRequestPolicy(request)
        val requestJson = Oid4vpDcApiBridge.buildGetDigitalCredentialRequestJson(request)
        val option = GetDigitalCredentialOption(requestJson = requestJson)
        val getCredRequest = GetCredentialRequest(listOf(option))

        val response = credentialManager.getCredential(
            context = activityContext,
            request = getCredRequest,
        )
        val cred = response.credential
        if (cred !is DigitalCredential) {
            throw SendException("Unexpected credential type: ${cred.type}")
        }
        val (protocol, _) = Oid4vpDcApiBridge.parseCredentialJson(cred.credentialJson)
        return Oid4vpResponsePayload(
            protocol = protocol,
            credentialJson = cred.credentialJson,
        )
    }
}
