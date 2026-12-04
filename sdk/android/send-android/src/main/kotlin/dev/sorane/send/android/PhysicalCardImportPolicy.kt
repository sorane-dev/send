// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.android

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.time.LocalDate
import java.time.format.DateTimeParseException

/**
 * Baseline device capability estimate for Japan's My Number Card attribute credential
 * ("カード代替電磁的記録" in Google Wallet / Android My Number Card).
 */
enum class CardSubstituteDeviceSupport {
    /**
     * The device lacks baseline OS/hardware requirements (Android 12+ and StrongBox),
     * meaning it is either unsupported or limited to the certificate-only mode ("機能限定版").
     */
    UNSUPPORTED,

    /**
     * The device meets baseline OS/hardware prerequisites, though model certification or
     * card-level restrictions may still prevent using カード代替電磁的記録.
     */
    MAY_BE_SUPPORTED,
}

enum class CardImportEligibilityReason {
    /** Driving licences and passports are open for local import to everyone. */
    ALWAYS_ALLOWED_DOCUMENT,

    /** Device does not support カード代替電磁的記録 (e.g., Android < 12 or no StrongBox / 機能限定版). */
    DEVICE_UNSUPPORTED,

    /** Card holder is under 15 years old (signing certificate is not issued). */
    CARD_HOLDER_UNDER_15,

    /** My Number Card 4-digit input-support PIN is disabled or locked (e.g., face-auth card). */
    FACE_AUTH_OR_PIN_DISABLED_CARD,

    /** User explicitly attested that カード代替電磁的記録 is unavailable on their device or card. */
    USER_ATTESTED_UNAVAILABLE,

    /**
     * User explicitly opted in to store the 12-digit Individual Number (個人番号) locally for
     * statutory submission scenarios not covered by カード代替電磁的記録.
     */
    INDIVIDUAL_NUMBER_SUBMISSION_OPT_IN,

    /** Device may support カード代替電磁的記録 and neither automatic exemption nor attestation applies. */
    REQUIRES_ATTESTATION,
}

data class CardImportDecision(
    val allowed: Boolean,
    val reason: CardImportEligibilityReason,
    val requiresUserAttestation: Boolean,
)

/**
 * Hybrid local-import eligibility policy:
 * - Driving licence and electronic passport: unrestricted for all users.
 * - My Number Card: automatically allowed when the device or card clearly cannot use
 *   カード代替電磁的記録 (e.g., Android 機能限定版 / non-StrongBox device, under-15 card,
 *   or face-auth / PIN-disabled card), or when explicitly storing the 12-digit Individual Number
 *   for statutory submission workflows; otherwise requires explicit user attestation.
 */
object PhysicalCardImportPolicy {
    private const val MIN_CARD_SUBSTITUTE_SDK_INT = Build.VERSION_CODES.S // Android 12 (API 31)
    private const val MIN_SIGNING_CERT_AGE_YEARS = 15L

    fun detectAndroidDeviceSupport(context: Context): CardSubstituteDeviceSupport =
        evaluateAndroidDeviceSupport(
            sdkInt = Build.VERSION.SDK_INT,
            hasStrongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE),
        )

    fun evaluateAndroidDeviceSupport(
        sdkInt: Int,
        hasStrongBox: Boolean,
    ): CardSubstituteDeviceSupport =
        if (sdkInt < MIN_CARD_SUBSTITUTE_SDK_INT || !hasStrongBox) {
            CardSubstituteDeviceSupport.UNSUPPORTED
        } else {
            CardSubstituteDeviceSupport.MAY_BE_SUPPORTED
        }

    fun isUnder15(dateOfBirthIso: String, today: LocalDate = LocalDate.now()): Boolean {
        val birthDate = try {
            LocalDate.parse(dateOfBirthIso)
        } catch (_: DateTimeParseException) {
            return false
        }
        return today.isBefore(birthDate.plusYears(MIN_SIGNING_CERT_AGE_YEARS))
    }

    fun evaluate(
        kind: PhysicalCardKind,
        deviceSupport: CardSubstituteDeviceSupport,
        cardData: PhysicalCardData? = null,
        userAttestedUnavailable: Boolean = false,
        today: LocalDate = LocalDate.now(),
        forIndividualNumberSubmission: Boolean = false,
    ): CardImportDecision {
        if (kind != PhysicalCardKind.MY_NUMBER_CARD) {
            return CardImportDecision(
                allowed = true,
                reason = CardImportEligibilityReason.ALWAYS_ALLOWED_DOCUMENT,
                requiresUserAttestation = false,
            )
        }
        if (deviceSupport == CardSubstituteDeviceSupport.UNSUPPORTED) {
            return CardImportDecision(
                allowed = true,
                reason = CardImportEligibilityReason.DEVICE_UNSUPPORTED,
                requiresUserAttestation = false,
            )
        }
        if (cardData != null && cardData.kind == PhysicalCardKind.MY_NUMBER_CARD) {
            if (isUnder15(cardData.dateOfBirth, today)) {
                return CardImportDecision(
                    allowed = true,
                    reason = CardImportEligibilityReason.CARD_HOLDER_UNDER_15,
                    requiresUserAttestation = false,
                )
            }
            if (cardData.myNumberInputPinAvailable == false) {
                return CardImportDecision(
                    allowed = true,
                    reason = CardImportEligibilityReason.FACE_AUTH_OR_PIN_DISABLED_CARD,
                    requiresUserAttestation = false,
                )
            }
        }
        if (forIndividualNumberSubmission && !cardData?.individualNumber.isNullOrBlank()) {
            return CardImportDecision(
                allowed = true,
                reason = CardImportEligibilityReason.INDIVIDUAL_NUMBER_SUBMISSION_OPT_IN,
                requiresUserAttestation = false,
            )
        }
        if (userAttestedUnavailable) {
            return CardImportDecision(
                allowed = true,
                reason = CardImportEligibilityReason.USER_ATTESTED_UNAVAILABLE,
                requiresUserAttestation = false,
            )
        }
        return CardImportDecision(
            allowed = false,
            reason = CardImportEligibilityReason.REQUIRES_ATTESTATION,
            requiresUserAttestation = true,
        )
    }
}
