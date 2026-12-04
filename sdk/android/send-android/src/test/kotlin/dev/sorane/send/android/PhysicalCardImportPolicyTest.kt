// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

class PhysicalCardImportPolicyTest {
    private val today = LocalDate.of(2026, 12, 3)

    private fun myNumberCard(
        dob: String = "1990-05-01",
        inputPinAvailable: Boolean? = true,
    ): PhysicalCardData = PhysicalCardData(
        kind = PhysicalCardKind.MY_NUMBER_CARD,
        name = "山田 太郎",
        dateOfBirth = dob,
        myNumberInputPinAvailable = inputPinAvailable,
    )

    @Test
    fun drivingLicenceAndPassportAreAlwaysAllowed() {
        for (kind in listOf(PhysicalCardKind.DRIVING_LICENCE, PhysicalCardKind.PASSPORT)) {
            for (support in CardSubstituteDeviceSupport.entries) {
                val decision = PhysicalCardImportPolicy.evaluate(
                    kind = kind,
                    deviceSupport = support,
                    cardData = null,
                    userAttestedUnavailable = false,
                    today = today,
                )
                assertTrue(decision.allowed)
                assertFalse(decision.requiresUserAttestation)
                assertEquals(CardImportEligibilityReason.ALWAYS_ALLOWED_DOCUMENT, decision.reason)
            }
        }
    }

    @Test
    fun androidDeviceSupportRequiresAndroid12AndStrongBox() {
        assertEquals(
            CardSubstituteDeviceSupport.UNSUPPORTED,
            PhysicalCardImportPolicy.evaluateAndroidDeviceSupport(sdkInt = 30, hasStrongBox = true),
        )
        assertEquals(
            CardSubstituteDeviceSupport.UNSUPPORTED,
            PhysicalCardImportPolicy.evaluateAndroidDeviceSupport(sdkInt = 35, hasStrongBox = false),
        )
        assertEquals(
            CardSubstituteDeviceSupport.MAY_BE_SUPPORTED,
            PhysicalCardImportPolicy.evaluateAndroidDeviceSupport(sdkInt = 31, hasStrongBox = true),
        )
        assertEquals(
            CardSubstituteDeviceSupport.MAY_BE_SUPPORTED,
            PhysicalCardImportPolicy.evaluateAndroidDeviceSupport(sdkInt = 36, hasStrongBox = true),
        )
    }

    @Test
    fun myNumberCardAllowedAutomaticallyOnUnsupportedDevice() {
        val decision = PhysicalCardImportPolicy.evaluate(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            deviceSupport = CardSubstituteDeviceSupport.UNSUPPORTED,
            cardData = myNumberCard(dob = "1990-05-01", inputPinAvailable = true),
            userAttestedUnavailable = false,
            today = today,
        )
        assertTrue(decision.allowed)
        assertFalse(decision.requiresUserAttestation)
        assertEquals(CardImportEligibilityReason.DEVICE_UNSUPPORTED, decision.reason)
    }

    @Test
    fun myNumberCardAllowedAutomaticallyForUnder15Holder() {
        val dayBefore15thBirthday = myNumberCard(dob = "2011-12-04", inputPinAvailable = true)
        val under15Decision = PhysicalCardImportPolicy.evaluate(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            deviceSupport = CardSubstituteDeviceSupport.MAY_BE_SUPPORTED,
            cardData = dayBefore15thBirthday,
            userAttestedUnavailable = false,
            today = today,
        )
        assertTrue(under15Decision.allowed)
        assertFalse(under15Decision.requiresUserAttestation)
        assertEquals(CardImportEligibilityReason.CARD_HOLDER_UNDER_15, under15Decision.reason)

        val on15thBirthday = myNumberCard(dob = "2011-12-03", inputPinAvailable = true)
        val age15Decision = PhysicalCardImportPolicy.evaluate(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            deviceSupport = CardSubstituteDeviceSupport.MAY_BE_SUPPORTED,
            cardData = on15thBirthday,
            userAttestedUnavailable = false,
            today = today,
        )
        assertFalse(age15Decision.allowed)
        assertTrue(age15Decision.requiresUserAttestation)
        assertEquals(CardImportEligibilityReason.REQUIRES_ATTESTATION, age15Decision.reason)
    }

    @Test
    fun myNumberCardAllowedAutomaticallyForFaceAuthOrPinDisabledCard() {
        val faceAuthCard = myNumberCard(dob = "1980-03-01", inputPinAvailable = false)
        val decision = PhysicalCardImportPolicy.evaluate(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            deviceSupport = CardSubstituteDeviceSupport.MAY_BE_SUPPORTED,
            cardData = faceAuthCard,
            userAttestedUnavailable = false,
            today = today,
        )
        assertTrue(decision.allowed)
        assertFalse(decision.requiresUserAttestation)
        assertEquals(CardImportEligibilityReason.FACE_AUTH_OR_PIN_DISABLED_CARD, decision.reason)
    }

    @Test
    fun myNumberCardOnSupportedDeviceRequiresAndHonorsHybridUserAttestation() {
        val adultCard = myNumberCard(dob = "1985-01-15", inputPinAvailable = true)
        val blocked = PhysicalCardImportPolicy.evaluate(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            deviceSupport = CardSubstituteDeviceSupport.MAY_BE_SUPPORTED,
            cardData = adultCard,
            userAttestedUnavailable = false,
            today = today,
        )
        assertFalse(blocked.allowed)
        assertTrue(blocked.requiresUserAttestation)
        assertEquals(CardImportEligibilityReason.REQUIRES_ATTESTATION, blocked.reason)

        val attested = PhysicalCardImportPolicy.evaluate(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            deviceSupport = CardSubstituteDeviceSupport.MAY_BE_SUPPORTED,
            cardData = adultCard,
            userAttestedUnavailable = true,
            today = today,
        )
        assertTrue(attested.allowed)
        assertFalse(attested.requiresUserAttestation)
        assertEquals(CardImportEligibilityReason.USER_ATTESTED_UNAVAILABLE, attested.reason)
    }

    @Test
    fun malformedDateOfBirthFailsClosedForUnder15Check() {
        assertFalse(PhysicalCardImportPolicy.isUnder15("not-a-date", today))
        assertFalse(PhysicalCardImportPolicy.isUnder15("", today))
    }

    @Test
    fun individualNumberSubmissionOptInAllowsLocalStorageWhenNumberPresent() {
        val withNumber = PhysicalCardData(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            name = "空音 太郎",
            dateOfBirth = "1992-05-14",
            myNumberInputPinAvailable = true,
            individualNumber = "123456789012",
        )
        val allowed = PhysicalCardImportPolicy.evaluate(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            deviceSupport = CardSubstituteDeviceSupport.MAY_BE_SUPPORTED,
            cardData = withNumber,
            userAttestedUnavailable = false,
            today = today,
            forIndividualNumberSubmission = true,
        )
        assertTrue(allowed.allowed)
        assertEquals(CardImportEligibilityReason.INDIVIDUAL_NUMBER_SUBMISSION_OPT_IN, allowed.reason)

        val withoutNumber = myNumberCard(dob = "1992-05-14", inputPinAvailable = true)
        val stillRequires = PhysicalCardImportPolicy.evaluate(
            kind = PhysicalCardKind.MY_NUMBER_CARD,
            deviceSupport = CardSubstituteDeviceSupport.MAY_BE_SUPPORTED,
            cardData = withoutNumber,
            userAttestedUnavailable = false,
            today = today,
            forIndividualNumberSubmission = true,
        )
        assertFalse(stillRequires.allowed)
        assertEquals(CardImportEligibilityReason.REQUIRES_ATTESTATION, stillRequires.reason)
    }
}
