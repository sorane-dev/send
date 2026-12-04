// SPDX-License-Identifier: MIT OR Apache-2.0
import XCTest
@testable import SendKit

private struct StaticPrfProvider: PortraitVaultPrfProvider {
    let credentialId: String
    let prf: Data

    func createCredential() async throws -> String { credentialId }
    func evaluatePrf(credentialId: String) async throws -> Data { prf }
}

final class PhysicalCardImportPolicyTests: XCTestCase {
    private let calendar = PhysicalCardImportPolicy.utcGregorianCalendar()

    private func date(_ year: Int, _ month: Int, _ day: Int) -> Date {
        calendar.date(from: DateComponents(year: year, month: month, day: day))!
    }

    private func myNumberCard(
        dob: String = "1990-05-01",
        inputPinAvailable: Bool? = true
    ) -> PhysicalCardData {
        PhysicalCardData(
            kind: .myNumberCard,
            name: "山田 太郎",
            dateOfBirth: dob,
            myNumberInputPinAvailable: inputPinAvailable
        )
    }

    func testDrivingLicenceAndPassportAreAlwaysAllowed() {
        let today = date(2026, 12, 3)
        for kind in [PhysicalCardKind.drivingLicence, PhysicalCardKind.passport] {
            for support in [CardSubstituteDeviceSupport.unsupported, CardSubstituteDeviceSupport.mayBeSupported] {
                let decision = PhysicalCardImportPolicy.evaluate(
                    kind: kind,
                    deviceSupport: support,
                    cardData: nil,
                    userAttestedUnavailable: false,
                    today: today,
                    calendar: calendar
                )
                XCTAssertTrue(decision.allowed)
                XCTAssertFalse(decision.requiresUserAttestation)
                XCTAssertEqual(decision.reason, .alwaysAllowedDocument)
            }
        }
    }

    func testIosDeviceSupportRequiresIPhoneXsAndIos18Point5() {
        XCTAssertEqual(
            PhysicalCardImportPolicy.evaluateIosDeviceSupport(isIPhone: false, osMajor: 19, osMinor: 0, hardwareIdentifier: "iPad14,3"),
            .unsupported
        )
        XCTAssertEqual(
            PhysicalCardImportPolicy.evaluateIosDeviceSupport(isIPhone: true, osMajor: 18, osMinor: 4, hardwareIdentifier: "iPhone16,1"),
            .unsupported
        )
        XCTAssertEqual(
            PhysicalCardImportPolicy.evaluateIosDeviceSupport(isIPhone: true, osMajor: 18, osMinor: 5, hardwareIdentifier: "iPhone10,6"),
            .unsupported
        )
        XCTAssertEqual(
            PhysicalCardImportPolicy.evaluateIosDeviceSupport(isIPhone: true, osMajor: 18, osMinor: 5, hardwareIdentifier: "iPhone11,2"),
            .mayBeSupported
        )
        XCTAssertEqual(
            PhysicalCardImportPolicy.evaluateIosDeviceSupport(isIPhone: true, osMajor: 19, osMinor: 0, hardwareIdentifier: "iPhone17,1"),
            .mayBeSupported
        )
    }

    func testMyNumberCardAllowedAutomaticallyOnUnsupportedDevice() {
        let today = date(2026, 12, 3)
        let decision = PhysicalCardImportPolicy.evaluate(
            kind: .myNumberCard,
            deviceSupport: .unsupported,
            cardData: myNumberCard(dob: "1990-05-01", inputPinAvailable: true),
            userAttestedUnavailable: false,
            today: today,
            calendar: calendar
        )
        XCTAssertTrue(decision.allowed)
        XCTAssertFalse(decision.requiresUserAttestation)
        XCTAssertEqual(decision.reason, .deviceUnsupported)
    }

    func testMyNumberCardAllowedAutomaticallyForUnder15Holder() {
        let today = date(2026, 12, 3)
        let under15 = PhysicalCardImportPolicy.evaluate(
            kind: .myNumberCard,
            deviceSupport: .mayBeSupported,
            cardData: myNumberCard(dob: "2011-12-04", inputPinAvailable: true),
            userAttestedUnavailable: false,
            today: today,
            calendar: calendar
        )
        XCTAssertTrue(under15.allowed)
        XCTAssertFalse(under15.requiresUserAttestation)
        XCTAssertEqual(under15.reason, .cardHolderUnder15)

        let exact15 = PhysicalCardImportPolicy.evaluate(
            kind: .myNumberCard,
            deviceSupport: .mayBeSupported,
            cardData: myNumberCard(dob: "2011-12-03", inputPinAvailable: true),
            userAttestedUnavailable: false,
            today: today,
            calendar: calendar
        )
        XCTAssertFalse(exact15.allowed)
        XCTAssertTrue(exact15.requiresUserAttestation)
        XCTAssertEqual(exact15.reason, .requiresAttestation)
    }

    func testMyNumberCardAllowedAutomaticallyForFaceAuthOrPinDisabledCard() {
        let today = date(2026, 12, 3)
        let decision = PhysicalCardImportPolicy.evaluate(
            kind: .myNumberCard,
            deviceSupport: .mayBeSupported,
            cardData: myNumberCard(dob: "1980-03-01", inputPinAvailable: false),
            userAttestedUnavailable: false,
            today: today,
            calendar: calendar
        )
        XCTAssertTrue(decision.allowed)
        XCTAssertFalse(decision.requiresUserAttestation)
        XCTAssertEqual(decision.reason, .faceAuthOrPinDisabledCard)
    }

    func testMyNumberCardHybridAttestationAndVaultEnforcement() async throws {
        let today = date(2026, 12, 3)
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let vaultURL = tempDir.appendingPathComponent("physical-card-portraits.v1")
        let provider = StaticPrfProvider(
            credentialId: "Y2FyZC1waG90by12YXVsdA",
            prf: Data((0..<32).map { UInt8($0) })
        )
        let store = PhysicalCardVaultStore(
            fileURL: vaultURL,
            prfProvider: provider,
            deviceSupportProvider: { .mayBeSupported },
            nowProvider: { today }
        )

        // Driving licence is always allowed without attestation
        let licencePhoto = Data([0x89, 0x50, 0x4E, 0x47, 0x01])
        try await store.savePortrait(kind: .drivingLicence, portraitData: licencePhoto)

        // Standard adult My Number Card without attestation is blocked before passkey/storage write
        let adultCard = myNumberCard(dob: "1985-01-15", inputPinAvailable: true)
        let myNumberPhoto = Data([0x89, 0x50, 0x4E, 0x47, 0x02])
        do {
            try await store.savePortrait(
                kind: .myNumberCard,
                portraitData: myNumberPhoto,
                cardData: adultCard,
                userAttestedCardSubstituteUnavailable: false
            )
            XCTFail("Expected importNotEligible error")
        } catch let error as PhysicalCardVaultError {
            XCTAssertEqual(
                error,
                .importNotEligible(
                    CardImportDecision(
                        allowed: false,
                        reason: .requiresAttestation,
                        requiresUserAttestation: true
                    )
                )
            )
        }

        // With explicit hybrid attestation, My Number Card portrait save succeeds
        try await store.savePortrait(
            kind: .myNumberCard,
            portraitData: myNumberPhoto,
            cardData: adultCard,
            userAttestedCardSubstituteUnavailable: true
        )

        let loaded = try await store.loadCards()
        XCTAssertEqual(loaded.portraits[.drivingLicence], licencePhoto)
        XCTAssertEqual(loaded.portraits[.myNumberCard], myNumberPhoto)

        // Deletion remains unrestricted
        try await store.delete(kind: .myNumberCard)
        let afterDelete = try await store.loadCards()
        XCTAssertNil(afterDelete.portraits[.myNumberCard])
        XCTAssertEqual(afterDelete.portraits[.drivingLicence], licencePhoto)
    }

    func testMalformedDateOfBirthFailsClosedForUnder15Check() {
        let today = date(2026, 12, 3)
        XCTAssertFalse(PhysicalCardImportPolicy.isUnder15(dateOfBirthIso: "invalid", today: today, calendar: calendar))
        XCTAssertFalse(PhysicalCardImportPolicy.isUnder15(dateOfBirthIso: "2025-02-31", today: today, calendar: calendar))
    }

    func testIndividualNumberSubmissionOptInAndSpv3CardSave() async throws {
        let today = date(2026, 12, 3)
        let cardWithNumber = PhysicalCardData(
            kind: .myNumberCard,
            name: "空音 太郎",
            dateOfBirth: "1992-05-14",
            address: "東京都千代田区〇〇 1-2-3",
            sex: "M",
            myNumberInputPinAvailable: true,
            individualNumber: "123456789012",
            portraitData: Data([0x89, 0x50, 0x4E, 0x47])
        )
        let decision = PhysicalCardImportPolicy.evaluate(
            kind: .myNumberCard,
            deviceSupport: .mayBeSupported,
            cardData: cardWithNumber,
            userAttestedUnavailable: false,
            today: today,
            calendar: calendar,
            forIndividualNumberSubmission: true
        )
        XCTAssertTrue(decision.allowed)
        XCTAssertEqual(decision.reason, .individualNumberSubmissionOptIn)

        let tempFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("spv3-test-\(UUID().uuidString).vault")
        defer { try? FileManager.default.removeItem(at: tempFile) }

        let provider = StaticPrfProvider(
            credentialId: "Y2FyZC1waG90by12YXVsdA",
            prf: Data((0..<32).map { UInt8($0) })
        )
        let store = PhysicalCardVaultStore(
            fileURL: tempFile,
            prfProvider: provider,
            deviceSupportProvider: { .mayBeSupported },
            nowProvider: { today }
        )
        try await store.saveCard(cardWithNumber, forIndividualNumberSubmission: true)
        let loaded = try await store.loadCards()
        XCTAssertEqual(loaded.profiles[.myNumberCard]?.name, "空音 太郎")
        XCTAssertEqual(loaded.profiles[.myNumberCard]?.individualNumber, "123456789012")
        XCTAssertEqual(loaded.portraits[.myNumberCard], Data([0x89, 0x50, 0x4E, 0x47]))
    }
}
