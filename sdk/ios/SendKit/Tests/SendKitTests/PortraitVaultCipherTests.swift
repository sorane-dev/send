// SPDX-License-Identifier: MIT OR Apache-2.0
import XCTest
@testable import SendKit

final class PortraitVaultCipherTests: XCTestCase {
    private let credentialId = "Y2FyZC1waG90by12YXVsdA"
    private let prf = Data((0..<32).map { UInt8($0) })

    func testKeepsBothPhotoSlotsAndSupportsReplacingAndRemovingOne() throws {
        let first = Data("synthetic portrait A".utf8)
        let second = Data("synthetic portrait B".utf8)
        let replacement = Data("synthetic portrait C".utf8)

        let encrypted = try PortraitVaultCipher.seal(
            credentialId: credentialId,
            prf: prf,
            photos: [.myNumberCard: first, .drivingLicence: second]
        )
        let envelope = try PortraitVaultCipher.parse(encrypted)
        XCTAssertEqual(envelope.credentialId, credentialId)

        var opened = try PortraitVaultCipher.open(envelope: envelope, prf: prf)
        XCTAssertEqual(opened[.myNumberCard], first)
        XCTAssertEqual(opened[.drivingLicence], second)

        opened[.myNumberCard] = replacement
        opened.removeValue(forKey: .drivingLicence)

        let updated = try PortraitVaultCipher.parse(
            try PortraitVaultCipher.seal(credentialId: credentialId, prf: prf, photos: opened)
        )
        let reloaded = try PortraitVaultCipher.open(envelope: updated, prf: prf)
        XCTAssertEqual(Set(reloaded.keys), [.myNumberCard])
        XCTAssertEqual(reloaded[.myNumberCard], replacement)
    }

    func testAddsAndRemovesPassportEvidenceWithoutLosingLegacyPhotos() throws {
        let portrait = Data([1, 2, 3])
        let evidence = Data([4, 5, 6])

        let initial = try PortraitVaultCipher.seal(
            credentialId: credentialId,
            prf: prf,
            photos: [.myNumberCard: portrait]
        )
        var records = try PortraitVaultCipher.open(envelope: try PortraitVaultCipher.parse(initial), prf: prf)
        records[.passport] = evidence

        let updated = try PortraitVaultCipher.seal(credentialId: credentialId, prf: prf, photos: records)
        var reopened = try PortraitVaultCipher.open(envelope: try PortraitVaultCipher.parse(updated), prf: prf)
        XCTAssertEqual(reopened[.myNumberCard], portrait)
        XCTAssertEqual(reopened.removeValue(forKey: .passport), evidence)

        let removed = try PortraitVaultCipher.seal(credentialId: credentialId, prf: prf, photos: reopened)
        let finalKeys = try PortraitVaultCipher.open(envelope: try PortraitVaultCipher.parse(removed), prf: prf).keys
        XCTAssertEqual(Set(finalKeys), [.myNumberCard])
    }

    func testSealsWithFreshSaltAndNonceAndRejectsWrongPrf() throws {
        let photos: [PhysicalCardKind: Data] = [.drivingLicence: Data([1, 2, 3])]
        let first = try PortraitVaultCipher.parse(
            try PortraitVaultCipher.seal(credentialId: credentialId, prf: prf, photos: photos)
        )
        let next = try PortraitVaultCipher.parse(
            try PortraitVaultCipher.seal(credentialId: credentialId, prf: prf, photos: photos)
        )
        XCTAssertNotEqual(first.salt, next.salt)
        XCTAssertNotEqual(first.nonce, next.nonce)

        XCTAssertThrowsError(
            try PortraitVaultCipher.open(envelope: first, prf: Data(repeating: 0, count: 32))
        )
    }

    func testAuthenticatesCredentialIdAndCiphertext() throws {
        let original = try PortraitVaultCipher.seal(
            credentialId: credentialId,
            prf: prf,
            photos: [.myNumberCard: Data([1])]
        )
        var editedId = original
        editedId[6] = UInt8(ascii: "X")
        var editedCiphertext = original
        editedCiphertext[editedCiphertext.count - 1] ^= 1

        for edited in [editedId, editedCiphertext] {
            let env = try PortraitVaultCipher.parse(edited)
            XCTAssertThrowsError(try PortraitVaultCipher.open(envelope: env, prf: prf))
        }
    }

    func testRejectsMissingPrfAndInvalidEnvelope() {
        XCTAssertThrowsError(
            try PortraitVaultCipher.seal(credentialId: credentialId, prf: Data(), photos: [.myNumberCard: Data([1])])
        )
        XCTAssertThrowsError(try PortraitVaultCipher.parse(Data([1, 2, 3])))
    }

    func testParsesAndOpensNonZeroStartIndexSlice() throws {
        let sealed = try PortraitVaultCipher.seal(
            credentialId: credentialId,
            prf: prf,
            photos: [.myNumberCard: Data([9, 8, 7])]
        )
        var padded = Data([0xAA, 0xBB, 0xCC])
        padded.append(sealed)
        let sliced = padded.dropFirst(3)
        XCTAssertEqual(sliced.startIndex, 3)

        let env = try PortraitVaultCipher.parse(sliced)
        let opened = try PortraitVaultCipher.open(envelope: env, prf: prf)
        XCTAssertEqual(opened[.myNumberCard], Data([9, 8, 7]))
    }

    func testSpv3MetadataRoundtripAndTamperRejection() throws {
        let portrait = Data("synthetic-png".utf8)
        let meta = Data(#"{"MY_NUMBER_CARD":{"name":"空音 太郎","individualNumber":"123456789012"}}"#.utf8)
        let sealed = try PortraitVaultCipher.sealPayload(
            credentialId: credentialId,
            prf: prf,
            photos: [.myNumberCard: portrait],
            metadataJson: meta
        )
        let env = try PortraitVaultCipher.parse(sealed)
        let payload = try PortraitVaultCipher.openPayload(envelope: env, prf: prf)
        XCTAssertEqual(payload.records[.myNumberCard], portrait)
        XCTAssertEqual(payload.metadataJson, meta)

        var tampered = sealed
        tampered[tampered.count - 1] ^= 0x80
        let tamperedEnv = try PortraitVaultCipher.parse(tampered)
        XCTAssertThrowsError(try PortraitVaultCipher.openPayload(envelope: tamperedEnv, prf: prf))
    }
}
