// SPDX-License-Identifier: MIT OR Apache-2.0
import XCTest
@testable import SendKit

private final class ScriptedCard: CardTransport {
    private var steps: [(expected: Data, response: Data)]
    private var index = 0

    init(_ steps: (Data, Data)...) {
        self.steps = steps
    }

    func exchange(_ command: Data) throws -> Data {
        guard index < steps.count else {
            XCTFail("Unexpected extra APDU at index \(index): \(command.map { String(format: "%02x", $0) }.joined())")
            throw PhysicalCardReadError(reason: .invalidCardData)
        }
        let step = steps[index]
        index += 1
        XCTAssertEqual(command, step.expected, "APDU mismatch at step \(index - 1)")
        return step.response
    }

    func assertComplete(file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(index, steps.count, "Not all scripted APDUs were consumed", file: file, line: line)
    }
}

final class PhysicalCardTests: XCTestCase {
    private let myNumberSelect = Data([0x00, 0xA4, 0x04, 0x0C, 0x0A, 0xD3, 0x92, 0x10, 0x00, 0x31, 0x00, 0x01, 0x01, 0x04, 0x08])
    private let myNumberFrontSelect = Data([0x00, 0xA4, 0x04, 0x0C, 0x0A, 0xD3, 0x92, 0x10, 0x00, 0x31, 0x00, 0x01, 0x01, 0x04, 0x02])

    private func tlv(_ tag: Int, _ value: Data) -> Data {
        var out = Data()
        if tag > 0xFF {
            out.append(UInt8((tag >> 8) & 0xFF))
            out.append(UInt8(tag & 0xFF))
        } else {
            out.append(UInt8(tag & 0xFF))
        }
        if value.count < 0x80 {
            out.append(UInt8(value.count))
        } else if value.count <= 0xFF {
            out.append(0x81)
            out.append(UInt8(value.count))
        } else {
            out.append(0x82)
            out.append(UInt8((value.count >> 8) & 0xFF))
            out.append(UInt8(value.count & 0xFF))
        }
        out.append(value)
        return out
    }

    private func success(_ body: Data = Data()) -> Data {
        body + Data([0x90, 0x00])
    }

    private func selectFile(_ id: UInt16) -> Data {
        Data([0x00, 0xA4, 0x02, 0x0C, 0x02, UInt8(id >> 8), UInt8(id & 0xFF)])
    }

    private func verify(_ pin: String, ref: UInt8 = 0x80) -> Data {
        let bytes = Data(pin.utf8)
        return Data([0x00, 0x20, 0x00, ref, UInt8(bytes.count)]) + bytes
    }

    private func verifyStatus(ref: UInt8 = 0x80) -> Data {
        Data([0x00, 0x20, 0x00, ref])
    }

    func testMyNumberReadsBasicAttributesAcrossMultipleApdus() throws {
        let address = String(repeating: "東京都千代田区", count: 13)
        let attributes = tlv(
            0xFF20,
            tlv(0xDF22, Data("山田 太郎".utf8)) +
                tlv(0xDF23, Data(address.utf8)) +
                tlv(0xDF24, Data("19800301".utf8)) +
                tlv(0xDF25, Data("1".utf8))
        )
        let card = ScriptedCard(
            (myNumberSelect, success()),
            (selectFile(0x0011), success()),
            (verify("1234"), success()),
            (Data([0x00, 0xB0, 0x82, 0x00, 0x00]), success(attributes.prefix(256))),
            (Data([0x00, 0xB0, 0x01, 0x00, 0x00]), success(attributes.dropFirst(256)))
        )

        let result = try readJapaneseCard(kind: .myNumberCard, pin: "1234", card: card).attributes
        XCTAssertEqual(result.name, "山田 太郎")
        XCTAssertEqual(result.address, address)
        XCTAssertEqual(result.dateOfBirth, "1980-03-01")
        XCTAssertEqual(result.sex, "M")
        XCTAssertEqual(result.myNumberInputPinAvailable, true)
        card.assertComplete()
    }

    func testWrongPinReportsRemainingAttempts() throws {
        let card = ScriptedCard(
            (myNumberSelect, success()),
            (selectFile(0x0011), success()),
            (verify("1234"), Data([0x63, 0xC2]))
        )
        XCTAssertThrowsError(try readJapaneseCard(kind: .myNumberCard, pin: "1234", card: card)) { err in
            guard let cardErr = err as? PhysicalCardReadError else {
                XCTFail("Expected PhysicalCardReadError")
                return
            }
            XCTAssertEqual(cardErr.reason, .incorrectPin)
            XCTAssertEqual(cardErr.remainingAttempts, 2)
        }
        card.assertComplete()
    }

    func testMyNumberUsesCodeBForTextAndPortrait() throws {
        let codeB = "55030120301234"
        let attributes = tlv(
            0xFF20,
            tlv(0xDF22, Data("山田 太郎".utf8)) + tlv(0xDF24, Data("19800301".utf8))
        )
        let photo = Data([0xFF, 0x4F, 0xFF, 0x51])
        let front = tlv(0xFF20, tlv(0xDF25, Data([0x01, 0x02])) + tlv(0xDF27, photo))
        let card = ScriptedCard(
            (myNumberSelect, success()),
            (verify(codeB, ref: 0x95), success()),
            (Data([0x00, 0xB0, 0x82, 0x00, 0x00]), success(attributes)),
            (selectFile(0x0011), success()),
            (verifyStatus(), Data([0x63, 0xC3])),
            (myNumberFrontSelect, success()),
            (selectFile(0x0012), success()),
            (verify(codeB), success()),
            (selectFile(0x0002), success()),
            (Data([0x00, 0xB0, 0x00, 0x00, 0x00]), success(front))
        )

        let res = try readJapaneseCard(kind: .myNumberCard, pin: codeB, card: card, includePortrait: true)
        XCTAssertEqual(res.attributes.name, "山田 太郎")
        XCTAssertEqual(res.attributes.myNumberInputPinAvailable, true)
        XCTAssertEqual(res.portraitData, photo)
        card.assertComplete()
    }

    func testMyNumberDetectsDisabledOrFaceAuthPinWithoutFailingRead() throws {
        let codeB = "55030120301234"
        let attributes = tlv(
            0xFF20,
            tlv(0xDF22, Data("山田 花子".utf8)) + tlv(0xDF24, Data("19800301".utf8))
        )
        let photo = Data([0xFF, 0x4F, 0xFF, 0x51])
        let front = tlv(0xFF20, tlv(0xDF27, photo))
        let card = ScriptedCard(
            (myNumberSelect, success()),
            (verify(codeB, ref: 0x95), success()),
            (Data([0x00, 0xB0, 0x82, 0x00, 0x00]), success(attributes)),
            (selectFile(0x0011), success()),
            (verifyStatus(), Data([0x63, 0xC0])),
            (myNumberFrontSelect, success()),
            (selectFile(0x0012), success()),
            (verify(codeB), success()),
            (selectFile(0x0002), success()),
            (Data([0x00, 0xB0, 0x00, 0x00, 0x00]), success(front))
        )

        let res = try readJapaneseCard(kind: .myNumberCard, pin: codeB, card: card, includePortrait: true)
        XCTAssertEqual(res.attributes.myNumberInputPinAvailable, false)
        XCTAssertEqual(res.portraitData, photo)
        card.assertComplete()
    }

    func testMyNumberTreatsUnexpectedPinProbeStatusAsUnknownWithoutFailingRead() throws {
        let codeB = "55030120301234"
        let attributes = tlv(
            0xFF20,
            tlv(0xDF22, Data("山田 花子".utf8)) + tlv(0xDF24, Data("19800301".utf8))
        )
        let photo = Data([0xFF, 0x4F, 0xFF, 0x51])
        let front = tlv(0xFF20, tlv(0xDF27, photo))
        let card = ScriptedCard(
            (myNumberSelect, success()),
            (verify(codeB, ref: 0x95), success()),
            (Data([0x00, 0xB0, 0x82, 0x00, 0x00]), success(attributes)),
            (selectFile(0x0011), Data([0x6F, 0x00])),
            (myNumberFrontSelect, success()),
            (selectFile(0x0012), success()),
            (verify(codeB), success()),
            (selectFile(0x0002), success()),
            (Data([0x00, 0xB0, 0x00, 0x00, 0x00]), success(front))
        )

        let res = try readJapaneseCard(kind: .myNumberCard, pin: codeB, card: card, includePortrait: true)
        XCTAssertNil(res.attributes.myNumberInputPinAvailable)
        XCTAssertEqual(res.portraitData, photo)
        card.assertComplete()
    }

    func testMyNumberRejectsFourDigitPinWhenPortraitRequested() throws {
        let card = ScriptedCard()
        XCTAssertThrowsError(try readJapaneseCard(kind: .myNumberCard, pin: "1234", card: card, includePortrait: true)) { err in
            XCTAssertEqual((err as? PhysicalCardReadError)?.reason, .invalidAccessCode)
        }
        card.assertComplete()
    }

    func testWrongCardDoesNotReceivePin() throws {
        let card = ScriptedCard((myNumberSelect, Data([0x6A, 0x82])))
        XCTAssertThrowsError(try readJapaneseCard(kind: .myNumberCard, pin: "1234", card: card)) { err in
            XCTAssertEqual((err as? PhysicalCardReadError)?.reason, .wrongCard)
        }
        card.assertComplete()
    }

    func testPassportMrzValidationAndUniFfiTransportBridge() throws {
        let validMrz = "L898902C36UTO7408122F1204159ZE184226B<<<<<10"
        XCTAssertEqual(parsePassportAccessKey(validMrz), validMrz)
        XCTAssertNil(parsePassportAccessKey("INVALID"))

        final class MockPassportCard: CardTransport {
            var commands: [Data] = []
            func exchange(_ command: Data) throws -> Data {
                commands.append(command)
                return commands.count == 1 ? Data([0x90, 0x00]) : Data([0x69, 0x82])
            }
        }

        let mock = MockPassportCard()
        XCTAssertThrowsError(try readPassport(mrzLine2: validMrz, card: mock)) { err in
            XCTAssertEqual((err as? PhysicalCardReadError)?.reason, .passportAccessFailed)
        }
        XCTAssertEqual(mock.commands.count, 2)
        XCTAssertEqual(mock.commands[0], Data([0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00]))
        XCTAssertEqual(mock.commands[1], Data([0x00, 0xA4, 0x02, 0x0C, 0x02, 0x01, 0x1C]))
    }

    func testRejectsInvalidCalendarDatesAndHandlesSlicedData() throws {
        // Invalid calendar date 2025-02-31 in MyNumber 0xDF24 must be rejected
        let invalidDobTlv = Data([
            0xDF, 0x22, 0x04, 0x54, 0x65, 0x73, 0x74, // "Test"
            0xDF, 0x24, 0x08, 0x32, 0x30, 0x32, 0x35, 0x30, 0x32, 0x33, 0x31 // "20250231"
        ])
        XCTAssertThrowsError(try parseMyNumberAttributes(invalidDobTlv)) { err in
            XCTAssertEqual((err as? PhysicalCardReadError)?.reason, .invalidCardData)
        }

        // Valid TLV passed as a non-zero startIndex Data slice must parse without crashing
        let validTlv = Data([
            0x00, 0x00, // prefix bytes to force non-zero startIndex slice
            0xDF, 0x22, 0x04, 0x54, 0x65, 0x73, 0x74, // "Test"
            0xDF, 0x24, 0x08, 0x31, 0x39, 0x39, 0x30, 0x30, 0x31, 0x31, 0x35 // "19900115"
        ])
        let sliced = validTlv.dropFirst(2)
        XCTAssertEqual(sliced.startIndex, 2)
        let parsed = try parseMyNumberAttributes(sliced)
        XCTAssertEqual(parsed.name, "Test")
        XCTAssertEqual(parsed.dateOfBirth, "1990-01-15")
    }

    func testMyNumberReadsIndividualNumberWhenOptedIn() throws {
        let attributes = tlv(
            0xFF20,
            tlv(0xDF22, Data("空音 太郎".utf8)) + tlv(0xDF24, Data("19920514".utf8))
        )
        let ef0001 = tlv(0xFF10, Data("123456789012".utf8)) + Data([0xFF, 0x00])
        let card = ScriptedCard(
            (myNumberSelect, success()),
            (selectFile(0x11), success()),
            (verify("1234"), success()),
            (Data([0x00, 0xB0, 0x82, 0x00, 0x00]), success(attributes)),
            (Data([0x00, 0xB0, 0x81, 0x00, 0x00]), success(ef0001))
        )
        let result = try readJapaneseCard(
            kind: .myNumberCard,
            pin: "1234",
            card: card,
            includePortrait: false,
            licencePin2: nil,
            includeIndividualNumber: true,
            myNumberInputPin: nil
        )
        XCTAssertEqual(result.attributes.name, "空音 太郎")
        XCTAssertEqual(result.attributes.individualNumber, "123456789012")
        card.assertComplete()
    }

    func testMyNumberWalletReadsWithPinAndReopensCompleteEncryptedCopy() async throws {
        let number = "123456789012"
        let portrait = Data([0xFF, 0x4F, 0xFF, 0x51])
        let attributes = tlv(0xFF20, tlv(0xDF22, Data("空音 太郎".utf8)) +
            tlv(0xDF24, Data("19920514".utf8))) + Data([0xFF, 0x00])
        let card = ScriptedCard(
            (myNumberSelect, success()),
            (selectFile(0x11), success()),
            (verify("1234"), success()),
            (Data([0, 0xB0, 0x82, 0, 0]), success(attributes)),
            (Data([0, 0xB0, 0x81, 0, 0]), success(tlv(0xFF10, Data(number.utf8)) + Data([0xFF, 0]))),
            (myNumberFrontSelect, success()),
            (selectFile(0x13), success()),
            (verify(number), success()),
            (selectFile(2), success()),
            (Data([0, 0xB0, 0, 0, 0]), success(tlv(0xFF20, tlv(0xDF27, portrait)) + Data([0xFF, 0])))
        )
        let result = try readJapaneseCard(
            kind: .myNumberCard, pin: "1234", card: card, includePortrait: true,
            includeIndividualNumber: true, forPersonalWallet: true
        )
        card.assertComplete()

        let vaultURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: vaultURL) }
        let provider = StaticPrfProvider(credentialId: "Y2FyZC1waG90by12YXVsdA", prf: Data(repeating: 1, count: 32))
        let store = PhysicalCardVaultStore(fileURL: vaultURL, prfProvider: provider)
        try await store.saveCard(result.attributes)
        let reopened = PhysicalCardVaultStore(fileURL: vaultURL, prfProvider: provider)
        let loaded = try await reopened.loadCards()
        XCTAssertEqual(loaded.profiles[.myNumberCard]?.individualNumber, number)
        XCTAssertEqual(loaded.portraits[.myNumberCard], portrait)
    }
}
