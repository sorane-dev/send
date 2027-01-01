// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

private let mrzWeights = [7, 3, 1]

private func mrzCheckDigit(_ value: String) -> Character {
    var sum = 0
    for (index, ch) in value.enumerated() {
        let digit: Int
        if let ascii = ch.asciiValue {
            if ascii >= 48 && ascii <= 57 {
                digit = Int(ascii - 48)
            } else if ascii >= 65 && ascii <= 90 {
                digit = Int(ascii - 65) + 10
            } else {
                digit = 0
            }
        } else {
            digit = 0
        }
        sum += digit * mrzWeights[index % mrzWeights.count]
    }
    return Character(UnicodeScalar(48 + (sum % 10))!)
}

public func parsePassportAccessKey(_ input: String) -> String? {
    let line = input.trimmingCharacters(in: .whitespacesAndNewlines)
    let chars = Array(line)
    guard chars.count == 44 else { return nil }
    guard chars.allSatisfy({ ($0 >= "A" && $0 <= "Z") || ($0 >= "0" && $0 <= "9") || $0 == "<" }) else {
        return nil
    }
    let number = String(chars[0..<9])
    let birth = String(chars[13..<19])
    let expiry = String(chars[21..<27])

    func validDate(_ d: String) -> Bool {
        guard d.count == 6, d.allSatisfy({ $0 >= "0" && $0 <= "9" }) else { return false }
        let mm = Int(d.dropFirst(2).prefix(2)) ?? 0
        let dd = Int(d.dropFirst(4).prefix(2)) ?? 0
        return (1...12).contains(mm) && (1...31).contains(dd)
    }

    if number.allSatisfy({ $0 == "<" }) || !validDate(birth) || !validDate(expiry) {
        return nil
    }
    let composite = String(chars[0..<10]) + String(chars[13..<20]) + String(chars[21..<43])
    guard mrzCheckDigit(number) == chars[9],
          mrzCheckDigit(birth) == chars[19],
          mrzCheckDigit(expiry) == chars[27],
          mrzCheckDigit(composite) == chars[43]
    else {
        return nil
    }
    return line
}

private final class CardTransportBridge: PassportTransport, @unchecked Sendable {
    private let card: CardTransport
    var transportError: PhysicalCardReadError?

    init(card: CardTransport) {
        self.card = card
    }

    func transceive(command: Data) -> Data? {
        var mutableCommand = command
        defer { mutableCommand.resetBytes(in: 0..<mutableCommand.count) }
        do {
            return try card.exchange(command)
        } catch let err as PhysicalCardReadError {
            transportError = err
            return nil
        } catch {
            transportError = PhysicalCardReadError(reason: .connectionLost)
            return nil
        }
    }
}

public func readPassport(
    mrzLine2: String,
    card: CardTransport,
    maxTransceiveLength: Int = 261,
    collectEvidence: Bool = false
) throws -> PhysicalCardData {
    let bridge = CardTransportBridge(card: card)
    do {
        if collectEvidence {
            let ev = try readPassportEvidence(
                mrzLine2: mrzLine2,
                transport: bridge,
                maxTransceiveLength: UInt32(maxTransceiveLength)
            )
            return PhysicalCardData(
                kind: .passport,
                name: ev.attributes.name,
                dateOfBirth: ev.attributes.birthDate,
                sex: ev.attributes.sex,
                nationality: ev.attributes.nationality,
                expiryDate: ev.attributes.expiryDate,
                passportEvidence: ev.cbor
            )
        } else {
            let dg1 = try readPassportDg1(
                mrzLine2: mrzLine2,
                transport: bridge,
                maxTransceiveLength: UInt32(maxTransceiveLength)
            )
            return PhysicalCardData(
                kind: .passport,
                name: dg1.name,
                dateOfBirth: dg1.birthDate,
                sex: dg1.sex,
                nationality: dg1.nationality,
                expiryDate: dg1.expiryDate
            )
        }
    } catch let error as PassportReadError {
        if let transportErr = bridge.transportError {
            throw transportErr
        }
        switch error {
        case .AccessFailed:
            throw PhysicalCardReadError(reason: .passportAccessFailed)
        case .InvalidData:
            throw PhysicalCardReadError(reason: .invalidCardData)
        case .UnsupportedPace:
            throw PhysicalCardReadError(reason: .unsupportedPassport)
        }
    }
}

/// Reads only `EF.DG1`, `EF.SOD`, and optional `EF.DG11` for Mikaki's `link_only` intake contract.
/// Never selects or reads `EF.DG2` portraits.
public func readPassportForMikakiLinkOnly(
    mrzLine2: String,
    card: CardTransport,
    maxTransceiveLength: Int = 261
) throws -> MikakiPassportLinkOnlyPayload {
    let bridge = CardTransportBridge(card: card)
    do {
        return try readPassportMikakiLinkOnly(
            mrzLine2: mrzLine2,
            transport: bridge,
            maxTransceiveLength: UInt32(maxTransceiveLength)
        )
    } catch let error as PassportReadError {
        if let transportErr = bridge.transportError {
            throw transportErr
        }
        switch error {
        case .AccessFailed:
            throw PhysicalCardReadError(reason: .passportAccessFailed)
        case .InvalidData:
            throw PhysicalCardReadError(reason: .invalidCardData)
        case .UnsupportedPace:
            throw PhysicalCardReadError(reason: .unsupportedPassport)
        }
    }
}

/// Extracts `EF.DG1`, `EF.SOD`, and optional `EF.DG11` from a local CBOR passport copy,
/// strictly stripping `EF.DG2` portraits and all other data groups.
public func extractMikakiPassportLinkOnly(fromCbor cbor: Data) throws -> MikakiPassportLinkOnlyPayload {
    do {
        return try extractMikakiPassportLinkOnlyFromCbor(cbor: cbor)
    } catch {
        throw PhysicalCardReadError(reason: .invalidCardData)
    }
}
