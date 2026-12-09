// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Securely zeroes a `Data` buffer in-place using `memset_s` (Darwin) or an unoptimized zero loop.
/// Callers must pass the sole owned `inout Data` binding (never a copied local `var` binding)
/// so Swift Copy-On-Write does not duplicate the sensitive buffer before wiping.
@inline(never)
internal func secureZeroize(_ data: inout Data) {
    let count = data.count
    guard count > 0 else { return }
    data.withUnsafeMutableBytes { raw in
        guard let base = raw.baseAddress else { return }
        #if canImport(Darwin)
        _ = memset_s(base, count, 0, count)
        #else
        let bytes = base.assumingMemoryBound(to: UInt8.self)
        for i in 0..<count {
            bytes[i] = 0
        }
        #endif
    }
}

@inline(never)
internal func secureZeroize(_ bytes: inout [UInt8]) {
    let count = bytes.count
    guard count > 0 else { return }
    bytes.withUnsafeMutableBytes { raw in
        guard let base = raw.baseAddress else { return }
        #if canImport(Darwin)
        _ = memset_s(base, count, 0, count)
        #else
        let ptr = base.assumingMemoryBound(to: UInt8.self)
        for i in 0..<count {
            ptr[i] = 0
        }
        #endif
    }
}

public enum PhysicalCardKind: Int, CaseIterable, Codable, Sendable, Identifiable {
    public var id: Int { rawValue }
    case myNumberCard = 0
    case drivingLicence = 1
    case passport = 2

    /// Check the access input before enabling NFC or sending a VERIFY command.
    public func acceptsAccessCode(
        _ input: String?,
        includePortrait: Bool = false,
        licencePin2: String? = nil,
        includeIndividualNumber: Bool = false,
        myNumberInputPin: String? = nil
    ) -> Bool {
        acceptsAccessCode(
            input,
            includePortrait: includePortrait,
            licencePin2: licencePin2,
            includeIndividualNumber: includeIndividualNumber,
            myNumberInputPin: myNumberInputPin,
            forPersonalWallet: false
        )
    }

    func acceptsAccessCode(
        _ input: String?,
        includePortrait: Bool,
        licencePin2: String?,
        includeIndividualNumber: Bool,
        myNumberInputPin: String?,
        forPersonalWallet: Bool
    ) -> Bool {
        switch self {
        case .myNumberCard:
            let useCodeB = includePortrait && !forPersonalWallet
            let pinOk = licencePin2 == nil && isDigits(input, length: useCodeB ? 14 : 4)
            let ef01PinOk = (useCodeB && includeIndividualNumber)
                ? isDigits(myNumberInputPin, length: 4)
                : (myNumberInputPin == nil)
            return pinOk && ef01PinOk
        case .drivingLicence:
            let pin1Ok = input == nil || isDigits(input, length: 4)
            let pin2Ok = (includePortrait && input != nil) ? isDigits(licencePin2, length: 4) : (licencePin2 == nil)
            return !forPersonalWallet && !includeIndividualNumber && myNumberInputPin == nil && pin1Ok && pin2Ok
        case .passport:
            return !forPersonalWallet && !includePortrait && !includeIndividualNumber && myNumberInputPin == nil &&
                licencePin2 == nil && input != nil && parsePassportAccessKey(input!) != nil
        }
    }

    private func isDigits(_ s: String?, length: Int) -> Bool {
        guard let s, s.utf8.count == length else { return false }
        return s.utf8.allSatisfy { (0x30...0x39).contains($0) }
    }
}

/// Chip data for local display. This record carries no issuer or holder verification.
public final class PhysicalCardData: @unchecked Sendable {
    public let kind: PhysicalCardKind
    public let name: String
    public let dateOfBirth: String
    public let address: String?
    public let sex: String?
    public let nationality: String?
    public let expiryDate: String?
    /// For My Number Card reads: true when the 4-digit input-support PIN (EF0011) is active,
    /// false when it is disabled/blocked (e.g. face-auth My Number Card), or nil if not probed/unknown.
    public let myNumberInputPinAvailable: Bool?
    /// Optional 12-digit Individual Number (個人番号, EF0001), retained only on explicit opt-in.
    public let individualNumber: String?
    fileprivate(set) var isPersonalWalletCopy = false
    public internal(set) var portraitData: Data?
    internal var passportEvidence: Data?

    public var hasPassportEvidence: Bool { passportEvidence != nil }

    public init(
        kind: PhysicalCardKind,
        name: String,
        dateOfBirth: String,
        address: String? = nil,
        sex: String? = nil,
        nationality: String? = nil,
        expiryDate: String? = nil,
        myNumberInputPinAvailable: Bool? = nil,
        individualNumber: String? = nil,
        portraitData: Data? = nil,
        passportEvidence: Data? = nil
    ) {
        self.kind = kind
        self.name = name
        self.dateOfBirth = dateOfBirth
        self.address = address
        self.sex = sex
        self.nationality = nationality
        self.expiryDate = expiryDate
        self.myNumberInputPinAvailable = myNumberInputPinAvailable
        self.individualNumber = individualNumber
        self.portraitData = portraitData
        self.passportEvidence = passportEvidence
    }

    public func clearPassportEvidence() {
        if passportEvidence != nil {
            secureZeroize(&passportEvidence!)
            passportEvidence = nil
        }
    }

    public func clearSensitiveData() {
        clearPassportEvidence()
        if portraitData != nil {
            secureZeroize(&portraitData!)
            portraitData = nil
        }
    }
}

public struct PhysicalCardReadError: Error, Equatable, LocalizedError {
    public enum Reason: String, Sendable {
        case invalidAccessCode = "INVALID_ACCESS_CODE"
        case nfcUnavailable = "NFC_UNAVAILABLE"
        case nfcDisabled = "NFC_DISABLED"
        case timedOut = "TIMED_OUT"
        case wrongCard = "WRONG_CARD"
        case incorrectPin = "INCORRECT_PIN"
        case pinBlocked = "PIN_BLOCKED"
        case pinRequired = "PIN_REQUIRED"
        case connectionLost = "CONNECTION_LOST"
        case unsupportedPassport = "UNSUPPORTED_PASSPORT"
        case passportAccessFailed = "PASSPORT_ACCESS_FAILED"
        case invalidCardData = "INVALID_CARD_DATA"
    }

    public let reason: Reason
    public let remainingAttempts: Int?
    public let failedPinNumber: Int?

    public init(reason: Reason, remainingAttempts: Int? = nil, failedPinNumber: Int? = nil) {
        self.reason = reason
        self.remainingAttempts = remainingAttempts
        self.failedPinNumber = failedPinNumber
    }

    public var errorDescription: String? { reason.rawValue }
}

public protocol CardTransport {
    func exchange(_ command: Data) throws -> Data
}

private let statusOK = 0x9000
private let statusEndOfFile = 0x6282
private let maxCardFile = 4096

func apdu(_ bytes: UInt8...) -> Data {
    Data(bytes)
}

func statusWord(of response: Data) throws -> Int {
    guard response.count >= 2 else {
        throw PhysicalCardReadError(reason: .invalidCardData)
    }
    let tail = Array(response.suffix(2))
    return (Int(tail[0]) << 8) | Int(tail[1])
}

extension CardTransport {
    func selectFile(_ id: Int) throws {
        let res = try exchange(Data([0x00, 0xA4, 0x02, 0x0C, 0x02, UInt8((id >> 8) & 0xFF), UInt8(id & 0xFF)]))
        if try statusWord(of: res) != statusOK {
            throw PhysicalCardReadError(reason: .invalidCardData)
        }
    }

    func selectApplication(_ aid: Data) throws {
        var cmd = Data([0x00, 0xA4, 0x04, 0x0C, UInt8(aid.count)])
        cmd.append(aid)
        let res = try exchange(cmd)
        if try statusWord(of: res) != statusOK {
            throw PhysicalCardReadError(reason: .wrongCard)
        }
    }

    func verifyPin(_ pin: String, reference: UInt8 = 0x80, pinNumber: Int? = nil) throws {
        var pinBytes = Array(pin.utf8)
        defer { secureZeroize(&pinBytes) }
        var cmd = Data([0x00, 0x20, 0x00, reference, UInt8(pinBytes.count)])
        cmd.append(contentsOf: pinBytes)
        defer { secureZeroize(&cmd) }
        let res = try exchange(cmd)
        let sw = try statusWord(of: res)
        if sw == statusOK {
            return
        } else if sw == 0x6983 || sw == 0x6984 || sw == 0x63C0 {
            throw PhysicalCardReadError(reason: .pinBlocked, failedPinNumber: pinNumber)
        } else if (sw & 0xFFF0) == 0x63C0 {
            throw PhysicalCardReadError(reason: .incorrectPin, remainingAttempts: sw & 0x0F, failedPinNumber: pinNumber)
        } else if sw == 0x6300 {
            throw PhysicalCardReadError(reason: .incorrectPin, failedPinNumber: pinNumber)
        } else {
            throw PhysicalCardReadError(reason: .invalidCardData)
        }
    }

    func readBinary(shortFileId: Int? = nil, maxLength: Int = maxCardFile) throws -> Data {
        var result = Data()
        while true {
            let offset = result.count
            let high: UInt8 = (offset == 0 && shortFileId != nil)
                ? UInt8(0x80 | (shortFileId! & 0x1F))
                : UInt8((offset >> 8) & 0xFF)
            let low = UInt8(offset & 0xFF)
            var cmd = Data([0x00, 0xB0, high, low, 0x00])
            var response = try exchange(cmd)
            defer { secureZeroize(&response) }
            var requested = 256
            if (try statusWord(of: response) >> 8) == 0x6C, let le = response.last {
                cmd[4] = le
                requested = le == 0 ? 256 : Int(le)
                secureZeroize(&response)
                response = try exchange(cmd)
            }
            let sw = try statusWord(of: response)
            if sw == 0x6B00 && offset > 0 && response.count == 2 {
                return result
            }
            if sw != statusOK && sw != statusEndOfFile {
                throw PhysicalCardReadError(reason: .invalidCardData)
            }
            let length = response.count - 2
            if length > requested || offset + length > maxLength {
                throw PhysicalCardReadError(reason: .invalidCardData)
            }
            result.append(response.prefix(length))
            if sw == statusEndOfFile || length < requested {
                return result
            }
        }
    }
}

public struct JapaneseCardReadResult: Sendable {
    public let attributes: PhysicalCardData
    public let portraitData: Data?
}

public func readJapaneseCard(
    kind: PhysicalCardKind,
    pin: String?,
    card: CardTransport,
    includePortrait: Bool = false,
    licencePin2: String? = nil,
    includeIndividualNumber: Bool = false,
    myNumberInputPin: String? = nil
) throws -> JapaneseCardReadResult {
    try readJapaneseCard(
        kind: kind, pin: pin, card: card,
        includePortrait: includePortrait, licencePin2: licencePin2,
        includeIndividualNumber: includeIndividualNumber, myNumberInputPin: myNumberInputPin,
        forPersonalWallet: false
    )
}

func readJapaneseCard(
    kind: PhysicalCardKind,
    pin: String?,
    card: CardTransport,
    includePortrait: Bool,
    licencePin2: String? = nil,
    includeIndividualNumber: Bool,
    myNumberInputPin: String? = nil,
    forPersonalWallet: Bool
) throws -> JapaneseCardReadResult {
    guard kind.acceptsAccessCode(
        pin,
        includePortrait: includePortrait,
        licencePin2: licencePin2,
        includeIndividualNumber: includeIndividualNumber,
        myNumberInputPin: myNumberInputPin,
        forPersonalWallet: forPersonalWallet
    ) else {
        throw PhysicalCardReadError(reason: .invalidAccessCode)
    }

    var myNumberInputPinAvailable: Bool? = nil
    var individualNumber: String?
    var rawBytes = Data()
    defer { secureZeroize(&rawBytes) }
    let useCodeB = includePortrait && !forPersonalWallet
    switch kind {
    case .myNumberCard:
        try card.selectApplication(Data([0xD3, 0x92, 0x10, 0x00, 0x31, 0x00, 0x01, 0x01, 0x04, 0x08]))
        if useCodeB {
            try card.verifyPin(pin!, reference: 0x95)
        } else {
            try card.selectFile(0x0011)
            try card.verifyPin(pin!)
            myNumberInputPinAvailable = true
        }
        rawBytes = try card.readBinary(shortFileId: 2)
        if includeIndividualNumber || (forPersonalWallet && includePortrait) {
            if useCodeB {
                try card.selectFile(0x0011)
                try card.verifyPin(myNumberInputPin!)
                myNumberInputPinAvailable = true
            }
            var numberFile = try card.readBinary(shortFileId: 1, maxLength: 256)
            defer { secureZeroize(&numberFile) }
            individualNumber = try parseMyNumberIndividualNumber(numberFile)
        } else if useCodeB {
            myNumberInputPinAvailable = try probeMyNumberInputPinAvailability(card: card)
        }

    case .drivingLicence:
        let df1 = licenceAid(1)
        try card.selectApplication(df1)
        try selectLicenceMasterFile(card)
        if pin == nil {
            try card.selectFile(0x000A)
            let ef0a = try card.readBinary()
            if ef0a != Data([0x05, 0x01, 0x00]) {
                throw PhysicalCardReadError(reason: .pinRequired)
            }
        }
        try card.selectFile(1)
        try card.verifyPin(pin ?? "****", pinNumber: 1)
        try card.selectApplication(df1)
        try card.selectFile(1)
        rawBytes = try card.readBinary()

    case .passport:
        throw PhysicalCardReadError(reason: .invalidCardData)
    }

    let attributes: PhysicalCardData = switch kind {
    case .myNumberCard:
        try parseMyNumberAttributes(
            rawBytes,
            myNumberInputPinAvailable: myNumberInputPinAvailable,
            individualNumber: includeIndividualNumber ? individualNumber : nil
        )
    case .drivingLicence:
        try parseDrivingLicenceAttributes(rawBytes)
    case .passport:
        throw PhysicalCardReadError(reason: .invalidCardData)
    }

    attributes.isPersonalWalletCopy = forPersonalWallet
    let portrait: Data?
    if includePortrait {
        switch kind {
        case .myNumberCard:
            if forPersonalWallet {
                guard let individualNumber else { throw PhysicalCardReadError(reason: .invalidCardData) }
                portrait = try readMyNumberPortrait(card: card, code: individualNumber, useCodeA: true)
            } else {
                portrait = try readMyNumberPortrait(card: card, code: pin!)
            }
        case .drivingLicence:
            portrait = try readLicencePortrait(card: card, pin2: licencePin2 ?? "****")
        case .passport:
            portrait = nil
        }
        attributes.portraitData = portrait
    } else {
        portrait = nil
    }

    return JapaneseCardReadResult(attributes: attributes, portraitData: portrait)
}

/// Read-only ISO 7816-4 status check of EF0011 (4-digit input-support PIN) inside the already-selected
/// My Number Card input-support application. Sends an empty VERIFY (00 20 00 80) which never decrements
/// the retry counter. Returns false when disabled/blocked (e.g. face-auth My Number Card), true when active,
/// or nil if undetermined.
private func probeMyNumberInputPinAvailability(card: CardTransport) throws -> Bool? {
    let selectSw: Int
    do {
        let res = try card.exchange(Data([0x00, 0xA4, 0x02, 0x0C, 0x02, 0x00, 0x11]))
        selectSw = try statusWord(of: res)
    } catch let err as PhysicalCardReadError where err.reason == .invalidCardData {
        return nil
    }
    switch selectSw {
    case statusOK:
        break
    case 0x6A82, 0x6983, 0x6984:
        return false
    default:
        return nil
    }

    let statusSw: Int
    do {
        let res = try card.exchange(Data([0x00, 0x20, 0x00, 0x80]))
        statusSw = try statusWord(of: res)
    } catch let err as PhysicalCardReadError where err.reason == .invalidCardData {
        return nil
    }
    if statusSw == 0x63C0 || statusSw == 0x6983 || statusSw == 0x6984 {
        return false
    }
    if statusSw == statusOK || ((statusSw & 0xFFF0) == 0x63C0 && (statusSw & 0x0F) > 0) {
        return true
    }
    return nil
}

private func licenceAid(_ file: UInt8) -> Data {
    Data([0xA0, 0x00, 0x00, 0x02, 0x31, file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
}

private func selectLicenceMasterFile(_ card: CardTransport) throws {
    let res = try card.exchange(Data([0x00, 0xA4, 0x00, 0x00]))
    if try statusWord(of: res) != statusOK {
        throw PhysicalCardReadError(reason: .invalidCardData)
    }
}

private func readMyNumberPortrait(card: CardTransport, code: String, useCodeA: Bool = false) throws -> Data? {
    // EF0013 is the Code A credential for the front and back. Request only the front.
    try card.selectApplication(Data([0xD3, 0x92, 0x10, 0x00, 0x31, 0x00, 0x01, 0x01, 0x04, 0x02]))
    try card.selectFile(useCodeA ? 0x0013 : 0x0012)
    do {
        try card.verifyPin(code)
    } catch let error as PhysicalCardReadError where useCodeA && (error.reason == .incorrectPin || error.reason == .pinBlocked) {
        throw PhysicalCardReadError(reason: .invalidCardData)
    }
    try card.selectFile(2)
    var raw = try card.readBinary(maxLength: 16_384)
    defer { secureZeroize(&raw) }
    return try extractPortrait(from: raw, photoTag: 0xDF27, maxSize: 12_288)
}

private func readLicencePortrait(card: CardTransport, pin2: String) throws -> Data? {
    try selectLicenceMasterFile(card)
    try card.selectFile(2)
    try card.verifyPin(pin2, pinNumber: 2)
    try card.selectApplication(licenceAid(2))
    try card.selectFile(1)
    var raw = try card.readBinary()
    defer { secureZeroize(&raw) }
    return try extractPortrait(from: raw, photoTag: 0x5F40, maxSize: 2000)
}

private func extractPortrait(from data: Data, photoTag: Int, maxSize: Int) throws -> Data? {
    var result: Data?
    let fields = try photoTag == 0xDF27 ? myNumberFileValue(data, tag: 0x20) : 0..<data.count
    try readTlv(data, start: fields.lowerBound, end: fields.upperBound, berTags: true) { tag, from, to in
        if tag == photoTag {
            if result != nil || (to - from) > maxSize {
                throw PhysicalCardReadError(reason: .invalidCardData)
            }
            if to > from {
                result = data.subdata(in: from..<to)
            }
        }
    }
    return result
}

private func isValidGregorianDate(year: Int, month: Int, day: Int) -> Bool {
    guard (1...12).contains(month), (1...31).contains(day) else { return false }
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(secondsFromGMT: 0)!
    var comps = DateComponents()
    comps.year = year
    comps.month = month
    comps.day = day
    guard let date = calendar.date(from: comps) else { return false }
    let roundtrip = calendar.dateComponents([.year, .month, .day], from: date)
    return roundtrip.year == year && roundtrip.month == month && roundtrip.day == day
}

func readTlv(
    _ rawData: Data,
    start: Int,
    end: Int,
    berTags: Bool,
    depth: Int = 0,
    visit: (_ tag: Int, _ from: Int, _ to: Int) throws -> Void
) throws {
    if depth > 4 {
        throw PhysicalCardReadError(reason: .invalidCardData)
    }
    let data = rawData.startIndex == 0 ? rawData : Data(rawData)
    var pos = start
    while pos < end {
        let first = Int(data[pos])
        pos += 1
        if first == 0 || (first == 0xFF && (!berTags || pos == end || data[pos] == 0xFF)) {
            continue
        }
        var tag = first
        if berTags && (first & 0x1F) == 0x1F {
            if pos >= end { throw PhysicalCardReadError(reason: .invalidCardData) }
            let second = Int(data[pos])
            pos += 1
            if (second & 0x80) != 0 { throw PhysicalCardReadError(reason: .invalidCardData) }
            tag = (first << 8) | second
        }
        if pos >= end { throw PhysicalCardReadError(reason: .invalidCardData) }
        var length = Int(data[pos])
        pos += 1
        if length >= 0x80 {
            let count = length & 0x7F
            if count < 1 || count > 2 || pos + count > end {
                throw PhysicalCardReadError(reason: .invalidCardData)
            }
            length = 0
            for _ in 0..<count {
                length = (length << 8) | Int(data[pos])
                pos += 1
            }
        }
        if length > end - pos {
            throw PhysicalCardReadError(reason: .invalidCardData)
        }
        let next = pos + length
        if berTags && (first & 0x20) != 0 {
            try readTlv(data, start: pos, end: next, berTags: true, depth: depth + 1, visit: visit)
        } else {
            try visit(tag, pos, next)
        }
        pos = next
    }
}

// My Number files can contain FF/00 filler after their outer BER-TLV object.
private func myNumberFileValue(_ data: Data, tag: UInt8) throws -> Range<Int> {
    guard data.count >= 2, data[0] == 0xFF, data[1] == tag else { return 0..<data.count }
    guard data.count >= 3 else { throw PhysicalCardReadError(reason: .invalidCardData) }

    var start = 3
    var length = Int(data[2])
    if length >= 0x80 {
        let lengthBytes = length & 0x7F
        guard (1...2).contains(lengthBytes), start + lengthBytes <= data.count else {
            throw PhysicalCardReadError(reason: .invalidCardData)
        }
        length = 0
        for _ in 0..<lengthBytes {
            length = (length << 8) | Int(data[start])
            start += 1
        }
    }
    let end = start + length
    guard end <= data.count, data[end...].allSatisfy({ $0 == 0 || $0 == 0xFF }) else {
        throw PhysicalCardReadError(reason: .invalidCardData)
    }
    return start..<end
}

func parseMyNumberIndividualNumber(_ rawData: Data) throws -> String {
    let data = rawData.startIndex == 0 ? rawData : Data(rawData)
    let value = try myNumberFileValue(data, tag: 0x10)
    if value.count == 12 && data[value].allSatisfy({ (0x30...0x39).contains($0) }) {
        return String(decoding: data[value], as: UTF8.self)
    }
    var digits: String?
    func accept(_ from: Int, _ to: Int) throws {
        guard to - from == 12 else { return }
        let field = data[from..<to]
        guard digits == nil, field.allSatisfy({ (0x30...0x39).contains($0) }) else {
            throw PhysicalCardReadError(reason: .invalidCardData)
        }
        digits = String(decoding: field, as: UTF8.self)
    }
    try readTlv(data, start: value.lowerBound, end: value.upperBound, berTags: true) { tag, from, to in
        switch tag {
        case 0x10:
            if to - from == 12 {
                try accept(from, to)
            } else {
                try readTlv(data, start: from, end: to, berTags: true, depth: 1) { innerTag, innerFrom, innerTo in
                    if innerTag == 0x01 || innerTag == 0xDF11 {
                        try accept(innerFrom, innerTo)
                    }
                }
            }
        case 0x01, 0xDF11:
            try accept(from, to)
        default:
            break
        }
    }
    guard let digits else { throw PhysicalCardReadError(reason: .invalidCardData) }
    return digits
}

func parseMyNumberAttributes(
    _ rawData: Data,
    myNumberInputPinAvailable: Bool? = nil,
    individualNumber: String? = nil
) throws -> PhysicalCardData {
    let data = rawData.startIndex == 0 ? rawData : Data(rawData)
    var name: String?
    var birth: String?
    var address: String?
    var sex: String?

    let fields = try myNumberFileValue(data, tag: 0x20)
    try readTlv(data, start: fields.lowerBound, end: fields.upperBound, berTags: true) { tag, from, to in
        switch tag {
        case 0xDF22:
            guard let s = String(data: data.subdata(in: from..<to), encoding: .utf8) else {
                throw PhysicalCardReadError(reason: .invalidCardData)
            }
            name = s.trimmingCharacters(in: .whitespacesAndNewlines)
        case 0xDF23:
            guard let s = String(data: data.subdata(in: from..<to), encoding: .utf8) else {
                throw PhysicalCardReadError(reason: .invalidCardData)
            }
            let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
            address = trimmed.isEmpty ? nil : trimmed
        case 0xDF24:
            if to - from >= 8,
               let raw = String(data: data.subdata(in: from..<(from + 8)), encoding: .ascii),
               raw.count == 8,
               raw.allSatisfy({ $0 >= "0" && $0 <= "9" }),
               let y = Int(raw.prefix(4)),
               let m = Int(raw.dropFirst(4).prefix(2)),
               let d = Int(raw.dropFirst(6).prefix(2)),
               isValidGregorianDate(year: y, month: m, day: d)
            {
                birth = String(format: "%04d-%02d-%02d", y, m, d)
            }
        case 0xDF25:
            if from < to {
                switch data[from] {
                case 0x31: sex = "M"
                case 0x32: sex = "F"
                case 0x33: sex = "X"
                default: sex = nil
                }
            }
        default:
            break
        }
    }

    guard let validName = name, !validName.isEmpty, let validBirth = birth else {
        throw PhysicalCardReadError(reason: .invalidCardData)
    }
    return PhysicalCardData(
        kind: .myNumberCard,
        name: validName,
        dateOfBirth: validBirth,
        address: address,
        sex: sex,
        myNumberInputPinAvailable: myNumberInputPinAvailable,
        individualNumber: individualNumber
    )
}

private func licenceText(_ data: Data, from: Int, to: Int) throws -> String {
    guard (to - from) % 2 == 0 else {
        throw PhysicalCardReadError(reason: .invalidCardData)
    }
    var euc = Data()
    defer { secureZeroize(&euc) }
    var i = from
    while i < to {
        let row = data[i]
        let cell = data[i + 1]
        i += 2
        if row == 0xFF && ((cell >= 0xF1 && cell <= 0xF7) || cell == 0xFA) {
            euc.append(0x3F) // '?'
        } else if (row >= 0x21 && row <= 0x7E) && (cell >= 0x21 && cell <= 0x7E) {
            euc.append(row | 0x80)
            euc.append(cell | 0x80)
        } else {
            throw PhysicalCardReadError(reason: .invalidCardData)
        }
    }
    guard let decoded = String(data: euc, encoding: .japaneseEUC) else {
        throw PhysicalCardReadError(reason: .invalidCardData)
    }
    return decoded.trimmingCharacters(in: .whitespacesAndNewlines)
}

private func licenceDate(_ data: Data, from: Int, to: Int) -> String? {
    guard to - from == 7,
          let raw = String(data: data.subdata(in: from..<to), encoding: .ascii),
          raw.count == 7,
          raw.allSatisfy({ $0 >= "0" && $0 <= "9" })
    else { return nil }
    let yyStr = String(raw.dropFirst(1).prefix(2))
    guard yyStr != "00", let yy = Int(yyStr),
          let mm = Int(raw.dropFirst(3).prefix(2)),
          let dd = Int(raw.dropFirst(5).prefix(2))
    else { return nil }
    let yearBase: Int
    switch raw.first {
    case "1": yearBase = 1867
    case "2": yearBase = 1911
    case "3": yearBase = 1925
    case "4": yearBase = 1988
    case "5": yearBase = 2018
    default: return nil
    }
    let year = yearBase + yy
    guard isValidGregorianDate(year: year, month: mm, day: dd) else { return nil }
    return String(format: "%04d-%02d-%02d", year, mm, dd)
}

func parseDrivingLicenceAttributes(_ rawData: Data) throws -> PhysicalCardData {
    let data = rawData.startIndex == 0 ? rawData : Data(rawData)
    var name: String?
    var birth: String?
    var address: String?
    var expiry: String?

    try readTlv(data, start: 0, end: data.count, berTags: false) { tag, from, to in
        switch tag {
        case 0x12: name = try licenceText(data, from: from, to: to)
        case 0x16: birth = licenceDate(data, from: from, to: to)
        case 0x17:
            let addr = try licenceText(data, from: from, to: to)
            address = addr.isEmpty ? nil : addr
        case 0x1B: expiry = licenceDate(data, from: from, to: to)
        default: break
        }
    }

    guard let validName = name, !validName.isEmpty, let validBirth = birth else {
        throw PhysicalCardReadError(reason: .invalidCardData)
    }
    return PhysicalCardData(
        kind: .drivingLicence,
        name: validName,
        dateOfBirth: validBirth,
        address: address,
        expiryDate: expiry
    )
}
