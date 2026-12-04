// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

/// Baseline device capability estimate for Japan's My Number Card attribute credential
/// ("カード代替電磁的記録" in Apple Wallet / iPhone My Number Card).
public enum CardSubstituteDeviceSupport: String, Equatable, Sendable {
    /// Device lacks baseline OS/hardware requirements (iOS 18.5+ on iPhone XS or newer),
    /// so カード代替電磁的記録 is unavailable on this device.
    case unsupported = "UNSUPPORTED"

    /// Device meets baseline OS/hardware prerequisites, though card-level restrictions
    /// (e.g. under 15, face-auth card, or no signing certificate) may still prevent use.
    case mayBeSupported = "MAY_BE_SUPPORTED"
}

public enum CardImportEligibilityReason: String, Equatable, Sendable {
    /// Driving licences and passports are open for local import to everyone.
    case alwaysAllowedDocument = "ALWAYS_ALLOWED_DOCUMENT"

    /// Device does not support カード代替電磁的記録 (e.g. iOS < 18.5, pre-iPhone XS, or non-iPhone).
    case deviceUnsupported = "DEVICE_UNSUPPORTED"

    /// Card holder is under 15 years old (signing certificate is not issued).
    case cardHolderUnder15 = "CARD_HOLDER_UNDER_15"

    /// My Number Card 4-digit input-support PIN is disabled or locked (e.g. face-auth card).
    case faceAuthOrPinDisabledCard = "FACE_AUTH_OR_PIN_DISABLED_CARD"

    /// User explicitly attested that カード代替電磁的記録 is unavailable on their device or card.
    case userAttestedUnavailable = "USER_ATTESTED_UNAVAILABLE"

    /// User explicitly opted in to store the 12-digit Individual Number (個人番号) locally for
    /// statutory submission scenarios not covered by カード代替電磁的記録.
    case individualNumberSubmissionOptIn = "INDIVIDUAL_NUMBER_SUBMISSION_OPT_IN"

    /// Device may support カード代替電磁的記録 and neither automatic exemption nor attestation applies.
    case requiresAttestation = "REQUIRES_ATTESTATION"
}

public struct CardImportDecision: Equatable, Sendable {
    public let allowed: Bool
    public let reason: CardImportEligibilityReason
    public let requiresUserAttestation: Bool

    public init(allowed: Bool, reason: CardImportEligibilityReason, requiresUserAttestation: Bool) {
        self.allowed = allowed
        self.reason = reason
        self.requiresUserAttestation = requiresUserAttestation
    }
}

/// Hybrid local-import eligibility policy matching Android `PhysicalCardImportPolicy.kt`:
/// - Driving licence and electronic passport: unrestricted for all users.
/// - My Number Card: automatically allowed when the device or card clearly cannot use
///   カード代替電磁的記録 (e.g. unsupported OS/model, under-15 card, or face-auth / PIN-disabled card),
///   or when explicitly storing the 12-digit Individual Number for statutory submission workflows;
///   otherwise requires explicit user attestation.
public enum PhysicalCardImportPolicy {
    private static let minIosMajor = 18
    private static let minIosMinor = 5
    /// `iPhone11,2` / `iPhone11,4` / `iPhone11,6` (iPhone XS / XS Max) and `iPhone11,8` (iPhone XR).
    private static let minIPhoneModelMajor = 11
    private static let minSigningCertAgeYears = 15

    public static func detectCurrentDeviceSupport() -> CardSubstituteDeviceSupport {
        #if os(iOS) && !targetEnvironment(macCatalyst)
        let version = ProcessInfo.processInfo.operatingSystemVersion
        let rawId = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] ?? currentHardwareIdentifier()
        let isIPhone = rawId.map { !$0.hasPrefix("iPad") && !$0.hasPrefix("iPod") } ?? true
        return evaluateIosDeviceSupport(
            isIPhone: isIPhone,
            osMajor: version.majorVersion,
            osMinor: version.minorVersion,
            hardwareIdentifier: rawId
        )
        #else
        return .unsupported
        #endif
    }

    public static func evaluateIosDeviceSupport(
        isIPhone: Bool,
        osMajor: Int,
        osMinor: Int,
        hardwareIdentifier: String? = nil
    ) -> CardSubstituteDeviceSupport {
        guard isIPhone else { return .unsupported }
        let meetsOs = osMajor > minIosMajor || (osMajor == minIosMajor && osMinor >= minIosMinor)
        guard meetsOs else { return .unsupported }

        if let id = hardwareIdentifier {
            if id.hasPrefix("iPad") || id.hasPrefix("iPod") {
                return .unsupported
            }
            if id.hasPrefix("iPhone") {
                let suffix = id.dropFirst("iPhone".count)
                let majorPart = suffix.split(separator: ",").first
                if let majorStr = majorPart, let major = Int(majorStr), major < minIPhoneModelMajor {
                    return .unsupported
                }
            }
        }
        return .mayBeSupported
    }

    public static func isUnder15(
        dateOfBirthIso: String,
        today: Date = Date(),
        calendar: Calendar = Self.utcGregorianCalendar()
    ) -> Bool {
        let parts = dateOfBirthIso.split(separator: "-")
        guard parts.count == 3,
              parts[0].count == 4, parts[1].count == 2, parts[2].count == 2,
              let year = Int(parts[0]),
              let month = Int(parts[1]),
              let day = Int(parts[2])
        else {
            return false
        }
        var dobComps = DateComponents()
        dobComps.year = year
        dobComps.month = month
        dobComps.day = day
        guard let dob = calendar.date(from: dobComps) else { return false }
        let roundtrip = calendar.dateComponents([.year, .month, .day], from: dob)
        guard roundtrip.year == year, roundtrip.month == month, roundtrip.day == day else {
            return false
        }
        guard let fifteenthBirthday = calendar.date(byAdding: .year, value: minSigningCertAgeYears, to: dob) else {
            return false
        }
        let todayStart = calendar.startOfDay(for: today)
        let fifteenthStart = calendar.startOfDay(for: fifteenthBirthday)
        return todayStart < fifteenthStart
    }

    public static func evaluate(
        kind: PhysicalCardKind,
        deviceSupport: CardSubstituteDeviceSupport,
        cardData: PhysicalCardData? = nil,
        userAttestedUnavailable: Bool = false,
        today: Date = Date(),
        calendar: Calendar = Self.utcGregorianCalendar(),
        forIndividualNumberSubmission: Bool = false
    ) -> CardImportDecision {
        if kind != .myNumberCard {
            return CardImportDecision(
                allowed: true,
                reason: .alwaysAllowedDocument,
                requiresUserAttestation: false
            )
        }
        if deviceSupport == .unsupported {
            return CardImportDecision(
                allowed: true,
                reason: .deviceUnsupported,
                requiresUserAttestation: false
            )
        }
        if let cardData, cardData.kind == .myNumberCard {
            if isUnder15(dateOfBirthIso: cardData.dateOfBirth, today: today, calendar: calendar) {
                return CardImportDecision(
                    allowed: true,
                    reason: .cardHolderUnder15,
                    requiresUserAttestation: false
                )
            }
            if cardData.myNumberInputPinAvailable == false {
                return CardImportDecision(
                    allowed: true,
                    reason: .faceAuthOrPinDisabledCard,
                    requiresUserAttestation: false
                )
            }
        }
        if forIndividualNumberSubmission, let num = cardData?.individualNumber, !num.isEmpty {
            return CardImportDecision(
                allowed: true,
                reason: .individualNumberSubmissionOptIn,
                requiresUserAttestation: false
            )
        }
        if userAttestedUnavailable {
            return CardImportDecision(
                allowed: true,
                reason: .userAttestedUnavailable,
                requiresUserAttestation: false
            )
        }
        return CardImportDecision(
            allowed: false,
            reason: .requiresAttestation,
            requiresUserAttestation: true
        )
    }

    public static func utcGregorianCalendar() -> Calendar {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0)!
        return cal
    }

    private static func currentHardwareIdentifier() -> String? {
        var sysinfo = utsname()
        uname(&sysinfo)
        let bytes = Mirror(reflecting: sysinfo.machine).children.compactMap { $0.value as? Int8 }.prefix { $0 != 0 }
        guard !bytes.isEmpty else { return nil }
        return String(bytes: bytes.map { UInt8(bitPattern: $0) }, encoding: .utf8)
    }
}
