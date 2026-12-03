// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

/// Platform PRF provider used to derive the encryption key for `PhysicalCardVaultStore`.
/// On iOS 18+ with Associated Domains (`send.sorane.dev`), supply an `AuthenticationServices`
/// passkey PRF implementation.
public protocol PortraitVaultPrfProvider: Sendable {
    func createCredential() async throws -> String
    func evaluatePrf(credentialId: String) async throws -> Data
}

public enum PhysicalCardVaultError: Error, Equatable, LocalizedError {
    case prfUnavailable
    case promptCancelled
    case importNotEligible(CardImportDecision)
    case missingPassportEvidence
    case invalidDocumentKind
    case ioFailed(String)

    public var errorDescription: String? {
        switch self {
        case .prfUnavailable:
            return "A PRF-capable passkey is required."
        case .promptCancelled:
            return "Cancelled the passkey operation."
        case .importNotEligible:
            return "Local My Number Card saving is only for users whose device or card does not support カード代替電磁的記録."
        case .missingPassportEvidence:
            return "Passport chip evidence is required to save passport data."
        case .invalidDocumentKind:
            return "Unsupported document kind for portrait storage."
        case let .ioFailed(message):
            return "Vault storage I/O failed: \(message)"
        }
    }
}

public struct SavedPhysicalCards: Sendable {
    public let portraits: [PhysicalCardKind: Data]
    public let passport: PhysicalCardData?

    public init(portraits: [PhysicalCardKind: Data], passport: PhysicalCardData?) {
        self.portraits = portraits
        self.passport = passport
    }
}

/// Wire-compatible local encrypted vault (`SPV1` / `SPV2`) matching Android `PasskeyPortraitStore.kt`,
/// enforcing the hybrid `PhysicalCardImportPolicy` for My Number Card while keeping driving licence
/// and passport storage unrestricted.
public actor PhysicalCardVaultStore {
    private let fileURL: URL
    private let prfProvider: PortraitVaultPrfProvider
    private let deviceSupportProvider: @Sendable () -> CardSubstituteDeviceSupport
    private let nowProvider: @Sendable () -> Date

    public init(
        fileURL: URL,
        prfProvider: PortraitVaultPrfProvider,
        deviceSupportProvider: @escaping @Sendable () -> CardSubstituteDeviceSupport = {
            PhysicalCardImportPolicy.detectCurrentDeviceSupport()
        },
        nowProvider: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.fileURL = fileURL
        self.prfProvider = prfProvider
        self.deviceSupportProvider = deviceSupportProvider
        self.nowProvider = nowProvider
    }

    public nonisolated func checkImportEligibility(
        kind: PhysicalCardKind,
        cardData: PhysicalCardData? = nil,
        userAttestedCardSubstituteUnavailable: Bool = false
    ) -> CardImportDecision {
        PhysicalCardImportPolicy.evaluate(
            kind: kind,
            deviceSupport: deviceSupportProvider(),
            cardData: cardData,
            userAttestedUnavailable: userAttestedCardSubstituteUnavailable,
            today: nowProvider()
        )
    }

    public func savePortrait(
        kind: PhysicalCardKind,
        portraitData: Data,
        cardData: PhysicalCardData? = nil,
        userAttestedCardSubstituteUnavailable: Bool = false
    ) async throws {
        guard kind != .passport else {
            throw PhysicalCardVaultError.invalidDocumentKind
        }
        let decision = checkImportEligibility(
            kind: kind,
            cardData: cardData,
            userAttestedCardSubstituteUnavailable: userAttestedCardSubstituteUnavailable
        )
        guard decision.allowed else {
            throw PhysicalCardVaultError.importNotEligible(decision)
        }
        _ = try await accessVault(create: true) { credentialId, prf, records in
            records[kind] = portraitData
            let sealed = try PortraitVaultCipher.seal(credentialId: credentialId, prf: prf, photos: records)
            try writeVault(sealed)
        }
    }

    public func savePassport(_ passport: PhysicalCardData) async throws {
        guard let evidence = passport.passportEvidence else {
            throw PhysicalCardVaultError.missingPassportEvidence
        }
        _ = try await accessVault(create: true) { credentialId, prf, records in
            records[.passport] = evidence
            let sealed = try PortraitVaultCipher.seal(credentialId: credentialId, prf: prf, photos: records)
            try writeVault(sealed)
        }
    }

    public func loadCards() async throws -> SavedPhysicalCards {
        let loaded = try await accessVault(create: false) { _, _, records -> SavedPhysicalCards in
            let portraits = records.filter { $0.key != .passport }
            let passport: PhysicalCardData?
            if let cbor = records[.passport] {
                let dg1 = try inspectPassportEvidence(cbor: cbor)
                passport = PhysicalCardData(
                    kind: .passport,
                    name: dg1.name,
                    dateOfBirth: dg1.birthDate,
                    sex: dg1.sex,
                    nationality: dg1.nationality,
                    expiryDate: dg1.expiryDate
                )
            } else {
                passport = nil
            }
            return SavedPhysicalCards(portraits: portraits, passport: passport)
        }
        return loaded ?? SavedPhysicalCards(portraits: [:], passport: nil)
    }

    public func delete(kind: PhysicalCardKind) async throws {
        _ = try await accessVault(create: false) { credentialId, prf, records in
            if records.removeValue(forKey: kind) != nil {
                let sealed = try PortraitVaultCipher.seal(credentialId: credentialId, prf: prf, photos: records)
                try writeVault(sealed)
            }
        }
    }

    private func accessVault<T>(
        create: Bool,
        operation: (_ credentialId: String, _ prf: Data, _ records: inout [PhysicalCardKind: Data]) throws -> T
    ) async throws -> T? {
        let envelope = try readVault()
        if envelope == nil && !create {
            return nil
        }
        let credentialId: String
        if let existing = envelope?.credentialId {
            credentialId = existing
        } else {
            credentialId = try await prfProvider.createCredential()
        }
        var prf = try await prfProvider.evaluatePrf(credentialId: credentialId)
        defer {
            if !prf.isEmpty {
                prf.resetBytes(in: 0..<prf.count)
            }
        }
        guard prf.count == 32 else {
            throw PhysicalCardVaultError.prfUnavailable
        }
        var records: [PhysicalCardKind: Data]
        if let envelope {
            records = try PortraitVaultCipher.open(envelope: envelope, prf: prf)
        } else {
            records = [:]
        }
        defer {
            for key in records.keys {
                if var data = records[key], !data.isEmpty {
                    data.resetBytes(in: 0..<data.count)
                }
            }
            records.removeAll()
        }
        return try operation(credentialId, prf, &records)
    }

    private func readVault() throws -> PortraitVaultCipher.Envelope? {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return nil
        }
        let raw: Data
        do {
            raw = try Data(contentsOf: fileURL)
        } catch {
            throw PhysicalCardVaultError.ioFailed(error.localizedDescription)
        }
        return try PortraitVaultCipher.parse(raw)
    }

    private func writeVault(_ bytes: Data) throws {
        do {
            let dir = fileURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            #if os(iOS)
            try bytes.write(to: fileURL, options: [.atomic, .completeFileProtection])
            #else
            try bytes.write(to: fileURL, options: [.atomic])
            #endif
            var mutableURL = fileURL
            var resourceValues = URLResourceValues()
            resourceValues.isExcludedFromBackup = true
            try? mutableURL.setResourceValues(resourceValues)
        } catch {
            throw PhysicalCardVaultError.ioFailed(error.localizedDescription)
        }
    }
}
