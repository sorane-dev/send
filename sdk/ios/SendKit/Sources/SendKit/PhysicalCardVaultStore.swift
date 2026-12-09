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
    case incompleteMyNumberCard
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
        case .incompleteMyNumberCard:
            return "4桁の暗証番号で、顔写真と個人番号を含むカード情報を再度読み取ってください。"
        case .missingPassportEvidence:
            return "Passport chip evidence is required to save passport data."
        case .invalidDocumentKind:
            return "Unsupported document kind for portrait storage."
        case let .ioFailed(message):
            return "Vault storage I/O failed: \(message)"
        }
    }
}

public struct StoredCardSummary: Codable, Equatable, Sendable, Identifiable {
    public var id: PhysicalCardKind { kind }
    public let kind: PhysicalCardKind
    public let hasPortrait: Bool
    public let hasIndividualNumber: Bool
    public let hasPassportEvidence: Bool

    public init(
        kind: PhysicalCardKind,
        hasPortrait: Bool,
        hasIndividualNumber: Bool,
        hasPassportEvidence: Bool
    ) {
        self.kind = kind
        self.hasPortrait = hasPortrait
        self.hasIndividualNumber = hasIndividualNumber
        self.hasPassportEvidence = hasPassportEvidence
    }
}

public struct SavedCardProfile: Codable, Equatable, Sendable, Identifiable {
    public var id: PhysicalCardKind { kind }
    public let kind: PhysicalCardKind
    public let name: String?
    public let dateOfBirth: String?
    public let address: String?
    public let sex: String?
    public let nationality: String?
    public let expiryDate: String?
    public let individualNumber: String?
    public let portraitData: Data?
    public let hasPassportEvidence: Bool

    public init(
        kind: PhysicalCardKind,
        name: String? = nil,
        dateOfBirth: String? = nil,
        address: String? = nil,
        sex: String? = nil,
        nationality: String? = nil,
        expiryDate: String? = nil,
        individualNumber: String? = nil,
        portraitData: Data? = nil,
        hasPassportEvidence: Bool = false
    ) {
        self.kind = kind
        self.name = name
        self.dateOfBirth = dateOfBirth
        self.address = address
        self.sex = sex
        self.nationality = nationality
        self.expiryDate = expiryDate
        self.individualNumber = individualNumber
        self.portraitData = portraitData
        self.hasPassportEvidence = hasPassportEvidence
    }
}

public struct SavedPhysicalCards: Sendable {
    public let portraits: [PhysicalCardKind: Data]
    public let passport: PhysicalCardData?
    public let profiles: [PhysicalCardKind: SavedCardProfile]

    public init(
        portraits: [PhysicalCardKind: Data],
        passport: PhysicalCardData?,
        profiles: [PhysicalCardKind: SavedCardProfile] = [:]
    ) {
        self.portraits = portraits
        self.passport = passport
        self.profiles = profiles
    }
}

private struct VaultCardMetaEntry: Codable {
    let name: String
    let dateOfBirth: String
    let address: String?
    let sex: String?
    let nationality: String?
    let expiryDate: String?
    let individualNumber: String?
}

/// Wire-compatible local encrypted vault (`SPV1` / `SPV2` / `SPV3`) matching Android `PasskeyPortraitStore.kt`,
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
        userAttestedCardSubstituteUnavailable: Bool = false,
        forIndividualNumberSubmission: Bool = false
    ) -> CardImportDecision {
        PhysicalCardImportPolicy.evaluate(
            kind: kind,
            deviceSupport: deviceSupportProvider(),
            cardData: cardData,
            userAttestedUnavailable: userAttestedCardSubstituteUnavailable,
            today: nowProvider(),
            forIndividualNumberSubmission: forIndividualNumberSubmission
        )
    }

    public func savePortrait(
        kind: PhysicalCardKind,
        portraitData: Data,
        cardData: PhysicalCardData? = nil,
        userAttestedCardSubstituteUnavailable: Bool = false,
        forIndividualNumberSubmission: Bool = false
    ) async throws {
        guard kind != .passport else {
            throw PhysicalCardVaultError.invalidDocumentKind
        }
        if kind == .myNumberCard {
            guard let cardData, cardData.kind == kind, cardData.portraitData == portraitData else {
                throw PhysicalCardVaultError.incompleteMyNumberCard
            }
            try await saveCard(cardData)
            return
        }
        let decision = checkImportEligibility(
            kind: kind,
            cardData: cardData,
            userAttestedCardSubstituteUnavailable: userAttestedCardSubstituteUnavailable,
            forIndividualNumberSubmission: forIndividualNumberSubmission
        )
        guard decision.allowed else {
            throw PhysicalCardVaultError.importNotEligible(decision)
        }
        _ = try await accessVaultPayload(create: true) { credentialId, prf, payload in
            payload.records[kind] = portraitData
            var metaMap = decodeMetadataMap(payload.metadataJson)
            if let cardData {
                metaMap[kindKey(kind)] = makeMetaEntry(cardData)
            }
            var newMeta = encodeMetadataMap(metaMap)
            defer {
                if var m = newMeta, !m.isEmpty { m.resetBytes(in: 0..<m.count) }
            }
            let sealed = try PortraitVaultCipher.sealPayload(
                credentialId: credentialId,
                prf: prf,
                photos: payload.records,
                metadataJson: newMeta
            )
            try writeVault(sealed)
        }
    }

    public func saveCard(
        _ cardData: PhysicalCardData,
        userAttestedCardSubstituteUnavailable: Bool = false,
        forIndividualNumberSubmission: Bool = false
    ) async throws {
        if cardData.kind == .passport {
            try await savePassport(cardData)
            return
        }
        let portrait = cardData.portraitData
        if cardData.kind == .myNumberCard {
            guard cardData.isPersonalWalletCopy, cardData.individualNumber != nil, portrait?.isEmpty == false else {
                throw PhysicalCardVaultError.incompleteMyNumberCard
            }
        }
        let metadata = makeMetaEntry(cardData)
        _ = try await accessVaultPayload(create: true) { credentialId, prf, payload in
            if let portrait {
                payload.records[cardData.kind] = portrait
            }
            var metaMap = decodeMetadataMap(payload.metadataJson)
            metaMap[kindKey(cardData.kind)] = metadata
            var newMeta = encodeMetadataMap(metaMap)
            defer {
                if var m = newMeta, !m.isEmpty { m.resetBytes(in: 0..<m.count) }
            }
            let sealed = try PortraitVaultCipher.sealPayload(
                credentialId: credentialId,
                prf: prf,
                photos: payload.records,
                metadataJson: newMeta
            )
            try writeVault(sealed)
        }
    }

    public func savePassport(_ passport: PhysicalCardData) async throws {
        guard let evidence = passport.passportEvidence else {
            throw PhysicalCardVaultError.missingPassportEvidence
        }
        _ = try await accessVaultPayload(create: true) { credentialId, prf, payload in
            payload.records[.passport] = evidence
            let sealed = try PortraitVaultCipher.sealPayload(
                credentialId: credentialId,
                prf: prf,
                photos: payload.records,
                metadataJson: payload.metadataJson
            )
            try writeVault(sealed)
        }
    }

    public func loadCards() async throws -> SavedPhysicalCards {
        let loaded = try await accessVaultPayload(create: false) { _, _, payload -> SavedPhysicalCards in
            let portraits = payload.records.filter { $0.key != .passport }
            let passport: PhysicalCardData?
            if let cbor = payload.records[.passport] {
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
            let metaMap = decodeMetadataMap(payload.metadataJson)
            var profiles: [PhysicalCardKind: SavedCardProfile] = [:]
            for kind in [PhysicalCardKind.myNumberCard, PhysicalCardKind.drivingLicence] {
                let meta = metaMap[kindKey(kind)]
                let photo = portraits[kind]
                if meta != nil || photo != nil {
                    profiles[kind] = SavedCardProfile(
                        kind: kind,
                        name: meta?.name,
                        dateOfBirth: meta?.dateOfBirth,
                        address: meta?.address,
                        sex: meta?.sex,
                        nationality: meta?.nationality,
                        expiryDate: meta?.expiryDate,
                        individualNumber: meta?.individualNumber,
                        portraitData: photo
                    )
                }
            }
            if let passport {
                profiles[.passport] = SavedCardProfile(
                    kind: .passport,
                    name: passport.name,
                    dateOfBirth: passport.dateOfBirth,
                    sex: passport.sex,
                    nationality: passport.nationality,
                    expiryDate: passport.expiryDate,
                    portraitData: passport.portraitData,
                    hasPassportEvidence: true
                )
            }
            return SavedPhysicalCards(portraits: portraits, passport: passport, profiles: profiles)
        }
        return loaded ?? SavedPhysicalCards(portraits: [:], passport: nil, profiles: [:])
    }

    public func delete(kind: PhysicalCardKind) async throws {
        _ = try await accessVaultPayload(create: false) { credentialId, prf, payload in
            let removedBin = payload.records.removeValue(forKey: kind)
            var metaMap = decodeMetadataMap(payload.metadataJson)
            let removedMeta = metaMap.removeValue(forKey: kindKey(kind))
            if removedBin != nil || removedMeta != nil {
                var newMeta = encodeMetadataMap(metaMap)
                defer {
                    if var m = newMeta, !m.isEmpty { m.resetBytes(in: 0..<m.count) }
                }
                let sealed = try PortraitVaultCipher.sealPayload(
                    credentialId: credentialId,
                    prf: prf,
                    photos: payload.records,
                    metadataJson: newMeta
                )
                try writeVault(sealed)
            }
        }
    }

    private func kindKey(_ kind: PhysicalCardKind) -> String {
        switch kind {
        case .myNumberCard: return "MY_NUMBER_CARD"
        case .drivingLicence: return "DRIVING_LICENCE"
        case .passport: return "PASSPORT"
        }
    }

    private func makeMetaEntry(_ cardData: PhysicalCardData) -> VaultCardMetaEntry {
        VaultCardMetaEntry(
            name: cardData.name,
            dateOfBirth: cardData.dateOfBirth,
            address: cardData.address,
            sex: cardData.sex,
            nationality: cardData.nationality,
            expiryDate: cardData.expiryDate,
            individualNumber: cardData.individualNumber
        )
    }

    private func decodeMetadataMap(_ raw: Data?) -> [String: VaultCardMetaEntry] {
        guard let raw, !raw.isEmpty else { return [:] }
        return (try? JSONDecoder().decode([String: VaultCardMetaEntry].self, from: raw)) ?? [:]
    }

    private func encodeMetadataMap(_ map: [String: VaultCardMetaEntry]) -> Data? {
        guard !map.isEmpty else { return nil }
        return try? JSONEncoder().encode(map)
    }

    private func accessVaultPayload<T>(
        create: Bool,
        operation: (_ credentialId: String, _ prf: Data, _ payload: inout PortraitVaultCipher.VaultPayload) throws -> T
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
        var payload: PortraitVaultCipher.VaultPayload
        if let envelope {
            payload = try PortraitVaultCipher.openPayload(envelope: envelope, prf: prf)
        } else {
            payload = PortraitVaultCipher.VaultPayload()
        }
        defer {
            for key in payload.records.keys {
                if var data = payload.records[key], !data.isEmpty {
                    data.resetBytes(in: 0..<data.count)
                }
            }
            payload.records.removeAll()
            if var meta = payload.metadataJson, !meta.isEmpty {
                meta.resetBytes(in: 0..<meta.count)
            }
            payload.metadataJson = nil
        }
        return try operation(credentialId, prf, &payload)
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
