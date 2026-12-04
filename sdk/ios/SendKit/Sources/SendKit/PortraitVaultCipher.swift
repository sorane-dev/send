// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(Security)
import Security
#endif

public enum PortraitVaultError: Error, Equatable, LocalizedError {
    case invalidEnvelope
    case invalidPrf
    case invalidCredentialId
    case recordTooLarge
    case decryptionFailed
    case unsupportedPlatform

    public var errorDescription: String? {
        switch self {
        case .invalidEnvelope: return "Invalid PortraitVault envelope"
        case .invalidPrf: return "PRF must be 32 bytes"
        case .invalidCredentialId: return "Invalid credential ID"
        case .recordTooLarge: return "Record exceeds maximum allowed size"
        case .decryptionFailed: return "PortraitVault decryption/authentication failed"
        case .unsupportedPlatform: return "CryptoKit is required"
        }
    }
}

/// Wire-compatible encrypted vault (`SPV1` / `SPV2` / `SPV3`) for local portrait, card attributes,
/// optional Individual Number, and passport evidence storage, matching Android `PortraitVaultCipher.kt`.
public enum PortraitVaultCipher {
    public static let maxPhotoBytes = 5 * 1024 * 1024
    public static let maxPassportBytes = 2 * 1024 * 1024
    public static let maxMetadataBytes = 256 * 1024
    public static let maxFileBytes = 2 * maxPhotoBytes + maxPassportBytes + maxMetadataBytes + 4096

    private static let magicV1: UInt32 = 0x5350_5631 // SPV1
    private static let magicV2: UInt32 = 0x5350_5632 // SPV2
    private static let magicV3: UInt32 = 0x5350_5633 // SPV3
    private static let saltBytes = 32
    private static let nonceBytes = 12
    private static let tagBytes = 16
    private static let portraitKinds: [PhysicalCardKind] = [.myNumberCard, .drivingLicence]
    private static let info = Data("sorane.send.android.portrait-vault.aes256.v1".utf8)

    public struct Envelope: Sendable {
        public let magic: UInt32
        public let credentialId: String
        public let salt: Data
        public let nonce: Data
        public let headerSize: Int
        public let bytes: Data
    }

    public struct VaultPayload: Sendable {
        public var records: [PhysicalCardKind: Data]
        public var metadataJson: Data?

        public init(records: [PhysicalCardKind: Data] = [:], metadataJson: Data? = nil) {
            self.records = records
            self.metadataJson = metadataJson
        }
    }

    public static func validCredentialId(_ id: String) -> Bool {
        guard (1...1366).contains(id.count) else { return false }
        return id.allSatisfy {
            ($0 >= "0" && $0 <= "9") ||
            ($0 >= "A" && $0 <= "Z") ||
            ($0 >= "a" && $0 <= "z") ||
            $0 == "-" || $0 == "_"
        }
    }

    public static func parse(_ rawBytes: Data) throws -> Envelope {
        let bytes = rawBytes.startIndex == 0 ? rawBytes : Data(rawBytes)
        guard (1...maxFileBytes).contains(bytes.count), bytes.count >= 6 else {
            throw PortraitVaultError.invalidEnvelope
        }
        let magic = readUInt32BE(bytes, at: 0)
        guard magic == magicV1 || magic == magicV2 || magic == magicV3 else {
            throw PortraitVaultError.invalidEnvelope
        }
        let idSize = Int(readUInt16BE(bytes, at: 4))
        let minRemaining = idSize + saltBytes + nonceBytes + tagBytes + 8
        guard (1...1366).contains(idSize), (bytes.count - 6) >= minRemaining else {
            throw PortraitVaultError.invalidEnvelope
        }
        let idStart = 6
        let idEnd = idStart + idSize
        guard let credentialId = String(data: bytes.subdata(in: idStart..<idEnd), encoding: .utf8),
              validCredentialId(credentialId)
        else {
            throw PortraitVaultError.invalidCredentialId
        }
        let saltStart = idEnd
        let saltEnd = saltStart + saltBytes
        let nonceEnd = saltEnd + nonceBytes
        let salt = bytes.subdata(in: saltStart..<saltEnd)
        let nonce = bytes.subdata(in: saltEnd..<nonceEnd)
        return Envelope(
            magic: magic,
            credentialId: credentialId,
            salt: salt,
            nonce: nonce,
            headerSize: nonceEnd,
            bytes: bytes
        )
    }

    public static func seal(
        credentialId: String,
        prf: Data,
        photos: [PhysicalCardKind: Data]
    ) throws -> Data {
        try sealPayload(credentialId: credentialId, prf: prf, photos: photos, metadataJson: nil)
    }

    public static func sealPayload(
        credentialId: String,
        prf: Data,
        photos: [PhysicalCardKind: Data],
        metadataJson: Data?
    ) throws -> Data {
        guard validCredentialId(credentialId) else {
            throw PortraitVaultError.invalidCredentialId
        }
        guard prf.count == 32 else {
            throw PortraitVaultError.invalidPrf
        }
        for (kind, data) in photos {
            guard (1...recordLimit(kind)).contains(data.count) else {
                throw PortraitVaultError.recordTooLarge
            }
        }
        if let meta = metadataJson {
            guard (1...maxMetadataBytes).contains(meta.count) else {
                throw PortraitVaultError.recordTooLarge
            }
        }

        let magic: UInt32
        if metadataJson != nil {
            magic = magicV3
        } else if photos[.passport] != nil {
            magic = magicV2
        } else {
            magic = magicV1
        }
        let kinds = recordKinds(magic)

        var plaintext = Data()
        for kind in kinds {
            if let record = photos[kind] {
                appendUInt32BE(UInt32(record.count), to: &plaintext)
                plaintext.append(record)
            } else {
                appendUInt32BE(0, to: &plaintext)
            }
        }
        if magic == magicV3 {
            if let meta = metadataJson {
                appendUInt32BE(UInt32(meta.count), to: &plaintext)
                plaintext.append(meta)
            } else {
                appendUInt32BE(0, to: &plaintext)
            }
        }
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }

        let idBytes = Data(credentialId.utf8)
        let salt = try randomBytes(count: saltBytes)
        let nonce = try randomBytes(count: nonceBytes)

        var header = Data()
        appendUInt32BE(magic, to: &header)
        appendUInt16BE(UInt16(idBytes.count), to: &header)
        header.append(idBytes)
        header.append(salt)
        header.append(nonce)

        #if canImport(CryptoKit)
        let key = deriveAes256Key(prf: prf, salt: salt)
        let gcmNonce = try AES.GCM.Nonce(data: nonce)
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: gcmNonce, authenticating: header)
        var out = header
        out.append(sealed.ciphertext)
        out.append(sealed.tag)
        return out
        #else
        throw PortraitVaultError.unsupportedPlatform
        #endif
    }

    public static func open(envelope: Envelope, prf: Data) throws -> [PhysicalCardKind: Data] {
        var payload = try openPayload(envelope: envelope, prf: prf)
        if var meta = payload.metadataJson, !meta.isEmpty {
            meta.resetBytes(in: 0..<meta.count)
        }
        payload.metadataJson = nil
        return payload.records
    }

    public static func openPayload(envelope: Envelope, prf: Data) throws -> VaultPayload {
        guard prf.count == 32 else {
            throw PortraitVaultError.invalidPrf
        }
        #if canImport(CryptoKit)
        let key = deriveAes256Key(prf: prf, salt: envelope.salt)
        let gcmNonce = try AES.GCM.Nonce(data: envelope.nonce)
        let header = envelope.bytes.prefix(envelope.headerSize)
        let body = envelope.bytes.dropFirst(envelope.headerSize)
        guard body.count >= tagBytes else {
            throw PortraitVaultError.invalidEnvelope
        }
        let ctEnd = body.endIndex - tagBytes
        let ciphertext = body[body.startIndex..<ctEnd]
        let tag = body[ctEnd..<body.endIndex]

        let box = try AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: ciphertext, tag: tag)
        var plaintext: Data
        do {
            plaintext = try AES.GCM.open(box, using: key, authenticating: header)
        } catch {
            throw PortraitVaultError.decryptionFailed
        }
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }

        var result: [PhysicalCardKind: Data] = [:]
        var metadataJson: Data? = nil
        var offset = 0
        for kind in recordKinds(envelope.magic) {
            guard plaintext.count - offset >= 4 else {
                throw PortraitVaultError.invalidEnvelope
            }
            let size = Int(readUInt32BE(plaintext, at: offset))
            offset += 4
            guard size >= 0, size <= recordLimit(kind), size <= (plaintext.count - offset) else {
                throw PortraitVaultError.invalidEnvelope
            }
            if size > 0 {
                result[kind] = plaintext.subdata(in: offset..<(offset + size))
                offset += size
            }
        }
        if envelope.magic == magicV3 {
            guard plaintext.count - offset >= 4 else {
                throw PortraitVaultError.invalidEnvelope
            }
            let metaSize = Int(readUInt32BE(plaintext, at: offset))
            offset += 4
            guard metaSize >= 0, metaSize <= maxMetadataBytes, metaSize <= (plaintext.count - offset) else {
                throw PortraitVaultError.invalidEnvelope
            }
            if metaSize > 0 {
                metadataJson = plaintext.subdata(in: offset..<(offset + metaSize))
                offset += metaSize
            }
        }
        guard offset == plaintext.count else {
            throw PortraitVaultError.invalidEnvelope
        }
        return VaultPayload(records: result, metadataJson: metadataJson)
        #else
        throw PortraitVaultError.unsupportedPlatform
        #endif
    }

    #if canImport(CryptoKit)
    private static func deriveAes256Key(prf: Data, salt: Data) -> SymmetricKey {
        // Matches Android's HMAC-SHA256 extract + 1-block expand (RFC 5869 HKDF-SHA256)
        let ikm = SymmetricKey(data: prf)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: info,
            outputByteCount: 32
        )
    }
    #endif

    private static func recordKinds(_ magic: UInt32) -> [PhysicalCardKind] {
        (magic == magicV2 || magic == magicV3) ? portraitKinds + [.passport] : portraitKinds
    }

    private static func recordLimit(_ kind: PhysicalCardKind) -> Int {
        kind == .passport ? maxPassportBytes : maxPhotoBytes
    }

    private static func randomBytes(count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        #if canImport(Security)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else {
            throw PortraitVaultError.unsupportedPlatform
        }
        #else
        for i in 0..<count { bytes[i] = UInt8.random(in: 0...255) }
        #endif
        return Data(bytes)
    }

    private static func readUInt32BE(_ data: Data, at offset: Int) -> UInt32 {
        let base = data.startIndex + offset
        return (UInt32(data[base]) << 24) |
        (UInt32(data[base + 1]) << 16) |
        (UInt32(data[base + 2]) << 8) |
        UInt32(data[base + 3])
    }

    private static func readUInt16BE(_ data: Data, at offset: Int) -> UInt16 {
        let base = data.startIndex + offset
        return (UInt16(data[base]) << 8) | UInt16(data[base + 1])
    }

    private static func appendUInt32BE(_ value: UInt32, to data: inout Data) {
        data.append(UInt8((value >> 24) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    private static func appendUInt16BE(_ value: UInt16, to data: inout Data) {
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }
}
