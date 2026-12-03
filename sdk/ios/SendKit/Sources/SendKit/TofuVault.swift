// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(Security)
import Security
#endif

public struct TofuEntry: Codable, Equatable, Sendable {
    public let alias: String
    public var did: String
    public var keyHash: String
    public var relays: [RelayEndpoint]
    public var manifestSeq: UInt64?

    enum CodingKeys: String, CodingKey {
        case alias
        case did
        case keyHash = "key_hash"
        case relays
        case manifestSeq = "manifest_seq"
    }

    public init(
        alias: String,
        did: String,
        keyHash: String,
        relays: [RelayEndpoint],
        manifestSeq: UInt64? = nil
    ) {
        self.alias = alias
        self.did = did
        self.keyHash = keyHash
        self.relays = relays
        self.manifestSeq = manifestSeq
    }
}

/// Local Trust-On-First-Use (TOFU) store pinning discovery aliases to cryptographic `KeyHash`es.
public actor TofuVault {
    private var entries: [String: TofuEntry] = [:]

    public init(entries: [String: TofuEntry] = [:]) {
        self.entries = entries
    }

    public func get(alias: String) -> TofuEntry? {
        entries[alias]
    }

    public func allEntries() -> [TofuEntry] {
        Array(entries.values)
    }

    @discardableResult
    public func pinOrVerify(
        alias: String,
        did: String,
        keyHash: String,
        relays: [RelayEndpoint],
        manifestSeq: UInt64? = nil
    ) throws -> TofuEntry {
        if let existing = entries[alias] {
            if existing.did != did || existing.keyHash != keyHash {
                throw SendClientError.tofuKeyMismatch(
                    alias: alias,
                    expected: existing.keyHash,
                    actual: keyHash
                )
            }
            if let existingSeq = existing.manifestSeq, let incomingSeq = manifestSeq, incomingSeq < existingSeq {
                throw SendClientError.malformedResponse(
                    "Manifest sequence rollback for \(alias): pinned \(existingSeq), got \(incomingSeq)"
                )
            }
            var updated = existing
            if !relays.isEmpty {
                updated.relays = relays
            }
            if let incomingSeq = manifestSeq {
                updated.manifestSeq = max(existing.manifestSeq ?? 0, incomingSeq)
            }
            entries[alias] = updated
            return updated
        }
        let entry = TofuEntry(alias: alias, did: did, keyHash: keyHash, relays: relays, manifestSeq: manifestSeq)
        entries[alias] = entry
        return entry
    }

    @discardableResult
    public func applyKeySuccession(alias: String, certJson: String) throws -> TofuEntry {
        do {
            try verifyKeySuccessionJson(certJson: certJson)
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
        guard let data = certJson.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let oldDid = obj["old_did"] as? String,
              let newDid = obj["new_did"] as? String
        else {
            throw SendClientError.malformedResponse("Invalid KeySuccessionCert JSON")
        }
        guard var existing = entries[alias] else {
            throw SendClientError.malformedResponse("No TOFU entry for \(alias)")
        }
        if existing.did != oldDid {
            throw SendClientError.tofuKeyMismatch(
                alias: alias,
                expected: existing.did,
                actual: oldDid
            )
        }
        let newHash = try keyHashFromDidStr(did: newDid)
        existing.did = newDid
        existing.keyHash = newHash
        existing.manifestSeq = nil
        entries[alias] = existing
        return existing
    }

    public func exportJson() throws -> Data {
        try JSONEncoder().encode(entries)
    }

    public static func importJson(_ data: Data) throws -> TofuVault {
        let decoded = try JSONDecoder().decode([String: TofuEntry].self, from: data)
        return TofuVault(entries: decoded)
    }
}

public protocol TofuVaultStore: Sendable {
    func save(_ vault: TofuVault, account: String) async throws
    func load(account: String) async throws -> TofuVault?
    func delete(account: String) async throws
}

public actor InMemoryTofuVaultStore: TofuVaultStore {
    private var blobs: [String: Data] = [:]

    public init() {}

    public func save(_ vault: TofuVault, account: String = "default") async throws {
        blobs[account] = try await vault.exportJson()
    }

    public func load(account: String = "default") async throws -> TofuVault? {
        guard let data = blobs[account] else { return nil }
        return try TofuVault.importJson(data)
    }

    public func delete(account: String = "default") async throws {
        blobs.removeValue(forKey: account)
    }
}

#if canImport(Security)
public final class KeychainTofuVaultStore: TofuVaultStore, @unchecked Sendable {
    private let service: String

    public init(service: String = "dev.sorane.send.tofu") {
        self.service = service
    }

    public func save(_ vault: TofuVault, account: String = "default") async throws {
        let data = try await vault.exportJson()
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)

        var insert = query
        insert[kSecValueData as String] = data
        insert[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(insert as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw SendClientError.encodingError("Keychain TOFU save failed with OSStatus \(status)")
        }
    }

    public func load(account: String = "default") async throws -> TofuVault? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw SendClientError.encodingError("Keychain TOFU load failed with OSStatus \(status)")
        }
        return try TofuVault.importJson(data)
    }

    public func delete(account: String = "default") async throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SendClientError.encodingError("Keychain TOFU delete failed with OSStatus \(status)")
        }
    }
}
#endif
