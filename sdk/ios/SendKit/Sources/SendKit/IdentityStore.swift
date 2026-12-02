// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(Security)
import Security
#endif

public struct SendIdentity: Sendable, Equatable {
    public let did: String
    public let keyHash: String
    public let signingPublicJwkJson: String
    public let encryptionPublicJwkJson: String
    public let bundleJson: String

    init(ffi: FfiIdentity) {
        self.did = ffi.did
        self.keyHash = ffi.keyHash
        self.signingPublicJwkJson = ffi.signingPublicJwkJson
        self.encryptionPublicJwkJson = ffi.encryptionPublicJwkJson
        self.bundleJson = ffi.bundleJson
    }

    public static func generate() throws -> SendIdentity {
        do {
            return SendIdentity(ffi: try generateIdentity())
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

    public static func restore(bundleJson: String) throws -> SendIdentity {
        do {
            return SendIdentity(ffi: try identityFromJson(bundleJson: bundleJson))
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }
}

public protocol IdentityStore: Sendable {
    func save(_ identity: SendIdentity, account: String) throws
    func load(account: String) throws -> SendIdentity?
    func delete(account: String) throws
}

public actor InMemoryIdentityStore: IdentityStore {
    private var storage: [String: SendIdentity] = [:]

    public init() {}

    public nonisolated func save(_ identity: SendIdentity, account: String) throws {
        // Synchronous wrapper for protocol conformance in tests
        let sem = DispatchSemaphore(value: 0)
        Task {
            await self.set(identity, account: account)
            sem.signal()
        }
        sem.wait()
    }

    public nonisolated func load(account: String) throws -> SendIdentity? {
        let sem = DispatchSemaphore(value: 0)
        var result: SendIdentity?
        Task {
            result = await self.get(account: account)
            sem.signal()
        }
        sem.wait()
        return result
    }

    public nonisolated func delete(account: String) throws {
        let sem = DispatchSemaphore(value: 0)
        Task {
            await self.remove(account: account)
            sem.signal()
        }
        sem.wait()
    }

    private func set(_ identity: SendIdentity, account: String) {
        storage[account] = identity
    }

    private func get(account: String) -> SendIdentity? {
        storage[account]
    }

    private func remove(account: String) {
        storage.removeValue(forKey: account)
    }
}

#if canImport(Security)
public final class KeychainIdentityStore: IdentityStore, @unchecked Sendable {
    private let service: String

    public init(service: String = "dev.sorane.send.identity") {
        self.service = service
    }

    public func save(_ identity: SendIdentity, account: String = "default") throws {
        guard let data = identity.bundleJson.data(using: .utf8) else {
            throw SendClientError.encodingError("Failed to encode bundleJson as UTF-8")
        }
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
            throw SendClientError.encodingError("Keychain save failed with OSStatus \(status)")
        }
    }

    public func load(account: String = "default") throws -> SendIdentity? {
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
        guard status == errSecSuccess, let data = item as? Data,
              let json = String(data: data, encoding: .utf8)
        else {
            throw SendClientError.encodingError("Keychain load failed with OSStatus \(status)")
        }
        return try SendIdentity.restore(bundleJson: json)
    }

    public func delete(account: String = "default") throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SendClientError.encodingError("Keychain delete failed with OSStatus \(status)")
        }
    }
}
#endif
