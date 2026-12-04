// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

/// Platform-agnostic abstraction for presenting a W3C Digital Credential (OpenID4VP)
/// from the host OS Wallet / Credential Manager.
public protocol DigitalCredentialPresenting: Sendable {
    /// Indicates whether a real native Digital Credentials presenter is wired and available.
    var isAvailable: Bool { get }
    func presentCredential(request: Oid4vpRequestPayload) async throws -> Oid4vpResponsePayload
}

public extension DigitalCredentialPresenting {
    var isAvailable: Bool { true }
}

/// Placeholder stub for the iOS Digital Credentials API bridge.
///
/// NOTE: Native iOS presentation is NOT wired in this default stub because it requires
/// iOS 18+ `IdentityDocumentServices` and the Apple-approved
/// `com.apple.developer.identity-document-services.document-presentment` entitlement.
/// Host apps with that entitlement should inject a concrete `DigitalCredentialPresenting`
/// implementation. UI callers should check `isAvailable` before enabling presentation actions.
public final class IosDigitalCredentialPresenter: DigitalCredentialPresenting, @unchecked Sendable {
    public var isAvailable: Bool { false }

    public init() {}

    public func presentCredential(request: Oid4vpRequestPayload) async throws -> Oid4vpResponsePayload {
        // Validate policy & request JSON structure even before OS presentation.
        try Oid4vpDcApiBridge.validateRequestPolicy(request)
        _ = try Oid4vpDcApiBridge.buildGetDigitalCredentialRequestJson(request)
        throw SendClientError.unsupportedPlatform(
            "Native iOS Digital Credential presentation is not wired in this build (requires iOS 18+ IdentityDocumentServices with Apple Wallet entitlement)."
        )
    }
}
