// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

/// Platform-agnostic abstraction for presenting a W3C Digital Credential (OpenID4VP)
/// from the host OS Wallet / Credential Manager.
public protocol DigitalCredentialPresenting: Sendable {
    func presentCredential(request: Oid4vpRequestPayload) async throws -> Oid4vpResponsePayload
}

/// iOS Digital Credentials API bridge.
///
/// On iOS 18+ with `IdentityDocumentServices` and the
/// `com.apple.developer.identity-document-services.document-presentment` entitlement,
/// an app can supply a native `IdentityDocumentPresentment` implementation.
/// On older iOS versions or test environments without Wallet entitlement, this throws
/// `SendClientError.unsupportedPlatform`.
public final class IosDigitalCredentialPresenter: DigitalCredentialPresenting, @unchecked Sendable {
    public init() {}

    public func presentCredential(request: Oid4vpRequestPayload) async throws -> Oid4vpResponsePayload {
        // Validate policy & request JSON structure even before OS presentation.
        try Oid4vpDcApiBridge.validateRequestPolicy(request)
        _ = try Oid4vpDcApiBridge.buildGetDigitalCredentialRequestJson(request)
        throw SendClientError.unsupportedPlatform(
            "Native iOS Digital Credential presentation requires IdentityDocumentServices (iOS 18+ with Apple Wallet entitlement)."
        )
    }
}
