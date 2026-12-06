// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(Security)
import Security
#endif

public struct StatutoryBasisDto: Codable, Equatable, Sendable {
    public let lawName: String
    public let provision: String
    public let purpose: String
    public let authorizedVerifierId: String

    enum CodingKeys: String, CodingKey {
        case lawName = "law_name"
        case provision
        case purpose
        case authorizedVerifierId = "authorized_verifier_id"
    }

    public init(lawName: String, provision: String, purpose: String, authorizedVerifierId: String) {
        self.lawName = lawName
        self.provision = provision
        self.purpose = purpose
        self.authorizedVerifierId = authorizedVerifierId
    }

    func toFfi() -> StatutoryBasisRecord {
        StatutoryBasisRecord(
            lawName: lawName,
            provision: provision,
            purpose: purpose,
            authorizedVerifierId: authorizedVerifierId
        )
    }
}

public struct DcqlClaimDto: Codable, Equatable, Sendable {
    public let namespace: String
    public let claimName: String

    enum CodingKeys: String, CodingKey {
        case namespace
        case claimName = "claim_name"
    }

    public init(namespace: String, claimName: String) {
        self.namespace = namespace
        self.claimName = claimName
    }

    func toFfi() -> DcqlClaimRecord {
        DcqlClaimRecord(namespace: namespace, claimName: claimName)
    }
}

public struct Oid4vpRequestPayload: Codable, Equatable, Sendable {
    public let protocolName: String
    public let nonce: String
    public let clientId: String
    public let dcqlQueryJson: String
    public let signedRequestJwt: String?
    public let ephemeralPublicJwkJson: String?
    public let statutoryBasis: StatutoryBasisDto?

    enum CodingKeys: String, CodingKey {
        case protocolName = "protocol"
        case nonce
        case clientId = "client_id"
        case dcqlQueryJson = "dcql_query_json"
        case signedRequestJwt = "signed_request_jwt"
        case ephemeralPublicJwkJson = "ephemeral_public_jwk_json"
        case statutoryBasis = "statutory_basis"
    }

    public init(
        protocolName: String = "openid4vp-v1-signed",
        nonce: String,
        clientId: String,
        dcqlQueryJson: String,
        signedRequestJwt: String? = nil,
        ephemeralPublicJwkJson: String? = nil,
        statutoryBasis: StatutoryBasisDto? = nil
    ) {
        self.protocolName = protocolName
        self.nonce = nonce
        self.clientId = clientId
        self.dcqlQueryJson = dcqlQueryJson
        self.signedRequestJwt = signedRequestJwt
        self.ephemeralPublicJwkJson = ephemeralPublicJwkJson
        self.statutoryBasis = statutoryBasis
    }
}

public struct Oid4vpResponsePayload: Codable, Equatable, Sendable {
    public let protocolName: String
    public let credentialJson: String

    enum CodingKeys: String, CodingKey {
        case protocolName = "protocol"
        case credentialJson = "credential_json"
    }

    public init(protocolName: String, credentialJson: String) {
        self.protocolName = protocolName
        self.credentialJson = credentialJson
    }
}

/// Helpers for connecting soraneSend E2E (`oid4vp.request` / `oid4vp.response`)
/// with Digital Credentials API requests and Verifier-side native `mdoc` + `x5chain` PKIX verification.
public enum Oid4vpDcApiBridge {
    public static func createEphemeralJweKey(kid: String = "send-oid4vp-1") throws -> EphemeralJweKeyPair {
        do {
            return try generateEphemeralJweKey(kid: kid)
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

    /// Builds a strict DCQL query enumerating only required claims (data minimization).
    /// Individual Number (My Number) claims are rejected unless `statutoryBasis` is provided.
    public static func buildMinimalDcqlQuery(
        queryId: String,
        docType: String,
        claims: [DcqlClaimDto],
        statutoryBasis: StatutoryBasisDto? = nil
    ) throws -> String {
        do {
            return try buildStrictDcqlQuery(
                queryId: queryId,
                docType: docType,
                claims: claims.map { $0.toFfi() },
                statutoryBasis: statutoryBasis?.toFfi()
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

    /// Cryptographically verifies an OpenID4VP 1.0 JAR (`oauth-authz-req+jwt`) via Rust FFI.
    public static func verifyRequestJwt(
        jwt: String,
        expectedSignerJwkJson: String? = nil,
        expectedClientId: String? = nil,
        expectedAud: String? = nil,
        expectedNonce: String? = nil,
        nowSec: UInt64? = UInt64(Date().timeIntervalSince1970)
    ) throws -> VerifiedOid4vpRequestJwtRecord {
        do {
            return try verifyOid4vpRequestJwtFfi(
                jwt: jwt,
                expectedSignerJwkJson: expectedSignerJwkJson,
                expectedClientId: expectedClientId,
                expectedAud: expectedAud,
                expectedNonce: expectedNonce,
                nowSec: nowSec
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

    private static func canonicalJsonData(_ rawJson: String) throws -> Data {
        guard let data = rawJson.data(using: .utf8) else {
            throw SendClientError.encodingError("Invalid UTF-8 JSON")
        }
        let obj = try JSONSerialization.jsonObject(with: data, options: [])
        return try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    }

    /// Validates an incoming `Oid4vpRequestPayload` policy before invoking OS Credential Manager.
    /// When `protocolName == "openid4vp-v1-signed"`, cryptographically verifies `signedRequestJwt`
    /// and enforces equality between inner JAR and outer `dcqlQueryJson` / `statutoryBasis`.
    @discardableResult
    public static func validateRequestPolicy(
        _ req: Oid4vpRequestPayload,
        expectedSignerJwkJson: String? = nil,
        nowSec: UInt64? = UInt64(Date().timeIntervalSince1970)
    ) throws -> [DcqlClaimDto] {
        let isSigned = req.protocolName == "openid4vp-v1-signed"
        let effectiveDcqlJson: String
        let effectiveStatutoryBasis: StatutoryBasisRecord?
        if isSigned {
            guard let jar = req.signedRequestJwt?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !jar.isEmpty
            else {
                throw SendClientError.encodingError("signed OID4VP request requires non-empty signed_request_jwt")
            }
            let verified = try verifyRequestJwt(
                jwt: jar,
                expectedSignerJwkJson: expectedSignerJwkJson,
                expectedClientId: req.clientId,
                expectedAud: nil,
                expectedNonce: req.nonce,
                nowSec: nowSec
            )
            let innerDcql = try canonicalJsonData(verified.dcqlQueryJson)
            let outerDcql = try canonicalJsonData(req.dcqlQueryJson)
            guard innerDcql == outerDcql else {
                throw SendClientError.encodingError("signed_request_jwt dcql_query does not match outer dcql_query_json")
            }
            let outerBasis = req.statutoryBasis?.toFfi()
            guard verified.statutoryBasis == outerBasis else {
                throw SendClientError.encodingError("signed_request_jwt statutory_basis does not match outer statutory_basis")
            }
            effectiveDcqlJson = verified.dcqlQueryJson
            effectiveStatutoryBasis = verified.statutoryBasis
        } else {
            effectiveDcqlJson = req.dcqlQueryJson
            effectiveStatutoryBasis = req.statutoryBasis?.toFfi()
        }
        do {
            let parsed = try validateOid4vpDcqlPolicy(
                dcqlJson: effectiveDcqlJson,
                isSignedRequest: isSigned,
                statutoryBasis: effectiveStatutoryBasis
            )
            return parsed.map { DcqlClaimDto(namespace: $0.namespace, claimName: $0.claimName) }
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

    /// Creates a one-time Verifier session binding `expectedHolderDid`, `expectedOrigin`,
    /// `allowedClaims`, and a cryptographic `bound_nonce`.
    public static func createVerifierSessionJson(
        sessionId: String,
        verifierDid: String,
        expectedHolderDid: String,
        expectedOrigin: String,
        clientId: String,
        saltHex: String,
        allowedClaims: [DcqlClaimDto],
        statutoryBasis: StatutoryBasisDto? = nil,
        expiresAtSec: UInt64
    ) throws -> String {
        do {
            return try createOid4vpVerifierSessionJson(
                sessionId: sessionId,
                verifierDid: verifierDid,
                expectedHolderDid: expectedHolderDid,
                expectedOrigin: expectedOrigin,
                clientId: clientId,
                saltHex: saltHex,
                allowedClaims: allowedClaims.map { $0.toFfi() },
                statutoryBasis: statutoryBasis?.toFfi(),
                expiresAt: expiresAtSec
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

    public static func buildGetDigitalCredentialRequestJson(_ req: Oid4vpRequestPayload) throws -> String {
        try validateRequestPolicy(req)
        let dataObj: [String: Any]
        if let jwt = req.signedRequestJwt {
            dataObj = ["request": jwt]
        } else {
            guard let dcqlData = req.dcqlQueryJson.data(using: .utf8),
                  let dcqlObj = try? JSONSerialization.jsonObject(with: dcqlData)
            else {
                throw SendClientError.encodingError("Invalid dcqlQueryJson")
            }
            var obj: [String: Any] = [
                "client_id": req.clientId,
                "nonce": req.nonce,
                "response_type": "vp_token",
                "response_mode": "dc_api",
                "dcql_query": dcqlObj,
            ]
            var clientMetadata: [String: Any] = [
                "vp_formats_supported": [
                    "mso_mdoc": [
                        "issuerauth_alg_values": [-7],
                        "deviceauth_alg_values": [-7],
                    ]
                ]
            ]
            if let jwkJson = req.ephemeralPublicJwkJson,
               let jwkData = jwkJson.data(using: .utf8),
               let jwkObj = try? JSONSerialization.jsonObject(with: jwkData)
            {
                clientMetadata["jwks"] = ["keys": [jwkObj]]
            }
            obj["client_metadata"] = clientMetadata
            dataObj = obj
        }

        let wrapper: [String: Any] = [
            "requests": [
                [
                    "protocol": req.protocolName,
                    "data": dataObj,
                ]
            ]
        ]
        let data = try JSONSerialization.data(withJSONObject: wrapper, options: [.sortedKeys])
        guard let str = String(data: data, encoding: .utf8) else {
            throw SendClientError.encodingError("Failed to serialize DC API request")
        }
        return str
    }

    public static func parseCredentialJson(_ credentialJson: String) throws -> (protocolName: String, data: [String: Any]) {
        guard let raw = credentialJson.data(using: .utf8),
              let root = try JSONSerialization.jsonObject(with: raw) as? [String: Any],
              let data = root["data"] as? [String: Any]
        else {
            throw SendClientError.malformedResponse("DigitalCredential JSON missing 'data' object")
        }
        let proto = (root["protocol"] as? String) ?? "openid4vp-v1-unsigned"
        return (proto, data)
    }

    public static func computeJwkThumbprint(publicJwkJson: String) throws -> String {
        do {
            return try computeJwkThumbprintSha256(publicJwkJson: publicJwkJson)
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

    public static func signRequestJwt(
        identity: SendIdentity,
        clientId: String,
        nonce: String,
        dcqlQueryJson: String,
        ephemeralPublicJwkJson: String,
        statutoryBasis: StatutoryBasisDto? = nil,
        iat: UInt64 = UInt64(Date().timeIntervalSince1970),
        exp: UInt64? = nil
    ) throws -> String {
        let resolvedExp = exp ?? (iat + 300)
        do {
            return try signOid4vpRequestJwtFfi(
                identityJson: identity.identityJson,
                clientId: clientId,
                nonce: nonce,
                dcqlQueryJson: dcqlQueryJson,
                ephemeralPublicJwkJson: ephemeralPublicJwkJson,
                statutoryBasis: statutoryBasis?.toFfi(),
                iat: iat,
                exp: resolvedExp
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

    public static func extractDeviceResponseCbor(
        credentialJson: String,
        jweKeyJson: String?,
        queryId: String = "mdl"
    ) throws -> Data {
        try extractDeviceResponseCborWithEncryptionInfo(
            credentialJson: credentialJson,
            jweKeyJson: jweKeyJson,
            queryId: queryId
        ).cbor
    }

    public static func extractDeviceResponseCborWithEncryptionInfo(
        credentialJson: String,
        jweKeyJson: String?,
        queryId: String = "mdl"
    ) throws -> (cbor: Data, isEncrypted: Bool) {
        let (_, data) = try parseCredentialJson(credentialJson)
        if let jwe = data["response"] as? String, let jweKeyJson {
            let decrypted: Data
            do {
                decrypted = try decryptOid4vpJwe(keyJson: jweKeyJson, jweCompact: jwe)
            } catch {
                throw SendClientError.ffiError(error.localizedDescription)
            }
            if let text = String(data: decrypted, encoding: .utf8),
               text.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{"),
               let inner = try? JSONSerialization.jsonObject(with: decrypted) as? [String: Any],
               let vpToken = inner["vp_token"] as? [String: Any]
            {
                if let arr = vpToken[queryId] as? [String], let first = arr.first,
                   let decoded = decodeBase64Url(first)
                {
                    return (decoded, true)
                } else if let str = vpToken[queryId] as? String,
                          let decoded = decodeBase64Url(str)
                {
                    return (decoded, true)
                } else {
                    throw SendClientError.malformedResponse("Decrypted JWE missing vp_token entry for '\(queryId)'")
                }
            } else {
                return (decrypted, true)
            }
        } else if let vpToken = data["vp_token"] as? [String: Any] {
            if let arr = vpToken[queryId] as? [String], let first = arr.first,
               let decoded = decodeBase64Url(first)
            {
                return (decoded, false)
            } else if let str = vpToken[queryId] as? String,
                      let decoded = decodeBase64Url(str)
            {
                return (decoded, false)
            } else {
                throw SendClientError.malformedResponse("Missing vp_token entry for query '\(queryId)'")
            }
        } else {
            throw SendClientError.malformedResponse("Missing vp_token entry for query '\(queryId)'")
        }
    }

    #if canImport(Security)
    /// Full Verifier-side verification:
    /// 1. Decrypts JWE (if encrypted) into `DeviceResponse` CBOR.
    /// 2. Extracts `x5chain` and validates PKIX chain against `trustedIacaRoots`.
    /// 3. Consumes one-time `sessionJson` verifying `actualSenderDid == expectedHolderDid`,
    ///    `expectedOrigin`, `bound_nonce`, `DeviceAuth` (including RFC 7638 JWE thumbprint for `dc_api.jwt`),
    ///    `validityInfo`, and `allowedClaims`.
    public static func verifySessionResponseWithIacaRoots(
        sessionJson: String,
        actualSenderDid: String,
        credentialJson: String,
        jweKeyJson: String?,
        trustedIacaRoots: [SecCertificate],
        queryId: String = "mdl",
        nowEpochSec: UInt64 = UInt64(Date().timeIntervalSince1970),
        nowRfc3339: String = ISO8601DateFormatter().string(from: Date())
    ) throws -> VerifiedSessionResult {
        let (cbor, isEncrypted) = try extractDeviceResponseCborWithEncryptionInfo(
            credentialJson: credentialJson,
            jweKeyJson: jweKeyJson,
            queryId: queryId
        )
        let chains: [[Data]]
        do {
            chains = try extractX5chainDer(deviceResponseCbor: cbor)
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
        guard !chains.isEmpty else {
            throw SendClientError.malformedResponse("No mdoc document present in DeviceResponse")
        }
        var verifiedLeafJwks: [String] = []
        verifiedLeafJwks.reserveCapacity(chains.count)
        for chain in chains {
            let jwk = try X5ChainVerifier.verifyAndExtractLeafP256Jwk(
                certChainDer: chain,
                trustedIacaRoots: trustedIacaRoots
            )
            verifiedLeafJwks.append(jwk)
        }
        let verifiedLeafJwk = verifiedLeafJwks[0]
        if verifiedLeafJwks.dropFirst().contains(where: { $0 != verifiedLeafJwk }) {
            throw SendClientError.malformedResponse(
                "Multi-document DeviceResponse contains mismatched issuer DS keys across documents"
            )
        }
        do {
            return try verifyOid4vpVerifierSessionResponseWithEncryption(
                sessionJson: sessionJson,
                actualSenderDid: actualSenderDid,
                deviceResponseCbor: cbor,
                issuerPublicJwkJson: verifiedLeafJwk,
                nowSec: nowEpochSec,
                nowRfc3339: nowRfc3339,
                isJweEncrypted: isEncrypted
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }
    #endif

    public static func verifyMdocFromDigitalCredential(
        credentialJson: String,
        jweKeyJson: String?,
        clientId: String,
        nonce: String,
        origin: String,
        issuerPublicJwkJson: String,
        queryId: String = "mdl",
        nowRfc3339: String? = nil,
        allowedClaims: [DcqlClaimDto]? = nil,
        jwkThumbprint: String? = nil
    ) throws -> [VerifiedMdocInfo] {
        let deviceResponseCbor = try extractDeviceResponseCbor(
            credentialJson: credentialJson,
            jweKeyJson: jweKeyJson,
            queryId: queryId
        )

        do {
            let transcript = try buildOid4vpMdocTranscript(
                clientId: clientId,
                nonce: nonce,
                jwkThumbprint: jwkThumbprint,
                origin: origin
            )
            return try verifyMdocDeviceResponseStrict(
                deviceResponseCbor: deviceResponseCbor,
                sessionTranscriptCbor: transcript,
                issuerPublicJwkJson: issuerPublicJwkJson,
                nowRfc3339: nowRfc3339,
                allowedClaims: allowedClaims?.map { $0.toFfi() }
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

    private static func decodeBase64Url(_ s: String) -> Data? {
        var b64 = s
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 {
            b64.append(String(repeating: "=", count: 4 - rem))
        }
        return Data(base64Encoded: b64)
    }
}
