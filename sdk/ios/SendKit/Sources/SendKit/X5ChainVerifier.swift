// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(Security)
import Security
#endif

/// Verifier-side PKIX validator for ISO 18013-5 `x5chain` certificates against trusted IACA roots.
public enum X5ChainVerifier {
    #if canImport(Security)
    public static func parseX509Der(_ der: Data) throws -> SecCertificate {
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            throw SendClientError.malformedResponse("Invalid DER X.509 certificate")
        }
        return cert
    }

    public static func parseX509Pem(_ pem: String) throws -> [SecCertificate] {
        let beginMarker = "-----BEGIN CERTIFICATE-----"
        let endMarker = "-----END CERTIFICATE-----"
        var certs: [SecCertificate] = []
        var searchStart = pem.startIndex
        while let beginRange = pem.range(of: beginMarker, range: searchStart..<pem.endIndex),
              let endRange = pem.range(of: endMarker, range: beginRange.upperBound..<pem.endIndex)
        {
            let body = pem[beginRange.upperBound..<endRange.lowerBound]
                .components(separatedBy: .whitespacesAndNewlines)
                .joined()
            guard let der = Data(base64Encoded: body) else {
                throw SendClientError.malformedResponse("Invalid base64 in PEM X.509 certificate")
            }
            certs.append(try parseX509Der(der))
            searchStart = endRange.upperBound
        }
        guard !certs.isEmpty else {
            throw SendClientError.malformedResponse("No PEM CERTIFICATE blocks found")
        }
        return certs
    }

    /// Validates `certChainDer` (leaf DS certificate first) against `trustedIacaRoots`
    /// using Apple Security `SecTrust` PKIX evaluation and returns the verified leaf P-256 public JWK JSON.
    public static func verifyAndExtractLeafP256Jwk(
        certChainDer: [Data],
        trustedIacaRoots: [SecCertificate]
    ) throws -> String {
        guard !certChainDer.isEmpty else {
            throw SendClientError.malformedResponse("Missing x5chain certificates in mdoc issuerAuth")
        }
        guard !trustedIacaRoots.isEmpty else {
            throw SendClientError.malformedResponse("Trusted IACA root store must not be empty")
        }

        let certs = try certChainDer.map { try parseX509Der($0) }
        let policy = SecPolicyCreateBasicX509()
        var trustRef: SecTrust?
        let createStatus = SecTrustCreateWithCertificates(certs as CFArray, policy, &trustRef)
        guard createStatus == errSecSuccess, let trust = trustRef else {
            throw SendClientError.malformedResponse("Failed to create SecTrust: OSStatus \(createStatus)")
        }

        SecTrustSetAnchorCertificates(trust, trustedIacaRoots as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)

        var trustError: CFError?
        guard SecTrustEvaluateWithError(trust, &trustError) else {
            let reason = (trustError as Error?)?.localizedDescription ?? "unknown trust failure"
            throw SendClientError.malformedResponse("x5chain PKIX validation failed: \(reason)")
        }

        let leaf = certs[0]
        guard let pubKey = SecCertificateCopyKey(leaf) else {
            throw SendClientError.malformedResponse("Failed to extract public key from leaf certificate")
        }
        var keyError: Unmanaged<CFError>?
        guard let rawKeyData = SecKeyCopyExternalRepresentation(pubKey, &keyError) as Data? else {
            let reason = (keyError?.takeRetainedValue() as Error?)?.localizedDescription ?? "unknown key export failure"
            throw SendClientError.malformedResponse("Failed to export leaf EC public key: \(reason)")
        }
        // Uncompressed X9.63 P-256 point: 0x04 || X (32 bytes) || Y (32 bytes)
        guard rawKeyData.count == 65, rawKeyData[0] == 0x04 else {
            throw SendClientError.malformedResponse("Leaf certificate public key is not uncompressed P-256 EC")
        }
        let xBytes = rawKeyData[1..<33]
        let yBytes = rawKeyData[33..<65]

        let jwk: [String: String] = [
            "kty": "EC",
            "crv": "P-256",
            "x": encodeBase64UrlUnpadded(Data(xBytes)),
            "y": encodeBase64UrlUnpadded(Data(yBytes)),
        ]
        let data = try JSONSerialization.data(withJSONObject: jwk, options: [.sortedKeys])
        guard let json = String(data: data, encoding: .utf8) else {
            throw SendClientError.encodingError("Failed to encode leaf P-256 JWK")
        }
        return json
    }
    #else
    public static func verifyAndExtractLeafP256Jwk(
        certChainDer: [Data],
        trustedIacaRoots: [Any]
    ) throws -> String {
        guard !certChainDer.isEmpty else {
            throw SendClientError.malformedResponse("Missing x5chain certificates in mdoc issuerAuth")
        }
        throw SendClientError.unsupportedPlatform("X5ChainVerifier requires Apple Security framework")
    }
    #endif

    private static func encodeBase64UrlUnpadded(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
