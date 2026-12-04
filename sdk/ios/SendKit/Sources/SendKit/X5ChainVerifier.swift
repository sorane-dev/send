// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(Security)
import Security
#endif

/// Verifier-side PKIX validator for ISO 18013-5 `x5chain` certificates against trusted IACA roots.
public enum X5ChainVerifier {
    // DER-encoded AlgorithmIdentifier for id-ecPublicKey (1.2.840.10045.2.1) + secp256r1 / prime256v1 (1.2.840.10045.3.1.7):
    // SEQUENCE { OID 1.2.840.10045.2.1, OID 1.2.840.10045.3.1.7 }
    private static let p256AlgorithmIdentifierDer = Data([
        0x30, 0x13,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    ])

    /// Validates `certChainDer` against PEM-encoded trusted IACA roots via Rust `send_crypto::x509`
    /// PKIX + strict P-256 (`1.2.840.10045.3.1.7`) curve validation.
    public static func verifyAndExtractLeafP256Jwk(
        certChainDer: [Data],
        trustedIacaPems: [String],
        nowUnixSec: UInt64 = UInt64(Date().timeIntervalSince1970)
    ) throws -> String {
        do {
            return try verifyX5chainP256Jwk(
                x5chainDer: certChainDer,
                trustedIacaPems: trustedIacaPems,
                nowUnixSec: nowUnixSec
            )
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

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
    /// using Apple Security `SecTrust` PKIX evaluation, verifies the leaf SPKI carries the
    /// NIST P-256 curve OID (`1.2.840.10045.3.1.7`), and returns the verified leaf P-256 public JWK JSON.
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
        let leafDer = SecCertificateCopyData(leaf) as Data
        guard hasP256SpkiOid(leafDer) else {
            throw SendClientError.malformedResponse("Leaf certificate public key curve is not P-256 (OID 1.2.840.10045.3.1.7)")
        }
        guard let pubKey = SecCertificateCopyKey(leaf) else {
            throw SendClientError.malformedResponse("Failed to extract public key from leaf certificate")
        }
        if let attrs = SecKeyCopyAttributes(pubKey) as? [CFString: Any] {
            let keyType = attrs[kSecAttrKeyType] as? String
            let keySize = attrs[kSecAttrKeySizeInBits] as? Int
            guard keyType == (kSecAttrKeyTypeECSECPrimeRandom as String), keySize == 256 else {
                throw SendClientError.malformedResponse("Leaf certificate public key is not 256-bit ECSECPrimeRandom (P-256)")
            }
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
        throw SendClientError.unsupportedPlatform("X5ChainVerifier requires Apple Security framework (or use trustedIacaPems overload)")
    }
    #endif

    /// Checks that the X.509 DER SubjectPublicKeyInfo carries the EC + secp256r1 (1.2.840.10045.3.1.7)
    /// AlgorithmIdentifier sequence followed by a BIT STRING (0x03) public key.
    internal static func hasP256SpkiOid(_ certDer: Data) -> Bool {
        var searchStart = certDer.startIndex
        while let range = certDer.range(of: p256AlgorithmIdentifierDer, in: searchStart..<certDer.endIndex) {
            if range.upperBound < certDer.endIndex, certDer[range.upperBound] == 0x03 {
                return true
            }
            searchStart = range.upperBound
        }
        return false
    }

    private static func encodeBase64UrlUnpadded(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
