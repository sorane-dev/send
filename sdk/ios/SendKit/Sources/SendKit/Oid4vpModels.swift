// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

public struct Oid4vpRequestPayload: Codable, Equatable, Sendable {
    public let protocolName: String
    public let nonce: String
    public let clientId: String
    public let dcqlQueryJson: String
    public let signedRequestJwt: String?
    public let ephemeralPublicJwkJson: String?

    enum CodingKeys: String, CodingKey {
        case protocolName = "protocol"
        case nonce
        case clientId = "client_id"
        case dcqlQueryJson = "dcql_query_json"
        case signedRequestJwt = "signed_request_jwt"
        case ephemeralPublicJwkJson = "ephemeral_public_jwk_json"
    }

    public init(
        protocolName: String = "openid4vp-v1-unsigned",
        nonce: String,
        clientId: String,
        dcqlQueryJson: String,
        signedRequestJwt: String? = nil,
        ephemeralPublicJwkJson: String? = nil
    ) {
        self.protocolName = protocolName
        self.nonce = nonce
        self.clientId = clientId
        self.dcqlQueryJson = dcqlQueryJson
        self.signedRequestJwt = signedRequestJwt
        self.ephemeralPublicJwkJson = ephemeralPublicJwkJson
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

/// Helpers for connecting Sorane Send E2E (`oid4vp.request` / `oid4vp.response`)
/// with Digital Credentials API requests and native ISO 18013-5 mdoc verification.
public enum Oid4vpDcApiBridge {
    public static func createEphemeralJweKey(kid: String = "send-oid4vp-1") throws -> EphemeralJweKeyPair {
        do {
            return try generateEphemeralJweKey(kid: kid)
        } catch {
            throw SendClientError.ffiError(error.localizedDescription)
        }
    }

    public static func buildGetDigitalCredentialRequestJson(_ req: Oid4vpRequestPayload) throws -> String {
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
            if let jwkJson = req.ephemeralPublicJwkJson,
               let jwkData = jwkJson.data(using: .utf8),
               let jwkObj = try? JSONSerialization.jsonObject(with: jwkData)
            {
                obj["client_metadata"] = [
                    "jwks": [
                        "keys": [jwkObj]
                    ]
                ]
            }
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

    public static func verifyMdocFromDigitalCredential(
        credentialJson: String,
        jweKeyJson: String?,
        clientId: String,
        nonce: String,
        origin: String,
        issuerPublicJwkJson: String,
        queryId: String = "mdl"
    ) throws -> [VerifiedMdocInfo] {
        let (_, data) = try parseCredentialJson(credentialJson)
        let deviceResponseCbor: Data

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
                    deviceResponseCbor = decoded
                } else if let str = vpToken[queryId] as? String,
                          let decoded = decodeBase64Url(str)
                {
                    deviceResponseCbor = decoded
                } else {
                    throw SendClientError.malformedResponse("Decrypted JWE missing vp_token entry for '\(queryId)'")
                }
            } else {
                deviceResponseCbor = decrypted
            }
        } else if let vpToken = data["vp_token"] as? [String: Any],
                  let arr = vpToken[queryId] as? [String],
                  let first = arr.first,
                  let decoded = decodeBase64Url(first)
        {
            deviceResponseCbor = decoded
        } else {
            throw SendClientError.malformedResponse("Missing vp_token entry for query '\(queryId)'")
        }

        do {
            let transcript = try buildOid4vpMdocTranscript(
                clientId: clientId,
                nonce: nonce,
                jwkThumbprint: nil,
                origin: origin
            )
            return try verifyMdocDeviceResponse(
                deviceResponseCbor: deviceResponseCbor,
                sessionTranscriptCbor: transcript,
                issuerPublicJwkJson: issuerPublicJwkJson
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
