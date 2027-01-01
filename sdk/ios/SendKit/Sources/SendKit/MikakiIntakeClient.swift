// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Zero-PII error type for `MikakiIntakeClient`.
public enum MikakiIntakeError: Error, Equatable, Sendable {
    case invalidIssuerOrigin
    case invalidEvidence
    case payloadTooLarge
    case rateLimited
    case verificationFailed
    case featureUnavailable
    case serviceUnavailable
    case unexpectedStatus(Int)
    case invalidResponse
    case transport
}

public struct MikakiPassportLinkOnlyResponse: Equatable, Sendable {
    public let transactionId: String
    public let approvalURL: URL
    public let expiresIn: UInt64
    public let checkedDataGroups: [UInt8]

    public init(
        transactionId: String,
        approvalURL: URL,
        expiresIn: UInt64,
        checkedDataGroups: [UInt8]
    ) {
        self.transactionId = transactionId
        self.approvalURL = approvalURL
        self.expiresIn = expiresIn
        self.checkedDataGroups = checkedDataGroups
    }
}

public enum MikakiIntakeContract {
    public static let defaultIssuerOrigin = "https://auth.mikaki.org"
    public static let linkCompletionHost = "send.sorane.dev"
    public static let linkCompletionPath = "/identity/complete"
    public static let linkCompletionURL = "https://send.sorane.dev/identity/complete"
    public static let passportIntakePath = "/identity/passport/intake"
    public static let passportApprovePath = "/identity/passport/approve"
    public static let dg1Bytes = 93
    public static let maxSodBytes = 8192
    public static let maxDg11Bytes = 4096
    public static let maxRequestBytes = 32 * 1024
    public static let maxResponseBytes = 8192

    private static let requestKeys: Set<String> = ["evidence", "mode"]
    private static let evidenceKeys: Set<String> = ["dg1", "sod", "dg11"]
    private static let responseKeys: Set<String> = [
        "transaction_id",
        "mode",
        "approval_url",
        "expires_in",
        "checked_data_groups",
    ]

    private static func isValidId(_ value: String) -> Bool {
        guard value.utf8.count == 43 else { return false }
        return value.utf8.allSatisfy { b in
            (b >= 0x41 && b <= 0x5a)
                || (b >= 0x61 && b <= 0x7a)
                || (b >= 0x30 && b <= 0x39)
                || b == 0x2d
                || b == 0x5f
        }
    }

    private static func isIpLiteral(_ host: String) -> Bool {
        let stripped = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        var v4 = in_addr()
        if inet_pton(AF_INET, stripped, &v4) == 1 { return true }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, stripped, &v6) == 1 { return true }
        return false
    }

    private static func encodeBase64UrlUnpadded(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func decodeCanonicalBase64Url(_ raw: String, maxBytes: Int) throws -> Data {
        guard !raw.isEmpty,
              raw.utf8.allSatisfy({ b in
                  (b >= 0x41 && b <= 0x5a)
                      || (b >= 0x61 && b <= 0x7a)
                      || (b >= 0x30 && b <= 0x39)
                      || b == 0x2d
                      || b == 0x5f
              })
        else {
            throw MikakiIntakeError.invalidEvidence
        }
        var padded = raw
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = padded.count % 4
        if remainder == 1 { throw MikakiIntakeError.invalidEvidence }
        if remainder > 0 {
            padded.append(String(repeating: "=", count: 4 - remainder))
        }
        guard var decoded = Data(base64Encoded: padded), !decoded.isEmpty else {
            throw MikakiIntakeError.invalidEvidence
        }
        defer { decoded.resetBytes(in: 0..<decoded.count) }
        guard decoded.count <= maxBytes, encodeBase64UrlUnpadded(decoded) == raw else {
            throw MikakiIntakeError.invalidEvidence
        }
        return decoded
    }

    public static func validateIssuerOrigin(_ raw: String) throws -> String {
        guard !raw.isEmpty,
              raw.utf8.count <= 256,
              raw.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }),
              let components = URLComponents(string: raw),
              components.scheme == "https",
              components.user == nil,
              components.password == nil,
              components.port == nil,
              components.query == nil,
              components.fragment == nil,
              components.path.isEmpty || components.path == "/",
              let host = components.host,
              !host.isEmpty,
              host == host.lowercased(),
              !isIpLiteral(host),
              host.contains("."),
              host != "localhost",
              !host.hasSuffix(".localhost"),
              !host.hasSuffix(".local"),
              !host.hasSuffix(".internal")
        else {
            throw MikakiIntakeError.invalidIssuerOrigin
        }
        return "https://\(host)"
    }

    /// Validates an issuer origin and enforces strict host separation from `send.sorane.dev`.
    public static func validateExternalIssuerOrigin(_ raw: String) throws -> String {
        let origin = try validateIssuerOrigin(raw)
        guard URL(string: origin)?.host?.lowercased() != linkCompletionHost else {
            throw MikakiIntakeError.invalidIssuerOrigin
        }
        return origin
    }

    /// Matches only the exact stateless Universal Link completion cue.
    public static func isLinkCompletionURL(_ raw: String) -> Bool {
        raw == linkCompletionURL
    }

    /// Validates a `POST /identity/passport/intake` JSON body in `link_only` mode.
    /// Returns `true` if optional `dg11` is present.
    public static func validateRequestJSON(_ raw: String) throws -> Bool {
        var rawData = Data(raw.utf8)
        defer { rawData.resetBytes(in: 0..<rawData.count) }
        guard !rawData.isEmpty else { throw MikakiIntakeError.invalidEvidence }
        guard rawData.count <= maxRequestBytes else { throw MikakiIntakeError.payloadTooLarge }

        guard let root = (try? JSONSerialization.jsonObject(with: rawData)) as? [String: Any],
              Set(root.keys) == requestKeys,
              let mode = root["mode"] as? String,
              mode == "link_only",
              let evidence = root["evidence"] as? [String: Any],
              evidenceKeys.isSuperset(of: evidence.keys),
              let dg1Raw = evidence["dg1"] as? String,
              let sodRaw = evidence["sod"] as? String
        else {
            throw MikakiIntakeError.invalidEvidence
        }

        let dg1 = try decodeCanonicalBase64Url(dg1Raw, maxBytes: dg1Bytes)
        guard dg1.count == dg1Bytes else { throw MikakiIntakeError.invalidEvidence }
        _ = try decodeCanonicalBase64Url(sodRaw, maxBytes: maxSodBytes)

        if let dg11Obj = evidence["dg11"] {
            guard let dg11Raw = dg11Obj as? String else {
                throw MikakiIntakeError.invalidEvidence
            }
            _ = try decodeCanonicalBase64Url(dg11Raw, maxBytes: maxDg11Bytes)
            return true
        }
        return false
    }

    public static func parseAndValidateResponse(
        origin: String,
        data: Data,
        hasDg11: Bool
    ) throws -> MikakiPassportLinkOnlyResponse {
        guard !data.isEmpty,
              data.count <= maxResponseBytes,
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              Set(root.keys) == responseKeys,
              let txId = root["transaction_id"] as? String,
              let mode = root["mode"] as? String,
              let approvalUrlString = root["approval_url"] as? String,
              let expiresNumber = root["expires_in"] as? NSNumber,
              CFGetTypeID(expiresNumber) != CFBooleanGetTypeID(),
              let rawGroups = root["checked_data_groups"] as? [Any]
        else {
            throw MikakiIntakeError.invalidResponse
        }

        let expiresIn = expiresNumber.int64Value
        let groups: [UInt8] = try rawGroups.map { item in
            guard let num = item as? NSNumber,
                  CFGetTypeID(num) != CFBooleanGetTypeID()
            else {
                throw MikakiIntakeError.invalidResponse
            }
            let value = num.int64Value
            guard value >= 1 && value <= 16 else { throw MikakiIntakeError.invalidResponse }
            return UInt8(value)
        }

        guard mode == "link_only",
              isValidId(txId),
              expiresIn >= 1 && expiresIn <= 600,
              groups == [1] || groups == [1, 11],
              hasDg11 || groups == [1],
              approvalUrlString == "\(origin)\(passportApprovePath)?tx=\(txId)",
              let approvalURL = URL(string: approvalUrlString)
        else {
            throw MikakiIntakeError.invalidResponse
        }

        return MikakiPassportLinkOnlyResponse(
            transactionId: txId,
            approvalURL: approvalURL,
            expiresIn: UInt64(expiresIn),
            checkedDataGroups: groups
        )
    }
}

private final class MikakiNoRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

public final class MikakiIntakeClient: @unchecked Sendable {
    public typealias Transport = @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

    private let origin: String
    private let intakeURL: String
    private let enforceSsrf: Bool
    private let transport: Transport

    public init(issuerOrigin: String, session: URLSession = .shared) throws {
        let checked = try MikakiIntakeContract.validateIssuerOrigin(issuerOrigin)
        self.origin = checked
        self.intakeURL = "\(checked)\(MikakiIntakeContract.passportIntakePath)"
        self.enforceSsrf = true
        let delegate = MikakiNoRedirectDelegate()
        self.transport = { request in
            let (data, response) = try await session.data(for: request, delegate: delegate)
            guard let http = response as? HTTPURLResponse else {
                throw MikakiIntakeError.transport
            }
            return (data, http)
        }
    }

    internal init(origin: String, enforceSsrf: Bool, transport: @escaping Transport) {
        let trimmed = origin.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.origin = trimmed
        self.intakeURL = "\(trimmed)\(MikakiIntakeContract.passportIntakePath)"
        self.enforceSsrf = enforceSsrf
        self.transport = transport
    }

    public func submitPassportLinkOnly(requestJSON: String) async throws -> MikakiPassportLinkOnlyResponse {
        let hasDg11 = try MikakiIntakeContract.validateRequestJSON(requestJSON)
        if enforceSsrf {
            do {
                try await SsrfGuard.validateHttpsUrlAsync(intakeURL)
            } catch {
                throw MikakiIntakeError.invalidIssuerOrigin
            }
        }
        guard let url = URL(string: intakeURL) else {
            throw MikakiIntakeError.invalidIssuerOrigin
        }
        var bodyData = Data(requestJSON.utf8)
        defer { bodyData.resetBytes(in: 0..<bodyData.count) }

        var request = URLRequest(url: url, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = bodyData

        let (data, response): (Data, HTTPURLResponse)
        do {
            (data, response) = try await transport(request)
        } catch let err as MikakiIntakeError {
            throw err
        } catch {
            throw MikakiIntakeError.transport
        }

        switch response.statusCode {
        case 200:
            return try MikakiIntakeContract.parseAndValidateResponse(
                origin: origin,
                data: data,
                hasDg11: hasDg11
            )
        case 400: throw MikakiIntakeError.invalidEvidence
        case 404: throw MikakiIntakeError.featureUnavailable
        case 422: throw MikakiIntakeError.verificationFailed
        case 429: throw MikakiIntakeError.rateLimited
        case 503: throw MikakiIntakeError.serviceUnavailable
        default: throw MikakiIntakeError.unexpectedStatus(response.statusCode)
        }
    }
}
