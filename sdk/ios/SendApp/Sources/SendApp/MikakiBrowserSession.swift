// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
import SendKit
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

enum MikakiBrowserApprovalOutcome: Equatable, Sendable {
    case completedReturnLink
    case dismissed
    case cancelled
}

enum MikakiBrowserSession {
    private static let txRegex = try! NSRegularExpression(pattern: "^tx=[A-Za-z0-9_-]{43}$")

    static func validateApprovalURL(_ url: URL) -> Bool {
        let raw = url.absoluteString
        guard !raw.isEmpty,
              raw.utf8.count <= 512,
              raw.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }),
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == "https",
              components.user == nil,
              components.password == nil,
              components.port == nil,
              components.fragment == nil,
              components.path == MikakiIntakeContract.passportApprovePath,
              let host = components.host,
              host == host.lowercased(),
              host.contains("."),
              host != MikakiIntakeContract.linkCompletionHost,
              let query = components.percentEncodedQuery
        else {
            return false
        }
        let range = NSRange(location: 0, length: query.utf16.count)
        return txRegex.firstMatch(in: query, options: [], range: range) != nil
    }

    static func describeIntakeError(_ error: MikakiIntakeError) -> String {
        switch error {
        case .invalidIssuerOrigin:
            return "Mikaki の URL が不正です（send.sorane.dev 以外の HTTPS オリジンを指定してください）。"
        case .invalidEvidence:
            return "旅券データの形式を確認できませんでした。もう一度スキャンしてください。"
        case .payloadTooLarge:
            return "旅券データが上限サイズを超えています。"
        case .rateLimited:
            return "Mikaki への送信回数が上限に達しました。しばらく待ってからやり直してください。"
        case .verificationFailed:
            return "Mikaki で電子旅券の署名・有効性検証に失敗しました。"
        case .featureUnavailable:
            return "この Mikaki サーバーでは電子旅券連携が有効になっていません。"
        case .serviceUnavailable:
            return "Mikaki の本人確認サービスが一時的に利用できません。"
        case let .unexpectedStatus(code):
            return "Mikaki から予期しない応答（\(code)）が返りました。"
        case .invalidResponse:
            return "Mikaki の応答を検証できなかったため連携を中断しました。"
        case .transport:
            return "Mikaki への通信に失敗しました。ネットワークを確認してください。"
        }
    }

    /// Opens a validated Mikaki `approval_url` in `ASWebAuthenticationSession`
    /// with `prefersEphemeralWebBrowserSession = false` so the live Mikaki Passkey SSO session is preserved.
    @MainActor
    static func openApprovalSession(url: URL) async throws -> MikakiBrowserApprovalOutcome {
        guard validateApprovalURL(url) else {
            throw MikakiIntakeError.invalidResponse
        }
        #if canImport(AuthenticationServices) && (os(iOS) || os(macOS))
        return await withCheckedContinuation { continuation in
            let anchor = MikakiPresentationContextProvider()
            var sessionRef: ASWebAuthenticationSession?
            let completion: ASWebAuthenticationSession.CompletionHandler = { callbackURL, error in
                defer {
                    _ = sessionRef
                    sessionRef = nil
                    _ = anchor
                }
                if let callbackURL,
                   MikakiIntakeContract.isLinkCompletionURL(callbackURL.absoluteString)
                {
                    continuation.resume(returning: .completedReturnLink)
                    return
                }
                if let authError = error as? ASWebAuthenticationSessionError,
                   authError.code == .canceledLogin
                {
                    continuation.resume(returning: .cancelled)
                    return
                }
                continuation.resume(returning: .dismissed)
            }

            let session: ASWebAuthenticationSession
            if #available(iOS 17.4, macOS 14.4, *) {
                session = ASWebAuthenticationSession(
                    url: url,
                    callback: .https(
                        host: MikakiIntakeContract.linkCompletionHost,
                        path: MikakiIntakeContract.linkCompletionPath
                    ),
                    completionHandler: completion
                )
            } else {
                session = ASWebAuthenticationSession(
                    url: url,
                    callbackURLScheme: nil,
                    completionHandler: completion
                )
            }
            session.prefersEphemeralWebBrowserSession = false
            session.presentationContextProvider = anchor
            sessionRef = session
            if !session.start() {
                sessionRef = nil
                continuation.resume(returning: .dismissed)
            }
        }
        #else
        return .dismissed
        #endif
    }
}

#if canImport(AuthenticationServices) && (os(iOS) || os(macOS))
private final class MikakiPresentationContextProvider: NSObject, ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        #if canImport(UIKit)
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        if let keyWindow = scenes.flatMap(\.windows).first(where: \.isKeyWindow) {
            return keyWindow
        }
        if let anyWindow = scenes.flatMap(\.windows).first {
            return anyWindow
        }
        return ASPresentationAnchor()
        #elseif canImport(AppKit)
        return NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first ?? ASPresentationAnchor()
        #endif
    }
}
#endif
