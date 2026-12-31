// SPDX-License-Identifier: MIT OR Apache-2.0
import CryptoKit
import Foundation

private let portalSendHost = "send.sorane.dev"
public let defaultPortalRelay = "https://\(portalSendHost)/api/delivery/v1"
private let portalSchema = "sorane.procedure.portal.v1"
private let portalPointerSchema = "sorane.procedure.portal.pointer.v1"
private let portalPointerWellKnownPath = "/.well-known/sorane-portal.json"
private let portalPointerMaxBytes = 64 * 1024
private let maxFormBytes = 64 * 1024
private let maxDelegatedDepartments = 16
private let myNumberClaimKeys: Set<String> = ["individual_number", "my_number", "personal_number"]

public enum ProcedurePortalError: Error, Equatable, LocalizedError {
    case invalidURL(String)
    case invalidFormat(String)
    case expired(String)
    case unauthorizedDepartment(String)
    case pointerRollback(expectedAtLeast: Int64, got: Int64)
    case networkFailure(String)
    case validationError(String)

    public var errorDescription: String? {
        switch self {
        case let .invalidURL(msg): return msg
        case let .invalidFormat(msg): return msg
        case let .expired(msg): return msg
        case let .unauthorizedDepartment(msg): return msg
        case let .pointerRollback(expectedAtLeast, got):
            return "ポータルの世代番号（seq）が前回より巻き戻っているため拒否しました（expected >= \(expectedAtLeast), got \(got)）。"
        case let .networkFailure(msg): return msg
        case let .validationError(msg): return msg
        }
    }
}

/// Canonical deep-link target for URL-scoped procedure portals (`/app/guide/#...`).
public enum ProcedurePortalLink: Equatable, Sendable {
    case onlinePortal(id: String)
    case sitePointer(siteOrigin: String, ownerKeyHash: String)
}

/// Parses only canonical `https://send.sorane.dev/app/form/#<86-char-base64url>` links.
public func onlineProcedureId(url rawUrl: String) -> String? {
    guard let components = URLComponents(string: rawUrl.trimmingCharacters(in: .whitespacesAndNewlines)),
          components.scheme == "https",
          components.host == portalSendHost,
          components.port == nil,
          components.user == nil,
          components.password == nil,
          components.path == "/app/form/",
          components.query == nil,
          let id = components.fragment,
          isCanonicalBase64Url64(id)
    else { return nil }
    return id
}

/// Parses only canonical `https://send.sorane.dev/app/guide/#...` links (fail-closed).
public func procedurePortalLink(url rawUrl: String) -> ProcedurePortalLink? {
    guard let components = URLComponents(string: rawUrl.trimmingCharacters(in: .whitespacesAndNewlines)),
          components.scheme == "https",
          components.host == portalSendHost,
          components.port == nil,
          components.user == nil,
          components.password == nil,
          components.path == "/app/guide/",
          components.query == nil,
          let fragment = components.fragment,
          !fragment.isEmpty
    else { return nil }

    if fragment.contains("site=") && fragment.contains("owner=") {
        var params: [String: String] = [:]
        for part in fragment.split(separator: "&") {
            let pieces = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard pieces.count == 2,
                  let key = String(pieces[0]).removingPercentEncoding,
                  let value = String(pieces[1]).removingPercentEncoding
            else { continue }
            params[key] = value
        }
        guard let rawSite = params["site"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              let owner = params["owner"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              isLowerHex64(owner)
        else { return nil }

        let normalizedSite: String
        if rawSite.lowercased().hasPrefix("https://") {
            guard let siteComp = URLComponents(string: rawSite),
                  let host = siteComp.host?.lowercased(),
                  siteComp.user == nil,
                  siteComp.password == nil,
                  siteComp.query == nil,
                  siteComp.fragment == nil,
                  siteComp.path.isEmpty || siteComp.path == "/",
                  !isDisallowedPrivateHost(host)
            else { return nil }
            let authority = siteComp.port.map { "\(host):\($0)" } ?? host
            normalizedSite = "https://\(authority)"
        } else {
            guard isSafePortalSiteToken(rawSite) else { return nil }
            let authority = rawSite.split(separator: "/", maxSplits: 1).first.map(String.init) ?? ""
            let host = authority.split(separator: ":", maxSplits: 1).first.map { String($0).lowercased() } ?? ""
            guard !isDisallowedPrivateHost(host) else { return nil }
            normalizedSite = "https://\(rawSite.trimmingCharacters(in: CharacterSet(charactersIn: "/")))"
        }
        return .sitePointer(siteOrigin: normalizedSite, ownerKeyHash: owner)
    }

    if isCanonicalBase64Url64(fragment) {
        return .onlinePortal(id: fragment)
    }
    return nil
}

// MARK: - Online Procedure Form Models & Client

public enum ProcedureAnswerValue: Equatable, Sendable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case stringArray([String])

    public var displayText: String {
        switch self {
        case let .string(s): return s
        case let .number(n): return n.truncatingRemainder(dividingBy: 1) == 0 ? String(Int64(n)) : String(n)
        case let .bool(b): return b ? "はい" : "いいえ"
        case let .stringArray(arr): return arr.joined(separator: "、")
        }
    }

    fileprivate var jsonObject: Any {
        switch self {
        case let .string(s): return s
        case let .number(n):
            if n.isFinite && n.truncatingRemainder(dividingBy: 1) == 0 &&
                n >= Double(Int64.min) && n <= Double(Int64.max)
            {
                return Int64(n)
            }
            return n
        case let .bool(b): return b
        case let .stringArray(arr): return arr
        }
    }
}

public struct ProcedureQuestion: Equatable, Sendable, Identifiable {
    public let id: String
    public let label: String
    public let type: String
    public let required: Bool
    public let help: String?
    public let inputHint: String?
    public let options: [String]
    public let fromIdClaim: String?

    public init(
        id: String,
        label: String,
        type: String,
        required: Bool,
        help: String? = nil,
        inputHint: String? = nil,
        options: [String] = [],
        fromIdClaim: String? = nil
    ) {
        self.id = id
        self.label = label
        self.type = type
        self.required = required
        self.help = help
        self.inputHint = inputHint
        self.options = options
        self.fromIdClaim = fromIdClaim
    }

    public func validate(_ value: ProcedureAnswerValue?) throws -> ProcedureAnswerValue? {
        let blank: Bool
        if let value {
            switch value {
            case let .string(s): blank = s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            case let .stringArray(arr): blank = arr.isEmpty
            default: blank = false
            }
        } else {
            blank = true
        }
        if blank {
            if required {
                throw ProcedurePortalError.validationError("「\(label)」の回答を確認してください。")
            }
            return nil
        }
        guard let value else { return nil }
        switch type {
        case "text", "textarea":
            if case let .string(s) = value {
                let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty && trimmed.count <= 2048 { return .string(trimmed) }
            }
        case "date":
            if case let .string(s) = value, isValidIsoDate(s) {
                return .string(s)
            }
        case "number":
            if case let .number(n) = value, n.isFinite {
                return .number(n)
            }
            if case let .string(s) = value, let n = Double(s), n.isFinite {
                return .number(n)
            }
        case "boolean":
            if case let .bool(b) = value { return .bool(b) }
        case "select":
            if case let .string(s) = value, options.contains(s) { return .string(s) }
        case "multiselect":
            if case let .stringArray(arr) = value,
               !arr.isEmpty,
               Set(arr).count == arr.count,
               arr.allSatisfy({ options.contains($0) })
            { return .stringArray(arr) }
        default:
            break
        }
        throw ProcedurePortalError.validationError("「\(label)」の回答を確認してください。")
    }
}

public struct ProcedureFaq: Equatable, Sendable {
    public let question: String
    public let answer: String

    public init(question: String, answer: String) {
        self.question = question
        self.answer = answer
    }
}

public struct OpenOnlineProcedure: Equatable, Sendable {
    public let title: String
    public let version: String
    public let organizerCode: String
    public let guidance: [String: String]
    public let faq: [ProcedureFaq]
    public let questions: [ProcedureQuestion]
    internal let owner: String
    internal let formDigest: String
    internal let rosterId: String
    internal let manifestJson: String
    internal let verifiedFormJson: String

    public func normalize(_ answers: [String: ProcedureAnswerValue]) throws -> [String: ProcedureAnswerValue] {
        var result: [String: ProcedureAnswerValue] = [:]
        for question in questions {
            if let valid = try question.validate(answers[question.id]) {
                result[question.id] = valid
            }
        }
        return result
    }
}

public final class OnlineProcedureClient: @unchecked Sendable {
    private let session: URLSession
    private let relayBase: String
    private let noRedirectDelegate = PortalNoRedirectDelegate()

    public init(session: URLSession = .shared, relayBase: String = defaultPortalRelay) {
        self.session = session
        self.relayBase = relayBase.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    public func open(id: String, expectedOwnerHash: String? = nil, nowSec: Int64 = Int64(Date().timeIntervalSince1970)) async throws -> OpenOnlineProcedure {
        guard onlineProcedureId(url: "https://\(portalSendHost)/app/form/#\(id)") == id,
              let link = decodeBase64Url(id), link.count == 64
        else {
            throw ProcedurePortalError.invalidURL("不正なフォーム ID です。")
        }
        let owner = hexString(link.prefix(32))
        if let expectedOwnerHash, owner != expectedOwnerHash {
            throw ProcedurePortalError.unauthorizedDepartment("フォーム発行者がポータルで委任された担当課と一致しません。")
        }
        guard let url = URL(string: "\(relayBase)/forms/\(id)") else {
            throw ProcedurePortalError.invalidURL("不正なフォーム URL です。")
        }
        let record = try await fetchJsonObject(url: url, maxBytes: 70 * 1024)
        let did = try reqString(record, "did")
        let token = try reqString(record, "token")
        guard token.utf8.count <= maxFormBytes,
              Data(SHA256.hash(data: Data(token.utf8))) == link.suffix(32)
        else {
            throw ProcedurePortalError.invalidFormat("フォームのハッシュ検証に失敗しました。")
        }
        guard try keyHashFromDidStr(did: did) == owner else {
            throw ProcedurePortalError.unauthorizedDepartment("フォームの DID が owner と一致しません。")
        }
        return try await parseVerifiedForm(token: token, did: did, owner: owner, nowSec: nowSec)
    }

    public func openInline(token: String, expectedDid: String, nowSec: Int64 = Int64(Date().timeIntervalSince1970)) async throws -> OpenOnlineProcedure {
        guard token.utf8.count <= maxFormBytes else {
            throw ProcedurePortalError.invalidFormat("インラインフォームがサイズ上限を超えています。")
        }
        let owner = try keyHashFromDidStr(did: expectedDid)
        return try await parseVerifiedForm(token: token, did: expectedDid, owner: owner, nowSec: nowSec)
    }

    private func parseVerifiedForm(token: String, did: String, owner: String, nowSec: Int64) async throws -> OpenOnlineProcedure {
        let payload = try verifyProcedureForm(token: token, receiverDid: did)
        guard let data = payload.data(using: .utf8),
              let form = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw ProcedurePortalError.invalidFormat("フォーム JSON の解析に失敗しました。")
        }
        guard (try reqString(form, "schema")) == "sorane.spot.form.v2",
              (try reqString(form, "receiverDid")) == did,
              (try reqString(form, "relay")) == relayBase
        else {
            throw ProcedurePortalError.invalidFormat("フォームの検証に失敗しました。")
        }
        if let expiry = (form["expiresAt"] as? NSNumber)?.int64Value, nowSec > expiry {
            throw ProcedurePortalError.expired("このフォームの有効期限が切れています。")
        }
        guard let rawFields = form["fields"] as? [[String: Any]], (1...24).contains(rawFields.count) else {
            throw ProcedurePortalError.invalidFormat("フォーム項目数が不正です。")
        }
        let allowedTypes: Set<String> = ["text", "textarea", "date", "number", "boolean", "select", "multiselect"]
        var questions: [ProcedureQuestion] = []
        var seenIds = Set<String>()
        for f in rawFields {
            let fid = try reqString(f, "id")
            let label = try reqString(f, "label")
            let type = try reqString(f, "type")
            guard allowedTypes.contains(type), (f["sensitivity"] as? String) != "restricted" else {
                throw ProcedurePortalError.invalidFormat("このフォームの回答項目はアプリ版でまだ利用できません。")
            }
            guard seenIds.insert(fid).inserted else {
                throw ProcedurePortalError.invalidFormat("重複したフィールド ID です: \(fid)")
            }
            let opts = (f["options"] as? [String]) ?? []
            let fromClaim = (f["from_id_claim"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            questions.append(ProcedureQuestion(
                id: fid,
                label: label,
                type: type,
                required: (f["required"] as? Bool) ?? false,
                help: f["input_help"] as? String,
                inputHint: type == "text" ? (f["input_hint"] as? String) : nil,
                options: opts,
                fromIdClaim: fromClaim
            ))
        }
        guard let procedure = form["procedure"] as? [String: Any] else {
            throw ProcedurePortalError.invalidFormat("procedure メタデータがありません。")
        }
        let guide = (procedure["guidance"] as? [String: Any]) ?? [:]
        let allowedGuideKeys: Set<String> = ["overview", "purpose", "instructions", "documents", "deadline", "contact"]
        var guidanceMap: [String: String] = [:]
        for (k, v) in guide where allowedGuideKeys.contains(k) {
            if let s = v as? String { guidanceMap[k] = s }
        }
        let faqList = ((guide["faq"] as? [[String: Any]]) ?? []).compactMap { item -> ProcedureFaq? in
            guard let q = item["question"] as? String, let a = item["answer"] as? String else { return nil }
            return ProcedureFaq(question: q, answer: a)
        }

        let sendClient = SendClient(relayBase: relayBase, session: session, enforceSsrf: false)
        let manifestJson = try await sendClient.getManifestJson(keyHash: owner)
        guard let manifestData = manifestJson.data(using: .utf8),
              let manifestObj = try JSONSerialization.jsonObject(with: manifestData) as? [String: Any],
              (manifestObj["subject_did"] as? String) == did,
              let relays = manifestObj["relays"] as? [[String: Any]],
              relays.count == 1,
              (relays[0]["url"] as? String) == relayBase,
              let provider = relays[0]["provider"] as? String,
              provider == "cloudflare" || provider == "custom"
        else {
            throw ProcedurePortalError.unauthorizedDepartment("宛先マニフェストの検証に失敗しました。")
        }

        let digest = base64UrlEncode(Data(SHA256.hash(data: data)))
        return OpenOnlineProcedure(
            title: try reqString(form, "title"),
            version: try reqString(procedure, "version"),
            organizerCode: formatOrganizerCode(owner),
            guidance: guidanceMap,
            faq: faqList,
            questions: questions,
            owner: owner,
            formDigest: digest,
            rosterId: try reqString(form, "rosterId"),
            manifestJson: manifestJson,
            verifiedFormJson: payload
        )
    }

    public func seal(form: OpenOnlineProcedure, answers: [String: ProcedureAnswerValue], nowSec: UInt64 = UInt64(Date().timeIntervalSince1970)) throws -> SealedEnvelope {
        let normalized = try form.normalize(answers)
        var rawDict: [String: Any] = [:]
        for (k, v) in normalized { rawDict[k] = v.jsonObject }
        let jsonData = try JSONSerialization.data(withJSONObject: rawDict, options: [.sortedKeys])
        guard jsonData.count <= 8192, let answersJson = String(data: jsonData, encoding: .utf8) else {
            throw ProcedurePortalError.validationError("回答が長すぎます。")
        }
        var nonce = Data(count: 12)
        for i in 0..<12 { nonce[i] = UInt8.random(in: 0...255) }
        let entryId = "ent_\(base64UrlEncode(nonce))"
        return try sealProcedureResponseWithForm(
            recipientManifestJson: form.manifestJson,
            formJson: form.verifiedFormJson,
            formSha256: form.formDigest,
            rosterId: form.rosterId,
            entryId: entryId,
            answersJson: answersJson,
            nowSec: nowSec
        )
    }

    public func submit(form: OpenOnlineProcedure, sealed: SealedEnvelope) async throws {
        guard let url = URL(string: "\(relayBase)/submit") else {
            throw ProcedurePortalError.invalidURL("不正な送信先 URL です。")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/cose", forHTTPHeaderField: "Content-Type")
        request.setValue(form.owner, forHTTPHeaderField: "x-delivery-recipient-bucket")
        request.httpBody = sealed.coseBytes
        let (data, response) = try await session.data(for: request, delegate: noRedirectDelegate)
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw ProcedurePortalError.networkFailure("受付に接続できませんでした。")
        }
        let accepted = (obj["accepted"] as? [String]) ?? []
        let duplicates = (obj["duplicates"] as? [String]) ?? []
        guard accepted.contains(sealed.envelopeId) || duplicates.contains(sealed.envelopeId) else {
            throw ProcedurePortalError.networkFailure("送信の受付確認が取れませんでした。")
        }
    }

    fileprivate func fetchJsonObject(url: URL, maxBytes: Int) async throws -> [String: Any] {
        let (data, response) = try await session.data(for: URLRequest(url: url), delegate: noRedirectDelegate)
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw ProcedurePortalError.networkFailure("受付に接続できませんでした。")
        }
        guard data.count <= maxBytes,
              let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw ProcedurePortalError.invalidFormat("応答サイズまたは JSON 形式が不正です。")
        }
        return obj
    }
}

// MARK: - Procedure Portal Models & Concierge

public struct PortalDepartmentDelegation: Equatable, Sendable, Identifiable {
    public var id: String { departmentId }
    public let departmentId: String
    public let departmentName: String
    public let departmentDid: String
    public let allowedProcedureIds: [String]
    public let expiresAt: Int64
}

public struct PortalFaqEntry: Equatable, Sendable, Identifiable {
    public let id: String
    public let question: String
    public let answer: String
    public let category: String?
    public let keywords: [String]
    public let relatedProcedureIds: [String]
}

public struct PortalTriageQuestion: Equatable, Sendable, Identifiable {
    public let id: String
    public let prompt: String
    public let type: String
    public let options: [String]
}

public struct PortalFormRef: Equatable, Sendable {
    public let kind: String
    public let value: String
}

public indirect enum PortalEligibilityCondition: Equatable, Sendable {
    case equals(question: String, value: ProcedureAnswerValue)
    case oneOf(question: String, values: [String])
    case all([PortalEligibilityCondition])
    case any([PortalEligibilityCondition])
    case not(PortalEligibilityCondition)

    static func parse(_ raw: Any?) -> PortalEligibilityCondition? {
        guard let obj = raw as? [String: Any] else { return nil }
        if let arr = obj["all"] as? [Any] {
            return .all(arr.compactMap { parse($0) })
        }
        if let arr = obj["any"] as? [Any] {
            return .any(arr.compactMap { parse($0) })
        }
        if let inner = obj["not"] {
            guard let parsed = parse(inner) else { return nil }
            return .not(parsed)
        }
        guard let q = obj["question"] as? String else { return nil }
        if let eq = obj["equals"] {
            if let b = eq as? Bool { return .equals(question: q, value: .bool(b)) }
            if let s = eq as? String { return .equals(question: q, value: .string(s)) }
            if let n = eq as? NSNumber { return .equals(question: q, value: .number(n.doubleValue)) }
        }
        if let arr = obj["in"] as? [String] {
            return .oneOf(question: q, values: arr)
        }
        return nil
    }
}

public struct PortalProcedureEntry: Equatable, Sendable, Identifiable {
    public var id: String { procedureId }
    public let procedureId: String
    public let title: String
    public let summary: String
    public let departmentId: String?
    public let triggers: [String]
    public let eligibility: PortalEligibilityCondition?
    public let matchReason: String
    public let estimatedMinutes: Int?
    public let walletHints: [String]
    public let formRef: PortalFormRef
}

public struct PortalFallbackGuidance: Equatable, Sendable {
    public let outOfScopeMessage: String
    public let contactLabel: String?
    public let contactPhone: String?
    public let externalFaqUrl: String?
}

public struct PortalProcedureTarget: Equatable, Sendable {
    public let signerDid: String
    public let departmentName: String
    public let departmentId: String?
    public let delegated: Bool
    public let organizerCode: String
    public let expiresAt: Int64

    public init(
        signerDid: String,
        departmentName: String,
        departmentId: String? = nil,
        delegated: Bool,
        organizerCode: String,
        expiresAt: Int64
    ) {
        self.signerDid = signerDid
        self.departmentName = departmentName
        self.departmentId = departmentId
        self.delegated = delegated
        self.organizerCode = organizerCode
        self.expiresAt = expiresAt
    }
}

public enum PortalEligibilityStatus: String, Equatable, Sendable {
    case matched
    case ineligible
    case needsInput = "needs_input"
}

public struct PortalProcedureEvaluation: Equatable, Sendable, Identifiable {
    public var id: String { procedure.procedureId }
    public let procedure: PortalProcedureEntry
    public let status: PortalEligibilityStatus
    public let missingQuestionIds: [String]
    public let triggerMatches: [String]
    public let score: Double
}

public struct PortalConciergeReply: Equatable, Sendable {
    public let faqHits: [PortalFaqEntry]
    public let nextQuestions: [PortalTriageQuestion]
    public let recommendations: [PortalProcedureEvaluation]
    public let outOfScope: Bool
    public let fallbackGuidance: PortalFallbackGuidance?
}

public struct OpenedSitePortal: Equatable, Sendable {
    public let portal: OpenProcedurePortal
    public let seq: Int64
    public let siteOrigin: String
}

public struct ResolvedPortalProcedure: Equatable, Sendable {
    public let entry: PortalProcedureEntry
    public let target: PortalProcedureTarget
    public let form: OpenOnlineProcedure
}

public struct OpenProcedurePortal: Equatable, Sendable {
    public let portalId: String
    public let version: String
    public let title: String
    public let organizerDid: String
    public let organizerName: String
    public let organizerCode: String
    public let welcomeMessage: String
    public let quickPrompts: [String]
    public let faqs: [PortalFaqEntry]
    public let triageQuestions: [PortalTriageQuestion]
    public let procedures: [PortalProcedureEntry]
    public let delegatedDepartments: [PortalDepartmentDelegation]
    public let fallbackGuidance: PortalFallbackGuidance
    public let issuedAt: Int64
    public let expiresAt: Int64

    /// Closed-world search strictly over verified portal FAQs.
    public func searchFaqs(query: String, limit: Int = 3) -> [PortalFaqEntry] {
        let qNorm = normalizeJa(query)
        guard !qNorm.isEmpty else { return [] }
        let qBigrams = charBigrams(qNorm)
        var scored: [(PortalFaqEntry, Double)] = []
        for faq in faqs {
            var score = 0.0
            score += scoreTextMatch(qNorm: qNorm, qBigrams: qBigrams, text: faq.question, weight: 3.0)
            score += scoreTextMatch(qNorm: qNorm, qBigrams: qBigrams, text: faq.answer, weight: 1.4)
            if !faq.keywords.isEmpty {
                for kw in faq.keywords {
                    let kwNorm = normalizeJa(kw)
                    if !kwNorm.isEmpty && (qNorm.contains(kwNorm) || kwNorm.contains(qNorm)) {
                        score += 4.0
                    }
                }
                score += scoreTextMatch(qNorm: qNorm, qBigrams: qBigrams, text: faq.keywords.joined(separator: " "), weight: 2.2)
            }
            if let cat = faq.category {
                score += scoreTextMatch(qNorm: qNorm, qBigrams: qBigrams, text: cat, weight: 1.2)
            }
            if score >= 1.6 { scored.append((faq, score)) }
        }
        return scored.sorted { $0.1 > $1.1 }.prefix(limit).map { $0.0 }
    }

    /// 3-valued Kleene deterministic eligibility evaluation.
    public func evaluateEligibility(
        _ condition: PortalEligibilityCondition?,
        triageAnswers: [String: ProcedureAnswerValue]
    ) -> PortalEligibilityStatus {
        guard let condition else { return .matched }
        switch condition {
        case let .all(items):
            var hasNeedsInput = false
            for sub in items {
                switch evaluateEligibility(sub, triageAnswers: triageAnswers) {
                case .ineligible: return .ineligible
                case .needsInput: hasNeedsInput = true
                case .matched: break
                }
            }
            return hasNeedsInput ? .needsInput : .matched
        case let .any(items):
            var hasNeedsInput = false
            for sub in items {
                switch evaluateEligibility(sub, triageAnswers: triageAnswers) {
                case .matched: return .matched
                case .needsInput: hasNeedsInput = true
                case .ineligible: break
                }
            }
            return hasNeedsInput ? .needsInput : .ineligible
        case let .not(inner):
            switch evaluateEligibility(inner, triageAnswers: triageAnswers) {
            case .matched: return .ineligible
            case .ineligible: return .matched
            case .needsInput: return .needsInput
            }
        case let .equals(question, expected):
            guard let actual = triageAnswers[question], !isBlankTriageValue(actual) else {
                return .needsInput
            }
            if case let .stringArray(arr) = actual {
                return arr.contains(expected.displayText) ? .matched : .ineligible
            }
            return actual == expected ? .matched : .ineligible
        case let .oneOf(question, values):
            guard let actual = triageAnswers[question], !isBlankTriageValue(actual) else {
                return .needsInput
            }
            let allowed = Set(values)
            if case let .stringArray(arr) = actual {
                return arr.contains(where: { allowed.contains($0) }) ? .matched : .ineligible
            }
            return allowed.contains(actual.displayText) ? .matched : .ineligible
        }
    }

    public func collectMissingQuestions(
        _ condition: PortalEligibilityCondition?,
        triageAnswers: [String: ProcedureAnswerValue]
    ) -> [String] {
        var result: [String] = []
        func visit(_ node: PortalEligibilityCondition?) {
            guard let node else { return }
            switch node {
            case let .all(items), let .any(items):
                for item in items { visit(item) }
            case let .not(inner):
                visit(inner)
            case let .equals(q, _), let .oneOf(q, _):
                if let actual = triageAnswers[q], !isBlankTriageValue(actual) { return }
                if !result.contains(q) { result.append(q) }
            }
        }
        visit(condition)
        return result
    }

    public func runConciergeTurn(
        query: String,
        triageAnswers: [String: ProcedureAnswerValue] = [:]
    ) -> PortalConciergeReply {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let faqHits = trimmed.isEmpty ? [] : searchFaqs(query: trimmed, limit: 3)
        let qNorm = normalizeJa(trimmed)
        let qBigrams = charBigrams(qNorm)
        let evaluations: [PortalProcedureEvaluation] = procedures.map { proc in
            let status = evaluateEligibility(proc.eligibility, triageAnswers: triageAnswers)
            let missing = collectMissingQuestions(proc.eligibility, triageAnswers: triageAnswers)
            var matched: [String] = []
            var triggerScore = 0.0
            if !qNorm.isEmpty {
                for tr in proc.triggers {
                    let trNorm = normalizeJa(tr)
                    if !trNorm.isEmpty && (qNorm.contains(trNorm) || trNorm.contains(qNorm)) {
                        if !matched.contains(tr) { matched.append(tr) }
                        triggerScore += 3.5
                    }
                }
                let titleScore = scoreTextMatch(qNorm: qNorm, qBigrams: qBigrams, text: proc.title, weight: 2.0)
                if titleScore >= 2.0 { triggerScore += titleScore }
            }
            let weight: Double = status == .matched ? 100 : (status == .needsInput ? 50 : 0)
            return PortalProcedureEvaluation(
                procedure: proc,
                status: status,
                missingQuestionIds: missing,
                triggerMatches: matched,
                score: weight + triggerScore
            )
        }.sorted { $0.score > $1.score }

        let hasTriggerHit = evaluations.contains { !$0.triggerMatches.isEmpty }
        let hasTriageProgress = triageAnswers.values.contains { !isBlankTriageValue($0) }
        let outOfScope = !trimmed.isEmpty && faqHits.isEmpty && !hasTriggerHit && !hasTriageProgress

        let qById = Dictionary(uniqueKeysWithValues: triageQuestions.map { ($0.id, $0) })
        var missingIds: [String] = []
        if !outOfScope {
            let faqRelated = Set(faqHits.flatMap { $0.relatedProcedureIds })
            let prioritized = evaluations.filter { ev in
                ev.status == .needsInput && (trimmed.isEmpty || !ev.triggerMatches.isEmpty || faqRelated.contains(ev.procedure.procedureId))
            }
            let source = prioritized.isEmpty ? evaluations.filter { $0.status == .needsInput } : prioritized
            for ev in source {
                for qid in ev.missingQuestionIds where !missingIds.contains(qid) {
                    missingIds.append(qid)
                }
            }
        }
        let nextQuestions = missingIds.compactMap { qById[$0] }.prefix(2).map { $0 }
        let recommendations = outOfScope
            ? []
            : evaluations.filter { $0.status == .matched || ($0.status == .needsInput && !$0.triggerMatches.isEmpty) }
        return PortalConciergeReply(
            faqHits: faqHits,
            nextQuestions: nextQuestions,
            recommendations: recommendations,
            outOfScope: outOfScope,
            fallbackGuidance: outOfScope ? fallbackGuidance : nil
        )
    }

    public func expectedSignerForProcedure(
        procedureId: String,
        nowSec: Int64 = Int64(Date().timeIntervalSince1970)
    ) throws -> PortalProcedureTarget {
        guard nowSec <= expiresAt else {
            throw ProcedurePortalError.expired("手続きポータルの有効期限が切れています。")
        }
        guard let entry = procedures.first(where: { $0.procedureId == procedureId }) else {
            throw ProcedurePortalError.invalidFormat("ポータルに手続きが含まれていません: \(procedureId)")
        }
        guard let depId = entry.departmentId else {
            return PortalProcedureTarget(
                signerDid: organizerDid,
                departmentName: organizerName,
                departmentId: nil,
                delegated: false,
                organizerCode: organizerCode,
                expiresAt: expiresAt
            )
        }
        guard let dep = delegatedDepartments.first(where: { $0.departmentId == depId }) else {
            throw ProcedurePortalError.unauthorizedDepartment("未定義の委任先担当課です: \(depId)")
        }
        guard dep.allowedProcedureIds.contains(procedureId) else {
            throw ProcedurePortalError.unauthorizedDepartment("担当課 \(depId) には手続き \(procedureId) の委任がありません。")
        }
        guard dep.expiresAt <= expiresAt else {
            throw ProcedurePortalError.expired("委任先の有効期限がポータル有効期限を超えています。")
        }
        guard nowSec <= dep.expiresAt else {
            throw ProcedurePortalError.expired("担当課 \(depId) の委任期限が切れています。")
        }
        let depHash = try keyHashFromDidStr(did: dep.departmentDid)
        return PortalProcedureTarget(
            signerDid: dep.departmentDid,
            departmentName: dep.departmentName,
            departmentId: dep.departmentId,
            delegated: true,
            organizerCode: formatOrganizerCode(depHash),
            expiresAt: dep.expiresAt
        )
    }

    public static func fromVerifiedJson(
        _ payloadJson: String,
        expectedOrganizerDid: String,
        nowSec: Int64 = Int64(Date().timeIntervalSince1970)
    ) throws -> OpenProcedurePortal {
        guard let data = payloadJson.data(using: .utf8),
              let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            throw ProcedurePortalError.invalidFormat("ポータル JSON の解析に失敗しました。")
        }
        guard (try reqString(obj, "schema")) == portalSchema else {
            throw ProcedurePortalError.invalidFormat("未対応のポータル形式です。")
        }
        let organizerDid = try reqString(obj, "organizer_did")
        guard organizerDid.hasPrefix("did:jwk:"), organizerDid == expectedOrganizerDid else {
            throw ProcedurePortalError.unauthorizedDepartment("ポータルの発行者 DID が一致しません。")
        }
        guard let issuedAt = (obj["issued_at"] as? NSNumber)?.int64Value,
              let expiresAt = (obj["expires_at"] as? NSNumber)?.int64Value,
              issuedAt > 0, expiresAt > issuedAt
        else {
            throw ProcedurePortalError.invalidFormat("ポータルの有効期間が不正です。")
        }
        guard nowSec < expiresAt else {
            throw ProcedurePortalError.expired("手続きポータルの有効期限が切れています。")
        }
        guard let rawFaqs = obj["faqs"] as? [[String: Any]], (1...64).contains(rawFaqs.count) else {
            throw ProcedurePortalError.invalidFormat("faqs は 1〜64 件必要です。")
        }
        let faqs = try rawFaqs.map { f in
            PortalFaqEntry(
                id: try reqString(f, "id"),
                question: try reqString(f, "question"),
                answer: try reqString(f, "answer"),
                category: f["category"] as? String,
                keywords: (f["keywords"] as? [String]) ?? [],
                relatedProcedureIds: (f["related_procedure_ids"] as? [String]) ?? []
            )
        }
        let triageQuestions = try ((obj["triage_questions"] as? [[String: Any]]) ?? []).map { q in
            PortalTriageQuestion(
                id: try reqString(q, "id"),
                prompt: try reqString(q, "prompt"),
                type: try reqString(q, "type"),
                options: (q["options"] as? [String]) ?? []
            )
        }
        guard let rawProcedures = obj["procedures"] as? [[String: Any]], !rawProcedures.isEmpty else {
            throw ProcedurePortalError.invalidFormat("procedures は 1 件以上必要です。")
        }
        var procedures: [PortalProcedureEntry] = []
        var procIds = Set<String>()
        for p in rawProcedures {
            let pid = try reqString(p, "procedure_id")
            guard isSafeEntryId(pid), procIds.insert(pid).inserted else {
                throw ProcedurePortalError.invalidFormat("不正または重複した procedure_id です: \(pid)")
            }
            guard let refObj = p["form_ref"] as? [String: Any] else {
                throw ProcedurePortalError.invalidFormat("form_ref がありません。")
            }
            let kind = try reqString(refObj, "kind")
            guard kind == "online_form_id" || kind == "inline_spot_v2" else {
                throw ProcedurePortalError.invalidFormat("未対応の form_ref kind です: \(kind)")
            }
            let depId = (p["department_id"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            procedures.append(PortalProcedureEntry(
                procedureId: pid,
                title: try reqString(p, "title"),
                summary: try reqString(p, "summary"),
                departmentId: depId,
                triggers: (p["triggers"] as? [String]) ?? [],
                eligibility: PortalEligibilityCondition.parse(p["eligibility"]),
                matchReason: try reqString(p, "match_reason"),
                estimatedMinutes: (p["estimated_minutes"] as? NSNumber)?.intValue,
                walletHints: (p["wallet_hints"] as? [String]) ?? [],
                formRef: PortalFormRef(kind: kind, value: try reqString(refObj, "value"))
            ))
        }

        let rawDeps = (obj["delegated_departments"] as? [[String: Any]]) ?? []
        guard rawDeps.count <= maxDelegatedDepartments else {
            throw ProcedurePortalError.invalidFormat("delegated_departments が上限を超えています。")
        }
        var seenDeps = Set<String>()
        var delegations: [PortalDepartmentDelegation] = []
        for d in rawDeps {
            let depId = try reqString(d, "department_id")
            guard isSafeEntryId(depId), seenDeps.insert(depId).inserted else {
                throw ProcedurePortalError.invalidFormat("不正または重複した department_id です: \(depId)")
            }
            let depDid = try reqString(d, "department_did")
            guard depDid.hasPrefix("did:jwk:") else {
                throw ProcedurePortalError.unauthorizedDepartment("department_did は did:jwk である必要があります。")
            }
            guard let allowed = d["allowed_procedure_ids"] as? [String],
                  !allowed.isEmpty,
                  Set(allowed).count == allowed.count,
                  allowed.allSatisfy({ procIds.contains($0) })
            else {
                throw ProcedurePortalError.unauthorizedDepartment("担当課 \(depId) の allowed_procedure_ids が不正です。")
            }
            guard let depExp = (d["expires_at"] as? NSNumber)?.int64Value,
                  depExp > issuedAt, depExp <= expiresAt
            else {
                throw ProcedurePortalError.expired("担当課 \(depId) の expires_at が不正です。")
            }
            delegations.append(PortalDepartmentDelegation(
                departmentId: depId,
                departmentName: try reqString(d, "department_name"),
                departmentDid: depDid,
                allowedProcedureIds: allowed,
                expiresAt: depExp
            ))
        }

        let depById = Dictionary(uniqueKeysWithValues: delegations.map { ($0.departmentId, $0) })
        let organizerOwnerHash = try keyHashFromDidStr(did: organizerDid)
        for proc in procedures {
            let expectedOwnerHash: String
            if let depId = proc.departmentId {
                guard let dep = depById[depId] else {
                    throw ProcedurePortalError.unauthorizedDepartment("未定義の委任先担当課です: \(depId)")
                }
                guard dep.allowedProcedureIds.contains(proc.procedureId) else {
                    throw ProcedurePortalError.unauthorizedDepartment("担当課 \(depId) に手続き \(proc.procedureId) の委任がありません。")
                }
                expectedOwnerHash = try keyHashFromDidStr(did: dep.departmentDid)
            } else {
                expectedOwnerHash = organizerOwnerHash
            }
            if proc.formRef.kind == "online_form_id" {
                guard parseOnlineFormOwnerHash(proc.formRef.value) == expectedOwnerHash else {
                    throw ProcedurePortalError.unauthorizedDepartment("手続き \(proc.procedureId) の form_ref 発行者が一致しません。")
                }
            }
        }

        guard let fb = obj["fallback_guidance"] as? [String: Any] else {
            throw ProcedurePortalError.invalidFormat("fallback_guidance がありません。")
        }
        let fallback = PortalFallbackGuidance(
            outOfScopeMessage: try reqString(fb, "out_of_scope_message"),
            contactLabel: fb["contact_label"] as? String,
            contactPhone: fb["contact_phone"] as? String,
            externalFaqUrl: fb["external_faq_url"] as? String
        )

        return OpenProcedurePortal(
            portalId: try reqString(obj, "portal_id"),
            version: try reqString(obj, "version"),
            title: try reqString(obj, "title"),
            organizerDid: organizerDid,
            organizerName: try reqString(obj, "organizer_name"),
            organizerCode: formatOrganizerCode(organizerOwnerHash),
            welcomeMessage: try reqString(obj, "welcome_message"),
            quickPrompts: (obj["quick_prompts"] as? [String]) ?? [],
            faqs: faqs,
            triageQuestions: triageQuestions,
            procedures: procedures,
            delegatedDepartments: delegations,
            fallbackGuidance: fallback,
            issuedAt: issuedAt,
            expiresAt: expiresAt
        )
    }
}

public final class ProcedurePortalClient: @unchecked Sendable {
    private let session: URLSession
    private let relayBase: String
    private let formClient: OnlineProcedureClient

    public init(session: URLSession = .shared, relayBase: String = defaultPortalRelay) {
        let trimmed = relayBase.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.session = session
        self.relayBase = trimmed
        self.formClient = OnlineProcedureClient(session: session, relayBase: trimmed)
    }

    public func open(id: String, nowSec: Int64 = Int64(Date().timeIntervalSince1970)) async throws -> OpenProcedurePortal {
        guard isCanonicalBase64Url64(id), let link = decodeBase64Url(id), link.count == 64 else {
            throw ProcedurePortalError.invalidURL("不正なポータル ID です。")
        }
        let owner = hexString(link.prefix(32))
        guard let url = URL(string: "\(relayBase)/forms/\(id)") else {
            throw ProcedurePortalError.invalidURL("不正なポータル URL です。")
        }
        let record = try await formClient.fetchJsonObject(url: url, maxBytes: 70 * 1024)
        let did = try reqString(record, "did")
        let token = try reqString(record, "token")
        guard token.utf8.count <= maxFormBytes,
              Data(SHA256.hash(data: Data(token.utf8))) == link.suffix(32)
        else {
            throw ProcedurePortalError.invalidFormat("ポータルのハッシュ検証に失敗しました。")
        }
        guard try keyHashFromDidStr(did: did) == owner else {
            throw ProcedurePortalError.unauthorizedDepartment("ポータル発行者 DID が owner と一致しません。")
        }
        let payloadJson = try verifyProcedurePortal(token: token, organizerDid: did)
        return try OpenProcedurePortal.fromVerifiedJson(payloadJson, expectedOrganizerDid: did, nowSec: nowSec)
    }

    public func openFromSite(
        siteOrigin: String,
        ownerKeyHash: String,
        minSeq: Int64 = 0,
        nowSec: Int64 = Int64(Date().timeIntervalSince1970),
        allowLocalHttp: Bool = false
    ) async throws -> OpenedSitePortal {
        guard isLowerHex64(ownerKeyHash) else {
            throw ProcedurePortalError.invalidURL("不正な owner ハッシュです。")
        }
        let origin = try validateSiteOrigin(siteOrigin, allowLocalHttp: allowLocalHttp)
        guard let pointerUrl = URL(string: "\(origin)\(portalPointerWellKnownPath)") else {
            throw ProcedurePortalError.invalidURL("不正なポインタ URL です。")
        }
        let pointerObj = try await formClient.fetchJsonObject(url: pointerUrl, maxBytes: portalPointerMaxBytes)
        guard (try reqString(pointerObj, "schema")) == portalPointerSchema else {
            throw ProcedurePortalError.invalidFormat("未対応のポータルポインタ形式です。")
        }
        let organizerDid = try reqString(pointerObj, "organizer_did")
        guard organizerDid.hasPrefix("did:jwk:"),
              try keyHashFromDidStr(did: organizerDid) == ownerKeyHash
        else {
            throw ProcedurePortalError.unauthorizedDepartment("ポータルポインタの DID が owner と一致しません。")
        }
        guard let seq = (pointerObj["seq"] as? NSNumber)?.int64Value, seq >= 1 else {
            throw ProcedurePortalError.invalidFormat("ポータルポインタの seq が不正です。")
        }
        guard seq >= minSeq else {
            throw ProcedurePortalError.pointerRollback(expectedAtLeast: minSeq, got: seq)
        }
        let portalId = try reqString(pointerObj, "portal_id")
        guard parseOnlineFormOwnerHash(portalId) == ownerKeyHash else {
            throw ProcedurePortalError.unauthorizedDepartment("ポータルポインタの portal_id owner が一致しません。")
        }
        if let exp = (pointerObj["expires_at"] as? NSNumber)?.int64Value, exp <= nowSec {
            throw ProcedurePortalError.expired("ポータルポインタの有効期限が切れています。")
        }
        let proof = try reqString(pointerObj, "proof")
        let verifiedPayload = try verifyPortalPointer(token: "sorane-portal-ptr:\(proof)", organizerDid: organizerDid)
        guard let verifiedData = verifiedPayload.data(using: .utf8),
              let signedObj = try JSONSerialization.jsonObject(with: verifiedData) as? [String: Any]
        else {
            throw ProcedurePortalError.invalidFormat("署名済みポインタ JSON が不正です。")
        }
        var unsignedOuter = pointerObj
        unsignedOuter.removeValue(forKey: "proof")
        let signedBytes = try JSONSerialization.data(withJSONObject: signedObj, options: [.sortedKeys])
        let outerBytes = try JSONSerialization.data(withJSONObject: unsignedOuter, options: [.sortedKeys])
        guard signedBytes == outerBytes else {
            throw ProcedurePortalError.invalidFormat("ポータルポインタの署名対象データが一致しません。")
        }

        let portal = try await open(id: portalId, nowSec: nowSec)
        guard portal.organizerDid == organizerDid else {
            throw ProcedurePortalError.unauthorizedDepartment("取得したポータルの DID がポインタと一致しません。")
        }
        return OpenedSitePortal(portal: portal, seq: seq, siteOrigin: origin)
    }

    public func resolveProcedureForm(
        portal: OpenProcedurePortal,
        procedureId: String,
        nowSec: Int64 = Int64(Date().timeIntervalSince1970)
    ) async throws -> ResolvedPortalProcedure {
        guard let entry = portal.procedures.first(where: { $0.procedureId == procedureId }) else {
            throw ProcedurePortalError.invalidFormat("ポータルに手続きが含まれていません: \(procedureId)")
        }
        let target = try portal.expectedSignerForProcedure(procedureId: procedureId, nowSec: nowSec)
        let expectedOwnerHash = try keyHashFromDidStr(did: target.signerDid)
        let form: OpenOnlineProcedure
        switch entry.formRef.kind {
        case "online_form_id":
            form = try await formClient.open(id: entry.formRef.value, expectedOwnerHash: expectedOwnerHash, nowSec: nowSec)
        case "inline_spot_v2":
            form = try await formClient.openInline(token: entry.formRef.value, expectedDid: target.signerDid, nowSec: nowSec)
        default:
            throw ProcedurePortalError.invalidFormat("未対応の form_ref kind です: \(entry.formRef.kind)")
        }
        return ResolvedPortalProcedure(entry: entry, target: target, form: form)
    }

    private func validateSiteOrigin(_ raw: String, allowLocalHttp: Bool) throws -> String {
        let trimmed = raw.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        guard let comp = URLComponents(string: trimmed),
              let scheme = comp.scheme?.lowercased(),
              let host = comp.host?.lowercased(),
              comp.user == nil, comp.password == nil, comp.query == nil, comp.fragment == nil
        else {
            throw ProcedurePortalError.invalidURL("不正なサイト URL です。")
        }
        let isLocal = host == "localhost" || host == "127.0.0.1" || host == "::1"
        if scheme == "http" {
            guard allowLocalHttp && isLocal else {
                throw ProcedurePortalError.invalidURL("ポータルポインタは HTTPS が必要です。")
            }
        } else if scheme == "https" {
            guard !isDisallowedPrivateHost(host) else {
                throw ProcedurePortalError.invalidURL("プライベートホストは許可されていません。")
            }
        } else {
            throw ProcedurePortalError.invalidURL("未対応の URL スキームです。")
        }
        return trimmed
    }
}

// MARK: - Safe Wallet / NFC Claim Autofill & Deterministic CBOR

public enum WalletClaimAutofill {
    public static let safeClaimKeys: Set<String> = [
        "name",
        "full_name",
        "date_of_birth",
        "birth_date",
        "birthdate",
        "address",
        "resident_address",
        "pre_disaster_address",
        "sex",
        "gender",
    ]

    public static func isSafeClaim(_ claimKey: String) -> Bool {
        let key = claimKey.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return !myNumberClaimKeys.contains(key) && safeClaimKeys.contains(key)
    }

    /// Maps ONLY non-My-Number attributes from a decrypted Wallet/NFC card profile.
    /// Strictly returns `nil` for `individual_number`, `my_number`, `personal_number`, and unknown keys.
    public static func extractSafeClaim(_ claimKey: String, from profile: SavedCardProfile) -> String? {
        let key = claimKey.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !myNumberClaimKeys.contains(key) else { return nil }
        let raw: String?
        switch key {
        case "name", "full_name":
            raw = profile.name
        case "date_of_birth", "birth_date", "birthdate":
            raw = profile.dateOfBirth
        case "address", "resident_address", "pre_disaster_address":
            raw = profile.address
        case "sex", "gender":
            raw = profile.sex
        default:
            raw = nil
        }
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}

/// RFC 8949 §4.2 deterministic CBOR bridge backed by Rust `send-crypto-ffi`.
public enum DeterministicCbor {
    public static func encodeJson(_ json: String) throws -> Data {
        try encodeDeterministicCborJson(jsonStr: json)
    }

    public static func decodeToJson(_ data: Data) throws -> String {
        try decodeDeterministicCborJson(cborBytes: data)
    }

    public static func buildApplicationPayloadPin(
        formJson: String,
        answersJson: String,
        entryId: String,
        nowSec: UInt64
    ) throws -> String {
        try buildApplicationPayloadPinJson(
            formJson: formJson,
            answersJson: answersJson,
            entryId: entryId,
            nowSec: nowSec
        )
    }

    public static func verifyApplicationPayloadPin(
        formJson: String,
        pinJson: String
    ) throws -> String {
        try verifyApplicationPayloadPinJson(
            formJson: formJson,
            pinJson: pinJson
        )
    }
}

// MARK: - Helpers

private final class PortalNoRedirectDelegate: NSObject, URLSessionTaskDelegate {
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

private func reqString(_ obj: [String: Any], _ key: String) throws -> String {
    guard let value = obj[key] as? String else {
        throw ProcedurePortalError.invalidFormat("\(key) must be a string")
    }
    return value
}

private func isLowerHex64(_ value: String) -> Bool {
    value.utf8.count == 64 && value.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
}

private func isSafeEntryId(_ value: String) -> Bool {
    value.range(of: "^[a-z0-9][a-z0-9._-]{0,63}$", options: .regularExpression) != nil
}

private func isSafePortalSiteToken(_ value: String) -> Bool {
    !value.isEmpty &&
        !value.contains("..") &&
        !value.contains("//") &&
        value.range(of: "^[a-z0-9](?:[a-z0-9.-]{0,253}[a-z0-9])?(?::\\d{1,5})?(?:/[a-zA-Z0-9._-]+)*$", options: [.regularExpression, .caseInsensitive]) != nil
}

private func isDisallowedPrivateHost(_ host: String) -> Bool {
    if host.isEmpty || host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "0.0.0.0" {
        return true
    }
    if host.hasSuffix(".local") || host.hasSuffix(".internal") { return true }
    let parts = host.split(separator: ".").compactMap { Int($0) }
    if parts.count == 4 && parts.allSatisfy({ (0...255).contains($0) }) {
        let (a, b) = (parts[0], parts[1])
        if a == 10 || a == 127 || (a == 169 && b == 254) || (a == 192 && b == 168) || (a == 172 && (16...31).contains(b)) {
            return true
        }
    }
    return false
}

private func isCanonicalBase64Url64(_ value: String) -> Bool {
    guard value.utf8.count == 86,
          let data = decodeBase64Url(value),
          data.count == 64
    else { return false }
    return base64UrlEncode(data) == value
}

private func parseOnlineFormOwnerHash(_ id: String) -> String? {
    guard isCanonicalBase64Url64(id), let bytes = decodeBase64Url(id) else { return nil }
    return hexString(bytes.prefix(32))
}

private func formatOrganizerCode(_ ownerHash: String) -> String {
    let first = String(ownerHash.prefix(8))
    let start = ownerHash.index(ownerHash.startIndex, offsetBy: 8)
    let end = ownerHash.index(start, offsetBy: 8)
    return "\(first)-\(ownerHash[start..<end])".uppercased()
}

private func isValidIsoDate(_ s: String) -> Bool {
    guard s.range(of: "^[0-9]{4}-[0-9]{2}-[0-9]{2}$", options: .regularExpression) != nil else {
        return false
    }
    let formatter = DateFormatter()
    formatter.calendar = Calendar(identifier: .gregorian)
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(secondsFromGMT: 0)
    formatter.dateFormat = "yyyy-MM-dd"
    guard let parsed = formatter.date(from: s) else { return false }
    return formatter.string(from: parsed) == s
}

private func isBlankTriageValue(_ value: ProcedureAnswerValue) -> Bool {
    switch value {
    case let .string(s): return s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    case let .stringArray(arr): return arr.isEmpty
    default: return false
    }
}

private func normalizeJa(_ text: String) -> String {
    let nfkc = text.precomposedStringWithCompatibilityMapping.lowercased()
    return nfkc.replacingOccurrences(of: "[\\s、。!?！？：:,]+", with: " ", options: .regularExpression)
        .trimmingCharacters(in: .whitespacesAndNewlines)
}

private func charBigrams(_ text: String) -> Set<String> {
    let compact = Array(text.replacingOccurrences(of: " ", with: ""))
    guard compact.count >= 2 else { return [] }
    var out = Set<String>()
    for i in 0..<(compact.count - 1) {
        out.insert(String([compact[i], compact[i + 1]]))
    }
    return out
}

private func scoreTextMatch(qNorm: String, qBigrams: Set<String>, text: String, weight: Double) -> Double {
    let tNorm = normalizeJa(text)
    guard !tNorm.isEmpty else { return 0 }
    var score = 0.0
    if tNorm.contains(qNorm) { score += weight * 3.0 }
    if !qBigrams.isEmpty {
        let tBigrams = charBigrams(tNorm)
        let overlap = qBigrams.filter { tBigrams.contains($0) }.count
        if overlap > 0 {
            score += weight * (Double(overlap) / Double(qBigrams.count)) * 2.2
        }
    }
    return score
}

private func hexString<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
    bytes.map { String(format: "%02x", $0) }.joined()
}

private func base64UrlEncode(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private func decodeBase64Url(_ value: String) -> Data? {
    var base64 = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    let rem = base64.count % 4
    if rem != 0 { base64 += String(repeating: "=", count: 4 - rem) }
    return Data(base64Encoded: base64)
}
