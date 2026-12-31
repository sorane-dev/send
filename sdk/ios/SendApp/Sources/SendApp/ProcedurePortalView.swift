// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
import SendKit
import SwiftUI

enum ProcedureRoute: Identifiable, Equatable {
    case portal(ProcedurePortalLink)
    case form(id: String)

    var id: String {
        switch self {
        case let .portal(.onlinePortal(pid)): return "portal:\(pid)"
        case let .portal(.sitePointer(origin, owner)): return "site:\(origin)#\(owner)"
        case let .form(fid): return "form:\(fid)"
        }
    }

    static func parse(url: String) -> ProcedureRoute? {
        if let link = procedurePortalLink(url: url) {
            return .portal(link)
        }
        if let fid = onlineProcedureId(url: url) {
            return .form(id: fid)
        }
        return nil
    }
}

@MainActor
final class ProcedurePortalSession: ObservableObject {
    @Published var portal: OpenProcedurePortal?
    @Published var query: String = ""
    @Published var triageAnswers: [String: ProcedureAnswerValue] = [:]
    @Published var reply: PortalConciergeReply?
    @Published var selectedProcedure: ResolvedPortalProcedure?
    @Published var answers: [String: ProcedureAnswerValue] = [:]
    @Published var submittedEnvelopeId: String?
    @Published var isLoading: Bool = false
    @Published var errorMessage: String?

    private let portalClient: ProcedurePortalClient
    private let formClient: OnlineProcedureClient

    init(
        portalClient: ProcedurePortalClient = ProcedurePortalClient(),
        formClient: OnlineProcedureClient = OnlineProcedureClient()
    ) {
        self.portalClient = portalClient
        self.formClient = formClient
    }

    func recipientLabel(for target: PortalProcedureTarget) -> String {
        if target.delegated {
            return "送信先: \(target.departmentName)（確認コード \(target.organizerCode) / 担当課委任）"
        }
        return "送信先: \(target.departmentName)（確認コード \(target.organizerCode)）"
    }

    func setLoadedPortal(_ loaded: OpenProcedurePortal) {
        portal = loaded
        reply = loaded.runConciergeTurn(query: query, triageAnswers: triageAnswers)
        errorMessage = nil
    }

    func submitQuery(_ text: String? = nil) {
        if let text { query = text }
        guard let portal else { return }
        reply = portal.runConciergeTurn(query: query, triageAnswers: triageAnswers)
    }

    func answerTriage(questionId: String, value: ProcedureAnswerValue) {
        triageAnswers[questionId] = value
        guard let portal else { return }
        reply = portal.runConciergeTurn(query: query, triageAnswers: triageAnswers)
    }

    func walletCandidates(for question: ProcedureQuestion, profiles: [SavedCardProfile]) -> [String] {
        let claimKey: String?
        if let explicit = question.fromIdClaim, WalletClaimAutofill.isSafeClaim(explicit) {
            claimKey = explicit
        } else if question.inputHint == "name" {
            claimKey = "full_name"
        } else {
            claimKey = nil
        }
        guard let key = claimKey else { return [] }
        var seen = Set<String>()
        var out: [String] = []
        for profile in profiles {
            if let value = WalletClaimAutofill.extractSafeClaim(key, from: profile),
               seen.insert(value).inserted
            {
                out.append(value)
            }
        }
        return out
    }

    /// Confirmation-gated apply: only writes a Wallet/NFC claim when explicitly invoked by the user.
    func applyConfirmedWalletClaim(fieldId: String, value: String) {
        answers[fieldId] = .string(value)
    }

    func loadPortal(link: ProcedurePortalLink) async {
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            let loaded: OpenProcedurePortal
            switch link {
            case let .onlinePortal(id):
                loaded = try await portalClient.open(id: id)
            case let .sitePointer(siteOrigin, ownerKeyHash):
                loaded = try await portalClient.openFromSite(
                    siteOrigin: siteOrigin,
                    ownerKeyHash: ownerKeyHash
                ).portal
            }
            setLoadedPortal(loaded)
        } catch {
            errorMessage = "手続きポータルを開けませんでした: \(error.localizedDescription)"
        }
    }

    func openProcedure(_ entry: PortalProcedureEntry) async {
        guard let portal else { return }
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            let resolved = try await portalClient.resolveProcedureForm(portal: portal, procedureId: entry.procedureId)
            selectedProcedure = resolved
            answers = [:]
            submittedEnvelopeId = nil
        } catch {
            errorMessage = "手続きフォームを開けませんでした: \(error.localizedDescription)"
        }
    }

    func submitCurrentForm() async {
        guard let resolved = selectedProcedure else { return }
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            let sealed = try formClient.seal(form: resolved.form, answers: answers)
            try await formClient.submit(form: resolved.form, sealed: sealed)
            submittedEnvelopeId = sealed.envelopeId
            answers = [:]
        } catch {
            errorMessage = "暗号化または送信に失敗しました: \(error.localizedDescription)"
        }
    }
}

struct ProcedurePortalView: View {
    let link: ProcedurePortalLink
    let onClose: () -> Void
    @StateObject private var session = ProcedurePortalSession()

    var body: some View {
        NavigationStack {
            Group {
                if let resolved = session.selectedProcedure {
                    ResolvedProcedureFormView(
                        session: session,
                        resolved: resolved,
                        onBack: { session.selectedProcedure = nil }
                    )
                } else {
                    portalBody
                }
            }
            .navigationTitle(session.portal?.title ?? "手続き窓口")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("閉じる", action: onClose)
                }
            }
            .task(id: "\(link)") {
                await session.loadPortal(link: link)
            }
        }
    }

    private var portalBody: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if session.isLoading { ProgressView() }
                if let error = session.errorMessage {
                    Text(error).foregroundStyle(.red).font(.footnote)
                }
                if let portal = session.portal {
                    Text("主催者: \(portal.organizerName)（確認コード \(portal.organizerCode)）")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(portal.welcomeMessage)
                        .font(.body)

                    HStack {
                        TextField("ご相談や手続き内容を入力", text: $session.query)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit { session.submitQuery() }
                        Button("調べる") { session.submitQuery() }
                            .buttonStyle(.borderedProminent)
                    }

                    if !portal.quickPrompts.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                ForEach(portal.quickPrompts, id: \.self) { prompt in
                                    Button(prompt) { session.submitQuery(prompt) }
                                        .buttonStyle(.bordered)
                                }
                            }
                        }
                    }

                    if let reply = session.reply {
                        if reply.outOfScope, let fb = reply.fallbackGuidance {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("対象外のご相談").font(.headline)
                                Text(fb.outOfScopeMessage)
                                if let label = fb.contactLabel {
                                    Text("代表窓口: \(label)").font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            .padding()
                            .background(.quaternary, in: RoundedRectangle(cornerRadius: 12))
                        } else {
                            ForEach(reply.faqHits) { faq in
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(faq.question).font(.subheadline.weight(.semibold))
                                    Text(faq.answer).font(.footnote)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding()
                                .background(.quaternary, in: RoundedRectangle(cornerRadius: 12))
                            }

                            ForEach(reply.nextQuestions) { q in
                                VStack(alignment: .leading, spacing: 8) {
                                    Text(q.prompt).font(.subheadline.weight(.semibold))
                                    HStack {
                                        if q.type == "boolean" {
                                            Button("はい") { session.answerTriage(questionId: q.id, value: .bool(true)) }
                                                .buttonStyle(.bordered)
                                            Button("いいえ") { session.answerTriage(questionId: q.id, value: .bool(false)) }
                                                .buttonStyle(.bordered)
                                        } else {
                                            ForEach(q.options, id: \.self) { opt in
                                                Button(opt) { session.answerTriage(questionId: q.id, value: .string(opt)) }
                                                    .buttonStyle(.bordered)
                                            }
                                        }
                                    }
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding()
                                .background(.quaternary, in: RoundedRectangle(cornerRadius: 12))
                            }

                            ForEach(reply.recommendations) { eval in
                                let proc = eval.procedure
                                let dep = proc.departmentId.flatMap { id in
                                    portal.delegatedDepartments.first(where: { $0.departmentId == id })
                                }
                                VStack(alignment: .leading, spacing: 6) {
                                    Text(eval.status == .matched ? "おすすめの手続き" : "候補の手続き（条件確認中）")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(soraneBrandBlue)
                                    Text(proc.title).font(.headline)
                                    if let dep {
                                        Text("担当窓口（委任）: \(dep.departmentName)")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(soraneBrandBlue)
                                    }
                                    Text(proc.summary).font(.footnote)
                                    Button("この手続きを始める") {
                                        Task { await session.openProcedure(proc) }
                                    }
                                    .buttonStyle(.borderedProminent)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding()
                                .background(.quaternary, in: RoundedRectangle(cornerRadius: 12))
                            }
                        }
                    }
                }
            }
            .padding()
        }
    }
}

private struct ResolvedProcedureFormView: View {
    @ObservedObject var session: ProcedurePortalSession
    let resolved: ResolvedPortalProcedure
    let onBack: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text(resolved.form.title).font(.headline)
                Text(session.recipientLabel(for: resolved.target))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                if let envelopeId = session.submittedEnvelopeId {
                    Text("暗号化送信が完了しました。").font(.title3.weight(.semibold))
                    Text("控え ID: \(envelopeId.prefix(16))").font(.caption.monospaced())
                    Button("窓口に戻る", action: onBack).buttonStyle(.borderedProminent)
                } else {
                    ForEach(resolved.form.questions) { q in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(q.required ? "\(q.label)（必須）" : q.label)
                                .font(.subheadline.weight(.semibold))
                            if let help = q.help {
                                Text(help).font(.caption).foregroundStyle(.secondary)
                            }
                            if q.type == "boolean" {
                                Toggle(isOn: Binding(
                                    get: {
                                        if case let .bool(b) = session.answers[q.id] { return b }
                                        return false
                                    },
                                    set: { session.answers[q.id] = .bool($0) }
                                )) { Text(q.label) }
                            } else if q.type == "select" {
                                Picker(q.label, selection: Binding(
                                    get: {
                                        if case let .string(s) = session.answers[q.id] { return s }
                                        return ""
                                    },
                                    set: { session.answers[q.id] = .string($0) }
                                )) {
                                    Text("選択してください").tag("")
                                    ForEach(q.options, id: \.self) { opt in
                                        Text(opt).tag(opt)
                                    }
                                }
                            } else {
                                TextField(q.type == "date" ? "YYYY-MM-DD" : q.label, text: Binding(
                                    get: { session.answers[q.id]?.displayText ?? "" },
                                    set: { session.answers[q.id] = .string($0) }
                                ))
                                .textFieldStyle(.roundedBorder)
                            }
                        }
                    }
                    if let error = session.errorMessage {
                        Text(error).foregroundStyle(.red).font(.footnote)
                    }
                    HStack {
                        Button("戻る", action: onBack).buttonStyle(.bordered)
                        Button("承認して暗号化送信") {
                            Task { await session.submitCurrentForm() }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(session.isLoading)
                    }
                }
            }
            .padding()
        }
    }
}
