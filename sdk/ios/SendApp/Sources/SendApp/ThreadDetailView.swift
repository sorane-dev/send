// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import UniformTypeIdentifiers
import SendKit

struct ThreadDetailView: View {
    @ObservedObject var viewModel: SendViewModel
    let thread: ConversationThread

    @State private var messageInput: String = ""
    @State private var showActionTray = false
    @State private var showFileImporter = false
    @State private var showOid4vpComposer = false
    @State private var disclosureRequestMsg: ThreadMessage? = nil
    @State private var showManualDisclosure = false

    var body: some View {
        VStack(spacing: 0) {
            if viewModel.isBusy {
                ProgressView().progressViewStyle(.linear)
            }

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: 10) {
                        HStack(spacing: 5) {
                            Image(systemName: "lock.fill")
                                .font(.caption2)
                            Text("端末間でエンドツーエンド暗号化（COSE / X-Wing）されています")
                                .font(.caption2)
                        }
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(Color.gray.opacity(0.12))
                        .clipShape(Capsule())
                        .padding(.top, 8)

                        ForEach(thread.messages) { msg in
                            ThreadBubbleView(
                                message: msg,
                                viewModel: viewModel,
                                onOpenSelectiveDisclosure: { disclosureRequestMsg = msg }
                            )
                            .id(msg.id)
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.bottom, 12)
                }
                .onChange(of: thread.messages.count) { _ in
                    if let last = thread.messages.last {
                        withAnimation { proxy.scrollTo(last.id, anchor: .bottom) }
                    }
                }
            }

            Divider()

            VStack(spacing: 8) {
                if showActionTray {
                    HStack(spacing: 8) {
                        Button {
                            showActionTray = false
                            showFileImporter = true
                        } label: {
                            Label("ファイル", systemImage: "paperclip")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)

                        Button {
                            showActionTray = false
                            showManualDisclosure = true
                        } label: {
                            Label("証明書提示", systemImage: "person.text.rectangle")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)

                        Button {
                            showActionTray = false
                            showOid4vpComposer = true
                        } label: {
                            Label("要求", systemImage: "doc.badge.plus")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                    .font(.caption)
                    .padding(.horizontal, 12)
                    .padding(.top, 8)
                }

                HStack(spacing: 8) {
                    Button {
                        withAnimation { showActionTray.toggle() }
                    } label: {
                        Image(systemName: showActionTray ? "xmark.circle.fill" : "plus.circle.fill")
                            .font(.title2)
                            .foregroundColor(soraneBrandBlue)
                    }
                    .buttonStyle(.plain)

                    TextField("メッセージを入力…", text: $messageInput)
                        .textFieldStyle(.roundedBorder)

                    Button {
                        let text = messageInput
                        messageInput = ""
                        Task { await viewModel.sendText(to: thread.peer.peerId, text: text) }
                    } label: {
                        Image(systemName: "arrow.up.circle.fill")
                            .font(.title2)
                            .foregroundColor(messageInput.trimmingCharacters(in: .whitespaces).isEmpty ? .gray : soraneBrandBlue)
                    }
                    .buttonStyle(.plain)
                    .disabled(messageInput.trimmingCharacters(in: .whitespaces).isEmpty || viewModel.isBusy)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
            }
            .background(.regularMaterial)
        }
        .navigationTitle(thread.peer.displayName)
        .onAppear { viewModel.markThreadRead(peerId: thread.peer.peerId) }
        .onDisappear { viewModel.clearActiveThread() }
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button {
                    Task { await viewModel.refreshInbox() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .disabled(viewModel.isBusy)
            }
        }
        .fileImporter(isPresented: $showFileImporter, allowedContentTypes: [.item]) { result in
            switch result {
            case let .success(url):
                Task { await viewModel.sendAttachment(to: thread.peer.peerId, fileURL: url) }
            case let .failure(error):
                viewModel.errorMessage = error.localizedDescription
            }
        }
        .sheet(isPresented: $showOid4vpComposer) {
            Oid4vpRequestComposerSheet(viewModel: viewModel, peerId: thread.peer.peerId)
        }
        .sheet(item: $disclosureRequestMsg) { reqMsg in
            SelectiveDisclosureSheet(
                viewModel: viewModel,
                peer: thread.peer,
                requestMessage: reqMsg
            )
        }
        .sheet(isPresented: $showManualDisclosure) {
            SelectiveDisclosureSheet(
                viewModel: viewModel,
                peer: thread.peer,
                requestMessage: nil
            )
        }
    }
}

private struct ThreadBubbleView: View {
    let message: ThreadMessage
    @ObservedObject var viewModel: SendViewModel
    let onOpenSelectiveDisclosure: () -> Void
    @State private var revealSensitive = false

    private var isOut: Bool { message.direction == "out" }

    var body: some View {
        HStack {
            if isOut { Spacer(minLength: 40) }
            bubbleContent
            if !isOut { Spacer(minLength: 40) }
        }
    }

    @ViewBuilder
    private var bubbleContent: some View {
        switch message.kind {
        case "oid4vp.request":
            let parsed = CredentialPayloadCodec.parseOid4vpRequest(message.rawPayloadJson)
            VStack(alignment: .leading, spacing: 8) {
                Label(
                    isOut ? "証明書提示をリクエストしました" : "証明書提示リクエスト",
                    systemImage: "person.text.rectangle"
                )
                .font(.subheadline.bold())
                .foregroundColor(message.fulfilled ? soraneVerifiedGreen : soraneWarningAmber)

                if let docType = parsed.docType {
                    Text("種別: \(docType)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                if parsed.statutoryLawName != nil || parsed.statutoryPurpose != nil {
                    let text = [parsed.statutoryLawName, parsed.statutoryPurpose].compactMap { $0 }.joined(separator: " / ")
                    Text("法定利用目的: \(text)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if !parsed.claims.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(parsed.claims) { claim in
                            Text(claim.sensitive ? "⚠ \(claim.label)" : claim.label)
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(claim.sensitive ? soraneSensitiveRose.opacity(0.14) : Color.gray.opacity(0.14))
                                .foregroundColor(claim.sensitive ? soraneSensitiveRose : .primary)
                                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                        }
                    }
                }
                if !isOut {
                    if message.fulfilled {
                        Label("提示済み", systemImage: "checkmark.circle.fill")
                            .font(.caption.bold())
                            .foregroundColor(soraneVerifiedGreen)
                    } else {
                        Button("ウォレットから選択して提示", action: onOpenSelectiveDisclosure)
                            .buttonStyle(.borderedProminent)
                            .tint(soraneBrandBlue)
                    }
                }
                footerView
            }
            .padding(14)
            .background(Color.gray.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .stroke((message.fulfilled ? soraneVerifiedGreen : soraneWarningAmber).opacity(0.5), lineWidth: 1)
            )

        case "oid4vp.response":
            VStack(alignment: .leading, spacing: 6) {
                Label("証明書レスポンス（OID4VP）", systemImage: "checkmark.seal.fill")
                    .font(.subheadline.bold())
                    .foregroundColor(soraneVerifiedGreen)
                if let summary = message.verifiedSummary {
                    Text(summary)
                        .font(.caption.monospaced())
                }
                footerView
            }
            .padding(14)
            .background(Color.gray.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .stroke(soraneVerifiedGreen.opacity(0.45), lineWidth: 1)
            )

        case CredentialPayloadCodec.kindSelectiveDisclosure:
            VStack(alignment: .leading, spacing: 8) {
                Label(
                    isOut ? "証明書を選択的開示しました" : "選択的開示を受信しました",
                    systemImage: "person.text.rectangle.fill"
                )
                .font(.subheadline.bold())
                .foregroundColor(isOut ? .white : .primary)

                if let src = message.disclosureSource {
                    Text("ソース: \(src)")
                        .font(.caption2)
                        .foregroundColor(isOut ? .white.opacity(0.85) : .secondary)
                }

                VStack(alignment: .leading, spacing: 5) {
                    ForEach(message.disclosedClaims.keys.sorted(), id: \.self) { key in
                        let val = message.disclosedClaims[key] ?? ""
                        let sensitive = CredentialPayloadCodec.isSensitiveClaimKey(key)
                        HStack {
                            Text(CredentialPayloadCodec.friendlyClaimLabel(key))
                                .font(.caption2)
                                .foregroundColor(isOut ? .white.opacity(0.8) : .secondary)
                            Spacer()
                            Text(sensitive ? (revealSensitive ? formatMyNumberDigits(val) : "•••• •••• ••••") : val)
                                .font(sensitive ? .caption.monospaced().bold() : .caption.bold())
                                .foregroundColor(isOut ? .white : .primary)
                            if sensitive {
                                Button {
                                    revealSensitive.toggle()
                                } label: {
                                    Image(systemName: revealSensitive ? "eye.slash" : "eye")
                                        .font(.caption)
                                        .foregroundColor(isOut ? .white : soraneBrandBlue)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
                .padding(10)
                .background(isOut ? Color.white.opacity(0.14) : Color.gray.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

                footerView
            }
            .padding(14)
            .background(isOut ? soraneBrandBlue : Color.gray.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))

        case "blob", "inline":
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "doc.fill")
                        .foregroundColor(soraneBrandBlue)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(message.filename ?? "attachment.bin")
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(2)
                        Text("E2EE 暗号化添付")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                if !isOut, let inboxItem = viewModel.inboxById[message.id] {
                    HStack(spacing: 8) {
                        if let fileURL = viewModel.downloadedAttachments[message.id] {
                            ShareLink("保存・共有", item: fileURL)
                                .buttonStyle(.bordered)
                        } else {
                            Button("復号して取得") {
                                Task { await viewModel.downloadAttachment(inboxItem) }
                            }
                            .buttonStyle(.bordered)
                        }
                        Button(message.acked ? "受領確認済" : "受領確認") {
                            Task { await viewModel.ackEnvelope(envelopeId: message.id) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(soraneBrandBlue)
                        .disabled(!message.saved || message.acked)
                    }
                    .font(.caption)
                }
                footerView
            }
            .padding(14)
            .background(Color.gray.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))

        default:
            VStack(alignment: .trailing, spacing: 4) {
                Text(message.text ?? "")
                    .font(.subheadline)
                    .foregroundColor(isOut ? .white : .primary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                footerView
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(isOut ? soraneBrandBlue : Color.gray.opacity(0.14))
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
    }

    private var footerView: some View {
        HStack(spacing: 8) {
            Spacer()
            if !isOut && !message.acked && message.kind != "blob" && message.kind != "inline" {
                Button("受領確認") {
                    Task { await viewModel.ackEnvelope(envelopeId: message.id) }
                }
                .font(.caption2.bold())
                .buttonStyle(.plain)
                .foregroundColor(soraneBrandBlue)
            } else if !isOut && message.acked {
                Text("受領済")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Text(formatShortTime(message.timestampMs) + (isOut ? " ✓" : ""))
                .font(.caption2)
                .foregroundColor(isOut && (message.kind == "text" || message.kind == CredentialPayloadCodec.kindSelectiveDisclosure) ? .white.opacity(0.8) : .secondary)
        }
    }
}

private enum DisclosureSourceChoice: String, CaseIterable, Identifiable {
    case osWallet = "OS Wallet"
    case localVault = "端末内ウォレット"
    var id: String { rawValue }
}

private struct SelectiveDisclosureSheet: View {
    @ObservedObject var viewModel: SendViewModel
    let peer: ThreadPeer
    let requestMessage: ThreadMessage?
    @Environment(\.dismiss) private var dismiss

    @State private var source: DisclosureSourceChoice = .localVault
    @State private var selectedKind: PhysicalCardKind = .myNumberCard
    @State private var checkedClaims: [String: Bool] = [:]

    private var parsedReq: ParsedCredentialRequest {
        CredentialPayloadCodec.parseOid4vpRequest(requestMessage?.rawPayloadJson)
    }

    private var activeProfile: SavedCardProfile? {
        viewModel.unlockedProfiles?[selectedKind]
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("提示先") {
                    LabeledContent("相手", value: peer.displayName)
                }

                if requestMessage != nil, peer.did != nil {
                    Section("提示元のカード") {
                        Picker("提示元", selection: $source) {
                            ForEach(DisclosureSourceChoice.allCases) { opt in
                                Text(opt.rawValue).tag(opt)
                            }
                        }
                        .pickerStyle(.segmented)
                    }
                }

                if source == .osWallet, let reqMsg = requestMessage, let rawJson = reqMsg.rawPayloadJson,
                   let data = rawJson.data(using: .utf8),
                   let decodedReq = try? JSONDecoder().decode(Oid4vpRequestPayload.self, from: data),
                   let peerDid = peer.did {
                    Section("OS Wallet (Apple Wallet / DC API)") {
                        Text("OS標準のデジタル証明書提示（カード代替電磁的記録等）を呼び出して送信します。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        Button("OS Wallet で提示する") {
                            Task {
                                await viewModel.presentOid4vp(
                                    request: decodedReq,
                                    requestEnvelopeId: reqMsg.id,
                                    replyToSenderDid: peerDid
                                )
                                dismiss()
                            }
                        }
                    }
                } else {
                    Section("端末内ウォレット（選択的開示）") {
                        if viewModel.unlockedProfiles == nil {
                            Text("ウォレットをロック解除して、相手に開示する項目だけを選択してください。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            Button("ウォレットをロック解除") {
                                Task {
                                    await viewModel.unlockWallet()
                                    initializeSelection()
                                }
                            }
                        } else if let profiles = viewModel.unlockedProfiles, !profiles.isEmpty {
                            let kinds = Array(profiles.keys).sorted { $0.rawValue < $1.rawValue }
                            if kinds.count > 1 {
                                Picker("カード", selection: $selectedKind) {
                                    ForEach(kinds, id: \.self) { k in
                                        Text(k.displayTitle).tag(k)
                                    }
                                }
                                .onChange(of: selectedKind) { _ in
                                    if let p = viewModel.unlockedProfiles?[selectedKind] {
                                        seedChecks(for: p)
                                    }
                                }
                            }
                            if let profile = activeProfile {
                                claimToggleRow("name", profile.name, sensitive: false)
                                claimToggleRow("date_of_birth", profile.dateOfBirth, sensitive: false)
                                claimToggleRow("address", profile.address, sensitive: false)
                                claimToggleRow("sex", profile.sex.map { formatSexLabel($0) }, sensitive: false)
                                claimToggleRow("nationality", profile.nationality, sensitive: false)
                                claimToggleRow("expiry_date", profile.expiryDate, sensitive: false)
                                claimToggleRow("individual_number", profile.individualNumber, sensitive: true)
                            }
                        } else {
                            Text("保存済みの証明書がありません。ウォレットタブからNFC取り込みを行ってください。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if checkedClaims["individual_number"] == true {
                        Section {
                            Text("個人番号（12桁）の開示が含まれています。法定利用目的と提示先を確認のうえ送信してください。")
                                .font(.footnote)
                                .foregroundColor(soraneWarningAmber)
                        }
                    }

                    if activeProfile != nil {
                        Section {
                            Button("選択した項目をE2EE送信") {
                                let chosen = buildSelectedClaims()
                                guard !chosen.isEmpty else { return }
                                Task {
                                    await viewModel.sendSelectiveDisclosure(
                                        to: peer.peerId,
                                        requestEnvelopeId: requestMessage?.id,
                                        sourceLabel: "端末内ウォレット（\(selectedKind.displayTitle)）",
                                        documentKind: "\(selectedKind)",
                                        selectedClaims: chosen
                                    )
                                    dismiss()
                                }
                            }
                            .disabled(buildSelectedClaims().isEmpty || viewModel.isBusy)
                        }
                    }
                }
            }
            .navigationTitle("選択的開示")
            .onAppear {
                source = (requestMessage != nil && !parsedReq.requestsIndividualNumber) ? .osWallet : .localVault
                initializeSelection()
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("閉じる") { dismiss() }
                }
            }
        }
    }

    @ViewBuilder
    private func claimToggleRow(_ key: String, _ value: String?, sensitive: Bool) -> some View {
        if let value, !value.isEmpty {
            Toggle(
                isOn: Binding(
                    get: { checkedClaims[key] ?? false },
                    set: { checkedClaims[key] = $0 }
                )
            ) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(CredentialPayloadCodec.friendlyClaimLabel(key) + (sensitive ? " 【特定個人情報】" : ""))
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(sensitive ? soraneSensitiveRose : .primary)
                    Text(sensitive ? "•••• •••• \(value.suffix(4))" : value)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func initializeSelection() {
        guard let profiles = viewModel.unlockedProfiles else { return }
        if profiles[.myNumberCard] != nil {
            selectedKind = .myNumberCard
        } else if let first = profiles.keys.first {
            selectedKind = first
        }
        if let p = profiles[selectedKind] {
            seedChecks(for: p)
        }
    }

    private func seedChecks(for profile: SavedCardProfile) {
        checkedClaims = [:]
        let reqKeys = Set(parsedReq.claims.map { $0.key.lowercased() })
        func def(_ aliases: String...) -> Bool {
            reqKeys.isEmpty ? aliases.first == "name" : aliases.contains(where: { reqKeys.contains($0) })
        }
        if !(profile.name ?? "").isEmpty { checkedClaims["name"] = def("name", "full_name", "family_name", "given_name") }
        if !(profile.dateOfBirth ?? "").isEmpty { checkedClaims["date_of_birth"] = def("date_of_birth", "birth_date") }
        if !(profile.address ?? "").isEmpty { checkedClaims["address"] = def("address", "resident_address") }
        if !(profile.sex ?? "").isEmpty { checkedClaims["sex"] = def("sex", "gender") }
        if !(profile.nationality ?? "").isEmpty { checkedClaims["nationality"] = def("nationality") }
        if !(profile.expiryDate ?? "").isEmpty { checkedClaims["expiry_date"] = def("expiry_date") }
        if !(profile.individualNumber ?? "").isEmpty {
            checkedClaims["individual_number"] = def("individual_number", "my_number", "personal_number")
        }
    }

    private func buildSelectedClaims() -> [String: String] {
        guard let p = activeProfile else { return [:] }
        var out: [String: String] = [:]
        if checkedClaims["name"] == true, let v = p.name { out["name"] = v }
        if checkedClaims["date_of_birth"] == true, let v = p.dateOfBirth { out["date_of_birth"] = v }
        if checkedClaims["address"] == true, let v = p.address { out["address"] = v }
        if checkedClaims["sex"] == true, let v = p.sex { out["sex"] = v }
        if checkedClaims["nationality"] == true, let v = p.nationality { out["nationality"] = v }
        if checkedClaims["expiry_date"] == true, let v = p.expiryDate { out["expiry_date"] = v }
        if checkedClaims["individual_number"] == true, let v = p.individualNumber { out["individual_number"] = v }
        return out
    }
}

private struct Oid4vpRequestComposerSheet: View {
    @ObservedObject var viewModel: SendViewModel
    let peerId: String
    @Environment(\.dismiss) private var dismiss

    @State private var docType = "org.iso.18013.5.1.mDL"
    @State private var namespace = "org.iso.18013.5.1"
    @State private var claimsCsv = "family_name, given_name"
    @State private var lawName = ""
    @State private var provision = ""
    @State private var purpose = ""

    private var parsedClaims: [String] {
        claimsCsv.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    private var needsStatutoryBasis: Bool {
        parsedClaims.contains { CredentialPayloadCodec.isSensitiveClaimKey($0) }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("プリセット") {
                    HStack {
                        Button("マイナンバー提出") {
                            docType = "jp.go.digital.mynumber.1"
                            namespace = "jp.go.digital.mynumber.1"
                            claimsCsv = "name, date_of_birth, address, individual_number"
                            lawName = "行政手続における特定の個人を識別するための番号の利用等に関する法律"
                            provision = "第14条第1項"
                            purpose = "法定調書・社会保険手続き"
                        }
                        .buttonStyle(.bordered)
                        Button("mDL") {
                            docType = "org.iso.18013.5.1.mDL"
                            namespace = "org.iso.18013.5.1"
                            claimsCsv = "family_name, given_name"
                            lawName = ""; provision = ""; purpose = ""
                        }
                        .buttonStyle(.bordered)
                    }
                    .font(.caption)
                }

                Section("要求内容") {
                    TextField("docType", text: $docType).autocorrectionDisabled()
                    TextField("namespace", text: $namespace).autocorrectionDisabled()
                    TextField("要求項目（カンマ区切り）", text: $claimsCsv).autocorrectionDisabled()
                }

                if needsStatutoryBasis {
                    Section("法定根拠（個人番号要求時は必須）") {
                        TextField("根拠法令名", text: $lawName)
                        TextField("根拠条項", text: $provision)
                        TextField("法定利用目的", text: $purpose)
                    }
                }

                Section {
                    Button("リクエストを送信") {
                        let basis: StatutoryBasisDto? = needsStatutoryBasis
                            ? StatutoryBasisDto(
                                lawName: lawName.trimmingCharacters(in: .whitespaces),
                                provision: provision.trimmingCharacters(in: .whitespaces),
                                purpose: purpose.trimmingCharacters(in: .whitespaces),
                                authorizedVerifierId: "https://send.sorane.dev"
                            )
                            : nil
                        Task {
                            await viewModel.sendOid4vpRequest(
                                to: peerId,
                                docType: docType,
                                namespace: namespace,
                                claims: parsedClaims,
                                statutoryBasis: basis
                            )
                            dismiss()
                        }
                    }
                    .disabled(
                        docType.isEmpty || namespace.isEmpty || parsedClaims.isEmpty ||
                        (needsStatutoryBasis && (lawName.isEmpty || provision.isEmpty || purpose.isEmpty)) ||
                        viewModel.isBusy
                    )
                }
            }
            .navigationTitle("証明書提示リクエスト")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("閉じる") { dismiss() }
                }
            }
        }
    }
}
