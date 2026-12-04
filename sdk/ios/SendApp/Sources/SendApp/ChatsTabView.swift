// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

enum ChatListFilter: String, CaseIterable, Identifiable {
    case all = "すべて"
    case unread = "未読"
    case requests = "提示リクエスト"
    var id: String { rawValue }
}

struct ChatsTabView: View {
    @ObservedObject var viewModel: SendViewModel
    let onOpenSettings: () -> Void
    @State private var selectedFilter: ChatListFilter = .all
    @State private var searchText: String = ""
    @State private var showNewThreadSheet = false
    @State private var selectedPeerId: String?

    private var filteredThreads: [ConversationThread] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return viewModel.threads.filter { thread in
            let matchFilter: Bool
            switch selectedFilter {
            case .all: matchFilter = true
            case .unread: matchFilter = thread.unreadCount > 0
            case .requests: matchFilter = thread.hasPendingCredentialRequest
            }
            let matchQuery = q.isEmpty
                || thread.peer.displayName.lowercased().contains(q)
                || (thread.peer.alias?.lowercased().contains(q) ?? false)
            return matchFilter && matchQuery
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if viewModel.isBusy {
                    ProgressView()
                        .progressViewStyle(.linear)
                }

                // Filter bar
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(ChatListFilter.allCases) { option in
                            Button {
                                selectedFilter = option
                            } label: {
                                Text(option.rawValue)
                                    .font(.caption.weight(.semibold))
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 6)
                                    .background(selectedFilter == option ? soraneBrandBlue : Color.gray.opacity(0.14))
                                    .foregroundColor(selectedFilter == option ? .white : .primary)
                                    .clipShape(Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                }

                Divider()

                if filteredThreads.isEmpty {
                    VStack(spacing: 12) {
                        Spacer()
                        Image(systemName: "bubble.left.and.bubble.right")
                            .font(.system(size: 40))
                            .foregroundColor(soraneBrandBlue.opacity(0.75))
                        Text(viewModel.threads.isEmpty ? "まだトークがありません" : "一致するトークはありません")
                            .font(.headline)
                        Text("右上の「＋」から新しいトークを始めるか、受信箱を更新してください。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 24)
                        Button {
                            Task { await viewModel.refreshInbox() }
                        } label: {
                            Label("受信箱を確認", systemImage: "arrow.clockwise")
                        }
                        .buttonStyle(.bordered)
                        Spacer()
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List(filteredThreads) { thread in
                        NavigationLink(value: thread.peer.peerId) {
                            ThreadRowView(thread: thread)
                        }
                    }
                    .listStyle(.plain)
                }
            }
            .navigationTitle("Sorane Send")
            .searchable(text: $searchText, prompt: "相手名・エイリアスで検索")
            .navigationDestination(for: String.self) { peerId in
                if let thread = viewModel.threads.first(where: { $0.peer.peerId == peerId }) {
                    ThreadDetailView(viewModel: viewModel, thread: thread)
                }
            }
            .toolbar {
                ToolbarItemGroup(placement: .automatic) {
                    Button {
                        Task { await viewModel.refreshInbox() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(viewModel.isBusy)

                    Button {
                        showNewThreadSheet = true
                    } label: {
                        Image(systemName: "square.and.pencil")
                    }

                    Button(action: onOpenSettings) {
                        Image(systemName: "gearshape")
                    }
                }
            }
            .sheet(isPresented: $showNewThreadSheet) {
                NewThreadSheet(viewModel: viewModel) { _ in
                    showNewThreadSheet = false
                }
            }
        }
    }
}

private struct ThreadRowView: View {
    let thread: ConversationThread

    private var previewText: String {
        guard let last = thread.lastMessage else { return "トークを開始しました" }
        switch last.kind {
        case "oid4vp.request":
            return last.fulfilled ? "証明書を提示しました" : "証明書提示リクエストが届いています"
        case "oid4vp.response":
            return "証明書レスポンス（検証可能）"
        case CredentialPayloadCodec.kindSelectiveDisclosure:
            let labels = last.disclosedClaims.keys.map { CredentialPayloadCodec.friendlyClaimLabel($0) }.joined(separator: "・")
            return "選択的開示（\(labels)）"
        case "blob", "inline":
            return "添付ファイル: \(last.filename ?? "attachment")"
        default:
            return last.text ?? ""
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            PeerAvatarView(name: thread.peer.displayName, trustLevel: thread.peer.trustLevel, size: 44)

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    HStack(spacing: 4) {
                        Text(thread.peer.displayName)
                            .font(.subheadline.bold())
                            .lineLimit(1)
                        Image(systemName: thread.peer.trustLevel == "verified" ? "checkmark.seal.fill" : "lock.fill")
                            .font(.caption2)
                            .foregroundColor(thread.peer.trustLevel == "verified" ? soraneVerifiedGreen : soraneBrandBlue)
                    }
                    Spacer()
                    if thread.lastTimestampMs > 0 {
                        Text(formatShortTime(thread.lastTimestampMs))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                HStack {
                    Text(previewText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer()
                    if thread.unreadCount > 0 {
                        Text("\(thread.unreadCount)")
                            .font(.caption2.bold())
                            .foregroundColor(.white)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(soraneBrandBlue)
                            .clipShape(Capsule())
                    }
                }

                if thread.hasPendingCredentialRequest {
                    Label("証明書提示リクエスト待機中", systemImage: "person.text.rectangle")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(soraneWarningAmber.opacity(0.14))
                        .foregroundColor(soraneWarningAmber)
                        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                }
            }
        }
        .padding(.vertical, 4)
    }
}

struct PeerAvatarView: View {
    let name: String
    let trustLevel: String
    var size: CGFloat = 44

    private var bg: Color {
        switch trustLevel {
        case "verified": return soraneBrandBlue
        case "self": return Color(red: 0.28, green: 0.33, blue: 0.41)
        default: return Color(red: 0.06, green: 0.46, blue: 0.43)
        }
    }

    var body: some View {
        ZStack {
            Circle().fill(bg)
            Text(String(name.trimmingCharacters(in: .whitespaces).prefix(1)).uppercased())
                .font(.system(size: size * 0.4, weight: .bold))
                .foregroundColor(.white)
        }
        .frame(width: size, height: size)
    }
}

private struct NewThreadSheet: View {
    @ObservedObject var viewModel: SendViewModel
    let onCreated: (String?) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var target: String = ""
    @State private var displayName: String = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("宛先") {
                    TextField("@エイリアス / web:ドメイン / 共有ID / self", text: $target)
                        .autocorrectionDisabled()
                    TextField("表示名（任意）", text: $displayName)
                }

                Section("クイック選択") {
                    Button("自分へ送信 (Self)") {
                        target = "self"
                        if displayName.isEmpty { displayName = "自分へのメモ" }
                    }
                    ForEach(viewModel.tofuEntries, id: \.alias) { entry in
                        Button(entry.alias) {
                            target = entry.alias
                            displayName = entry.alias
                        }
                    }
                }

                Section {
                    Button("トークを開始") {
                        Task {
                            let id = await viewModel.openOrCreateThread(
                                recipientInput: target,
                                customDisplayName: displayName.isEmpty ? nil : displayName
                            )
                            onCreated(id)
                            dismiss()
                        }
                    }
                    .disabled(target.trimmingCharacters(in: .whitespaces).isEmpty || viewModel.isBusy)
                }
            }
            .navigationTitle("新規トーク")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("閉じる") { dismiss() }
                }
            }
        }
    }
}

func formatShortTime(_ epochMs: Int64) -> String {
    let date = Date(timeIntervalSince1970: TimeInterval(epochMs) / 1000.0)
    let fmt = DateFormatter()
    fmt.dateFormat = "HH:mm"
    return fmt.string(from: date)
}
