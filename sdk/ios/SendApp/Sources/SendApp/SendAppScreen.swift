// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

/// Integrated Messenger × Wallet shell for iOS / macOS:
/// - トーク (Chats), AI (Local Guide), and ウォレット (Wallet).
/// - Settings sheet isolates cryptographic keys, DIDs, Relay URL, and IACA PEM.
public struct SendAppScreen: View {
    @ObservedObject var viewModel: SendViewModel
    private enum Tab: Hashable {
        case chats, guide, wallet
    }

    @State private var selectedTab: Tab = .chats
    @State private var guide = LocalGuideSession()
    @State private var showSettings: Bool = false
    @State private var activeRoute: ProcedureRoute?

    public init(viewModel: SendViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        TabView(selection: $selectedTab) {
            ChatsTabView(
                viewModel: viewModel,
                onOpenSettings: { showSettings = true }
            )
            .tabItem {
                Label("トーク", systemImage: "bubble.left.and.bubble.right.fill")
            }
            .badge(viewModel.totalUnreadCount)
            .tag(Tab.chats)

            LocalGuideTab(session: $guide, onOpenSettings: { showSettings = true })
                .tabItem {
                    Label("AI", systemImage: "sparkles")
                }
                .tag(Tab.guide)

            WalletTabView(
                viewModel: viewModel,
                onOpenSettings: { showSettings = true },
                onNavigateToChats: { selectedTab = .chats }
            )
            .tabItem {
                Label("ウォレット", systemImage: "wallet.pass.fill")
            }
            .tag(Tab.wallet)
        }
        .tint(soraneBrandBlue)
        .onOpenURL { url in
            if MikakiIntakeContract.isLinkCompletionURL(url.absoluteString) {
                selectedTab = .wallet
                viewModel.statusMessage = "Mikaki の確認画面から戻りました。連携状態は Mikaki（/identity）で確認できます。"
                return
            }
            if let route = ProcedureRoute.parse(url: url.absoluteString) {
                activeRoute = route
            }
        }
        .sheet(isPresented: $showSettings) {
            SettingsView(viewModel: viewModel)
        }
        .sheet(item: $activeRoute) { route in
            switch route {
            case let .portal(link):
                ProcedurePortalView(link: link, onClose: { activeRoute = nil })
            case let .form(id):
                OnlineFormDirectSheet(formId: id, onClose: { activeRoute = nil })
            }
        }
    }
}

private struct OnlineFormDirectSheet: View {
    let formId: String
    let onClose: () -> Void
    @State private var form: OpenOnlineProcedure?
    @State private var errorMessage: String?
    @State private var answers: [String: ProcedureAnswerValue] = [:]
    @State private var submittedId: String?

    private let client = OnlineProcedureClient()

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if let errorMessage {
                        Text(errorMessage).foregroundStyle(.red).font(.footnote)
                    } else if let form {
                        Text(form.title).font(.headline)
                        Text("主催者確認コード \(form.organizerCode)").font(.caption).foregroundStyle(.secondary)
                        if let submittedId {
                            Text("受付に送信しました（\(submittedId.prefix(16))）。").font(.title3.weight(.semibold))
                            Button("閉じる", action: onClose).buttonStyle(.borderedProminent)
                        } else {
                            ForEach(form.questions) { q in
                                TextField(q.label, text: Binding(
                                    get: { answers[q.id]?.displayText ?? "" },
                                    set: { answers[q.id] = .string($0) }
                                ))
                                .textFieldStyle(.roundedBorder)
                            }
                            Button("承認して暗号化送信") {
                                Task {
                                    do {
                                        let sealed = try client.seal(form: form, answers: answers)
                                        try await client.submit(form: form, sealed: sealed)
                                        submittedId = sealed.envelopeId
                                    } catch {
                                        errorMessage = error.localizedDescription
                                    }
                                }
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    } else {
                        ProgressView()
                    }
                }
                .padding()
            }
            .navigationTitle("フォームに回答")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("閉じる", action: onClose)
                }
            }
            .task(id: formId) {
                do {
                    form = try await client.open(id: formId)
                } catch {
                    errorMessage = "フォームを開けませんでした: \(error.localizedDescription)"
                }
            }
        }
    }
}
