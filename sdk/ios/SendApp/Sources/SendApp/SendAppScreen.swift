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
        .sheet(isPresented: $showSettings) {
            SettingsView(viewModel: viewModel)
        }
    }
}
