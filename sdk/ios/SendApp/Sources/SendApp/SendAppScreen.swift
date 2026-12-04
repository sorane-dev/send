// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

/// Integrated Messenger × Wallet shell for iOS / macOS:
/// - 2-tab TabView: トーク (Chats) and ウォレット (Wallet).
/// - Settings sheet isolates cryptographic keys, DIDs, Relay URL, and IACA PEM.
public struct SendAppScreen: View {
    @ObservedObject var viewModel: SendViewModel
    @State private var selectedTab: Int = 0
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
            .tag(0)

            WalletTabView(
                viewModel: viewModel,
                onOpenSettings: { showSettings = true },
                onNavigateToChats: { selectedTab = 0 }
            )
            .tabItem {
                Label("ウォレット", systemImage: "wallet.pass.fill")
            }
            .tag(1)
        }
        .tint(soraneBrandBlue)
        .sheet(isPresented: $showSettings) {
            SettingsView(viewModel: viewModel)
        }
    }
}
