// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

/// Certificate / Wallet view for iOS: shows imported identity documents as stylized card faces
/// without exposing cryptographic keys, DIDs, or KeyHashes.
struct WalletTabView: View {
    @ObservedObject var viewModel: SendViewModel
    let onOpenSettings: () -> Void
    let onNavigateToChats: () -> Void

    @Environment(\.scenePhase) private var scenePhase
    @State private var showScanSheet = false
    @State private var rescanKind: PhysicalCardKind = .myNumberCard
    @State private var detailKind: PhysicalCardKind? = nil
    @State private var showBackSide = false
    @State private var revealIndividualNumber = false
    @State private var confirmDeleteKind: PhysicalCardKind? = nil

    private let deviceSupport = PhysicalCardImportPolicy.detectCurrentDeviceSupport()

    private var displayedKinds: [PhysicalCardKind] {
        if let profiles = viewModel.unlockedProfiles {
            return PhysicalCardKind.allCases.filter { profiles[$0] != nil }
        }
        return viewModel.storedCardSummaries.map(\.kind)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if viewModel.isBusy {
                        ProgressView().progressViewStyle(.linear)
                    }

                    // OS Wallet (iPhone My Number Card) Status Card
                    HStack(alignment: .top, spacing: 12) {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.title3)
                            .foregroundColor(deviceSupport == .mayBeSupported ? soraneVerifiedGreen : soraneBrandBlue)
                        VStack(alignment: .leading, spacing: 3) {
                            Text("iPhone マイナンバーカード連携")
                                .font(.subheadline.bold())
                            Text(
                                deviceSupport == .mayBeSupported
                                    ? "属性証明にはApple Walletのカード代替電磁的記録を利用できます。自分のカードの控えはこのウォレットに保存できます。"
                                    : "カード代替電磁的記録の非対応機種・OSです。端末内暗号化保護でマイナンバーカード等を管理できます。"
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                    }
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.gray.opacity(0.10))
                    .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))

                    // Lock status row
                    HStack {
                        Label(
                            viewModel.isWalletUnlocked ? "ロック解除中（券面表示可）" : "ロック中（タップしてロック解除）",
                            systemImage: viewModel.isWalletUnlocked ? "lock.open.fill" : "lock.fill"
                        )
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        Spacer()
                        if viewModel.isWalletUnlocked {
                            Button("ロック") {
                                viewModel.lockWallet()
                                detailKind = nil
                                showBackSide = false
                                revealIndividualNumber = false
                            }
                            .font(.caption.bold())
                        }
                    }

                    if displayedKinds.isEmpty {
                        VStack(spacing: 12) {
                            Image(systemName: "wave.3.right.circle.fill")
                                .font(.system(size: 42))
                                .foregroundColor(soraneBrandBlue)
                            Text(viewModel.hasWalletVaultFile ? "暗号化済みの証明書があります" : "証明書がまだありません")
                                .font(.headline)
                            Text(
                                viewModel.hasWalletVaultFile
                                    ? "ロックを解除すると、端末内に保護された証明書の券面イメージを表示します。"
                                    : "マイナンバーカード・運転免許証・電子旅券をNFCで読み取り、端末内に暗号化保管できます。"
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)

                            if viewModel.hasWalletVaultFile {
                                Button {
                                    Task { await viewModel.unlockWallet() }
                                } label: {
                                    Label("ウォレットをロック解除", systemImage: "lock.open.fill")
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(soraneBrandBlue)
                            }

                            Button {
                                rescanKind = .myNumberCard
                                showScanSheet = true
                            } label: {
                                Label("NFCで証明書を取り込む", systemImage: "plus")
                            }
                            .buttonStyle(.bordered)
                        }
                        .padding(24)
                        .frame(maxWidth: .infinity)
                        .background(Color.gray.opacity(0.08))
                        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
                    } else {
                        VStack(spacing: 14) {
                            ForEach(displayedKinds, id: \.self) { kind in
                                let summary = viewModel.storedCardSummaries.first { $0.kind == kind }
                                let profile = viewModel.unlockedProfiles?[kind]
                                Button {
                                    if viewModel.isWalletUnlocked {
                                        showBackSide = false
                                        revealIndividualNumber = false
                                        detailKind = kind
                                    } else {
                                        Task {
                                            await viewModel.unlockWallet()
                                            if viewModel.unlockedProfiles?[kind] != nil {
                                                showBackSide = false
                                                revealIndividualNumber = false
                                                detailKind = kind
                                            }
                                        }
                                    }
                                } label: {
                                    IdentityCardFaceView(
                                        kind: kind,
                                        unlocked: viewModel.isWalletUnlocked,
                                        profile: profile,
                                        summary: summary,
                                        expanded: false
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    // Privacy note (zero keys exposed)
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "shield.lefthalf.filled")
                            .foregroundColor(soraneBrandBlue)
                        Text("証明書データは端末内にのみ暗号化保存され、サーバーには送信されません。暗号鍵・DIDなどの技術情報は設定画面に分離されています。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.gray.opacity(0.08))
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                }
                .padding(16)
            }
            .navigationTitle("ウォレット")
            .onChange(of: scenePhase) { newPhase in
                if newPhase != .active {
                    viewModel.lockWallet()
                    detailKind = nil
                    showBackSide = false
                    revealIndividualNumber = false
                }
            }
            .toolbar {
                ToolbarItemGroup(placement: .automatic) {
                    Button {
                        rescanKind = .myNumberCard
                        showScanSheet = true
                    } label: {
                        Label("追加", systemImage: "plus")
                    }
                    Button(action: onOpenSettings) {
                        Image(systemName: "gearshape")
                    }
                }
            }
            .sheet(isPresented: $showScanSheet) {
                PhysicalCardSheet(viewModel: viewModel, initialKind: rescanKind)
            }
            .sheet(item: $detailKind) { kind in
                if let profile = viewModel.unlockedProfiles?[kind] {
                    cardDetailSheet(kind: kind, profile: profile)
                }
            }
        }
    }

    private func cardDetailSheet(kind: PhysicalCardKind, profile: SavedCardProfile) -> some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if kind == .myNumberCard {
                        Picker("券面", selection: $showBackSide) {
                            Text("表面（基本情報）").tag(false)
                            Text("裏面（個人番号）").tag(true)
                        }
                        .pickerStyle(.segmented)
                    }

                    IdentityCardFaceView(
                        kind: kind,
                        unlocked: true,
                        profile: profile,
                        expanded: true,
                        showBack: showBackSide,
                        individualNumberRevealed: revealIndividualNumber,
                        onToggleRevealIndividualNumber: { revealIndividualNumber.toggle() }
                    )

                    Text("NFCチップ読取データの端末内暗号化控えです（公的券面ではありません）。バックグラウンド移行時に自動でロックされます。")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Button {
                        detailKind = nil
                        onNavigateToChats()
                    } label: {
                        Text("トークで選択的開示する")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(soraneBrandBlue)

                    HStack(spacing: 10) {
                        Button {
                            detailKind = nil
                            rescanKind = kind
                            showScanSheet = true
                        } label: {
                            Text("NFC再読取")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)

                        Button(role: .destructive) {
                            confirmDeleteKind = kind
                        } label: {
                            Text("削除")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding(16)
            }
            .navigationTitle(kind.displayTitle)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("閉じる") {
                        detailKind = nil
                        showBackSide = false
                        revealIndividualNumber = false
                    }
                }
            }
            .alert(
                "\(kind.displayTitle) を削除",
                isPresented: Binding(
                    get: { confirmDeleteKind != nil },
                    set: { if !$0 { confirmDeleteKind = nil } }
                )
            ) {
                Button("削除する", role: .destructive) {
                    if let target = confirmDeleteKind {
                        confirmDeleteKind = nil
                        detailKind = nil
                        Task { await viewModel.deleteSavedCard(kind: target) }
                    }
                }
                Button("キャンセル", role: .cancel) { confirmDeleteKind = nil }
            } message: {
                Text("端末内ウォレットに保存されている \(kind.displayTitle) の暗号化データを削除しますか？")
            }
        }
    }
}
