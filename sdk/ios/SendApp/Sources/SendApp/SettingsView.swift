// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

/// Settings screen isolating cryptographic internals (KeyHash, DID, Relay URL, Trusted IACA PEM)
/// inside a collapsed DisclosureGroup while keeping profile & storage accessible.
struct SettingsView: View {
    @ObservedObject var viewModel: SendViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var aliasInput: String = ""
    @State private var displayNameInput: String = ""
    @State private var relayInput: String = ""
    @State private var iacaPemInput: String = ""
    @State private var showDevDetails: Bool = false
    @State private var showStorage: Bool = false

    var body: some View {
        NavigationStack {
            Form {
                Section("プロフィール") {
                    HStack(spacing: 12) {
                        PeerAvatarView(name: viewModel.myDisplayName, trustLevel: "verified", size: 46)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(viewModel.myDisplayName)
                                .font(.headline)
                            Text(viewModel.myAlias.map { "@\($0)" } ?? "エイリアス未登録")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        ShareLink("共有", item: viewModel.shareIdentifier())
                            .buttonStyle(.bordered)
                    }
                    .padding(.vertical, 4)
                }

                Section("エイリアス・連絡先公開") {
                    TextField("エイリアス（例: alice）", text: $aliasInput)
                        .autocorrectionDisabled()
                    TextField("表示名（任意）", text: $displayNameInput)
                    Button("エイリアスを登録") {
                        Task { await viewModel.bindAlias(alias: aliasInput, displayName: displayNameInput) }
                    }
                    .disabled(viewModel.isBusy || aliasInput.trimmingCharacters(in: .whitespaces).isEmpty)
                }

                Section("ストレージ・プライバシー") {
                    Button("添付ファイル用 S3 ストレージ管理") {
                        showStorage = true
                        Task { await viewModel.loadStorageBuckets() }
                    }
                    .disabled(viewModel.isBusy || viewModel.identity == nil)

                    if let privacyURL = URL(string: "https://send.sorane.dev/privacy/") {
                        Link("プライバシーポリシー", destination: privacyURL)
                    }
                }

                Section {
                    DisclosureGroup("開発者・暗号詳細（通常は不要）", isExpanded: $showDevDetails) {
                        if let id = viewModel.identity {
                            LabeledContent("KeyHash") {
                                Text(id.keyHash)
                                    .font(.caption.monospaced())
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            LabeledContent("DID") {
                                Text(id.did)
                                    .font(.caption.monospaced())
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                        }
                        TextField("Relay URL", text: $relayInput)
                            .autocorrectionDisabled()
                        Button("Relay URL を保存") {
                            viewModel.saveRelayUrl(relayInput)
                        }
                        Button("マニフェストを公開") {
                            Task { await viewModel.generateAndPublishIdentity() }
                        }
                        .disabled(viewModel.isBusy)

                        TextField("Trusted IACA Root PEM", text: $iacaPemInput, axis: .vertical)
                            .lineLimit(3...6)
                            .font(.caption.monospaced())
                        Button("IACA Root PEM を保存") {
                            viewModel.saveTrustedIacaPem(iacaPemInput)
                        }
                    }
                }

                if let status = viewModel.statusMessage {
                    Section("ステータス") {
                        Text(status).font(.footnote)
                    }
                }
                if let err = viewModel.errorMessage {
                    Section("エラー") {
                        Text(err).font(.footnote).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("設定")
            .onAppear {
                aliasInput = viewModel.myAlias ?? ""
                displayNameInput = viewModel.myDisplayName
                relayInput = viewModel.relayUrl
                iacaPemInput = viewModel.trustedIacaPem
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("閉じる") { dismiss() }
                }
            }
            .sheet(isPresented: $showStorage) {
                StorageBucketSheet(viewModel: viewModel)
            }
        }
    }
}

private struct StorageBucketSheet: View {
    @ObservedObject var viewModel: SendViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var label = ""
    @State private var endpoint = ""
    @State private var bucket = ""
    @State private var region = ""
    @State private var accessKey = ""
    @State private var secretKey = ""
    @State private var pathStyle = true

    var body: some View {
        NavigationStack {
            Form {
                Section("登録済みバケット") {
                    ForEach(viewModel.storageBuckets?.buckets.filter(\.active) ?? []) { profile in
                        LabeledContent(profile.label, value: "\(profile.maxFileBytes / 1_000_000_000) GB")
                        Button("デフォルトに設定") { Task { await viewModel.setDefaultStorageBucket(profile.id) } }
                            .disabled(viewModel.isBusy || viewModel.storageBuckets?.defaultId == profile.id)
                        Button("無効化", role: .destructive) { Task { await viewModel.disableStorageBucket(profile.id) } }
                            .disabled(viewModel.isBusy)
                    }
                    if viewModel.storageBuckets?.defaultId != nil {
                        Button("デフォルトを解除") { Task { await viewModel.setDefaultStorageBucket(nil) } }
                            .disabled(viewModel.isBusy)
                    }
                }
                Section("新規バケット登録") {
                    TextField("表示名", text: $label)
                    TextField("HTTPS Endpoint", text: $endpoint).autocorrectionDisabled()
                    TextField("Bucket Name", text: $bucket).autocorrectionDisabled()
                    TextField("Region", text: $region).autocorrectionDisabled()
                    TextField("Access Key ID", text: $accessKey).autocorrectionDisabled()
                    SecureField("Secret Access Key", text: $secretKey)
                    Toggle("Path-Style 署名を使用", isOn: $pathStyle)
                    Button("登録") {
                        let input = StorageBucketRegistration(
                            label: label,
                            endpoint: endpoint,
                            bucket: bucket,
                            region: region,
                            forcePathStyle: pathStyle,
                            accessKeyId: accessKey,
                            secretAccessKey: secretKey
                        )
                        accessKey = ""
                        secretKey = ""
                        Task { await viewModel.saveStorageBucket(input) }
                    }
                    .disabled(viewModel.isBusy || [label, endpoint, bucket, region, accessKey, secretKey].contains(where: \.isEmpty))
                }
                if let error = viewModel.errorMessage {
                    Text(error).foregroundStyle(.red).font(.footnote)
                }
            }
            .navigationTitle("S3 ストレージ")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("閉じる") { dismiss() }
                }
            }
        }
    }
}
