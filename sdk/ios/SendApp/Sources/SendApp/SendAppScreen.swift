// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import UniformTypeIdentifiers
import SendKit

public struct SendAppScreen: View {
    @ObservedObject var viewModel: SendViewModel
    @State private var showFilePicker = false
    @State private var showStorage = false
    @State private var showPhysicalCard = false

    public init(viewModel: SendViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            Form {
                Section("Relay & Identity") {
                    TextField("Relay URL", text: $viewModel.relayUrl)
                        .autocorrectionDisabled()
                    if let id = viewModel.identity {
                        LabeledContent("Key Hash", value: "\(id.keyHash.prefix(16))...")
                        LabeledContent("DID", value: "\(id.did.prefix(24))...")
                    } else {
                        Text("No identity yet")
                            .foregroundStyle(.secondary)
                    }
                    Button("Generate & Publish Identity") {
                        Task { await viewModel.generateAndPublishIdentity() }
                    }
                    .disabled(viewModel.isBusy)
                }

                Section("Alias") {
                    TextField("Alias (e.g. @alice)", text: $viewModel.aliasInput)
                    Button("Bind Alias") {
                        Task { await viewModel.bindAlias() }
                    }
                    .disabled(viewModel.isBusy || viewModel.identity == nil)
                }

                Section("Send Message") {
                    TextField("Recipient alias or 64-char key_hash", text: $viewModel.recipientInput)
                    HStack {
                        Button("Resolve & Pin (TOFU)") {
                            Task { await viewModel.resolveAndPinRecipient() }
                        }
                        Spacer()
                    }
                    TextField("Message", text: $viewModel.messageText, axis: .vertical)
                        .lineLimit(3...6)
                    Button("Send Encrypted (X-Wing)") {
                        Task { await viewModel.sendTextMessage() }
                    }
                    .disabled(viewModel.isBusy || viewModel.identity == nil)
                    Picker("Attachment storage", selection: $viewModel.selectedStorageId) {
                        Text("Default").tag(String?.none)
                        ForEach(viewModel.storageBuckets?.buckets.filter(\.active) ?? []) { profile in
                            Text(profile.label).tag(Optional(profile.id))
                        }
                    }
                    Button("Send Attachment…") { showFilePicker = true }
                        .disabled(viewModel.isBusy || viewModel.identity == nil || viewModel.recipientInput.isEmpty)
                    Button("Manage S3 Buckets") {
                        showStorage = true
                        Task { await viewModel.loadStorageBuckets() }
                    }
                    .disabled(viewModel.isBusy || viewModel.identity == nil)
                }

                Section("Inbox (\(viewModel.inbox.count))") {
                    Button("Refresh Inbox") {
                        Task { await viewModel.refreshInbox() }
                    }
                    .disabled(viewModel.isBusy || viewModel.identity == nil)

                    ForEach(viewModel.inbox, id: \.envelopeId) { item in
                        VStack(alignment: .leading, spacing: 6) {
                            Text("From: \(item.senderDid.prefix(28))...")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            switch item.payload.body {
                            case let .text(text):
                                Text(text)
                            case let .inline(bytesB64):
                                Text("Inline file (\(item.payload.filename ?? "binary"), \(bytesB64.count) b64 chars)")
                            case let .blob(ref):
                                Text("Blob: \(ref.filename) (\(ref.size) bytes)")
                            case let .oid4vpRequest(req):
                                Text("OID4VP Request (nonce: \(req.nonce))")
                                if viewModel.isDigitalCredentialPresentationAvailable {
                                    Button("Present Credential") {
                                        Task { await viewModel.presentOid4vp(req, replyToSenderDid: item.senderDid) }
                                    }
                                    .disabled(viewModel.isBusy)
                                } else {
                                    Text("Native Digital Credential presentation unavailable (requires iOS 18+ IdentityDocumentServices entitlement)")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            case let .oid4vpResponse(resp):
                                Text("OID4VP Response (\(resp.protocolName))")
                            case let .json(type):
                                Text("Payload: \(type)")
                            }
                            if isAttachment(item) {
                                if let file = viewModel.downloadedAttachments[item.envelopeId] {
                                    ShareLink("Save or Share", item: file)
                                } else {
                                    Button("Download Attachment") {
                                        Task { await viewModel.downloadAttachment(item) }
                                    }
                                    .disabled(viewModel.isBusy)
                                }
                            }
                            Button("Acknowledge") {
                                Task { await viewModel.ackItem(item) }
                            }
                            .disabled(isAttachment(item) && viewModel.downloadedAttachments[item.envelopeId] == nil)
                            .font(.caption)
                        }
                        .padding(.vertical, 4)
                    }
                }

                if let status = viewModel.statusMessage {
                    Section("Status") {
                        Text(status).font(.footnote)
                    }
                }
                if let err = viewModel.errorMessage {
                    Section("Error") {
                        Text(err).font(.footnote).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Sorane Send")
            .onChange(of: viewModel.relayUrl) { _ in
                viewModel.selectedStorageId = nil
                viewModel.storageBuckets = nil
            }
            .fileImporter(isPresented: $showFilePicker, allowedContentTypes: [.item]) { result in
                switch result {
                case let .success(url): Task { await viewModel.sendAttachment(url) }
                case let .failure(error): viewModel.errorMessage = error.localizedDescription
                }
            }
            .toolbar {
                Button("ID Card (NFC)") { showPhysicalCard = true }
            }
            .sheet(isPresented: $showStorage) { StorageBucketScreen(viewModel: viewModel) }
            .sheet(isPresented: $showPhysicalCard) { PhysicalCardSheet() }
        }
    }
    private func isAttachment(_ item: InboxItem) -> Bool {
        switch item.payload.body {
        case .blob, .inline: true
        default: false
        }
    }
}

private struct StorageBucketScreen: View {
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
                Section("Registered Buckets") {
                    ForEach(viewModel.storageBuckets?.buckets.filter(\.active) ?? []) { profile in
                        LabeledContent(profile.label, value: "\(profile.maxFileBytes / 1_000_000_000) GB")
                        Button("Set as Default") { Task { await viewModel.setDefaultStorageBucket(profile.id) } }
                            .disabled(viewModel.isBusy || viewModel.storageBuckets?.defaultId == profile.id)
                        Button("Disable Bucket", role: .destructive) { Task { await viewModel.disableStorageBucket(profile.id) } }
                            .disabled(viewModel.isBusy)
                    }
                    if viewModel.storageBuckets?.defaultId != nil {
                        Button("Clear Default") { Task { await viewModel.setDefaultStorageBucket(nil) } }
                            .disabled(viewModel.isBusy)
                    }
                }
                Section("Register Bucket") {
                    TextField("Label", text: $label)
                    TextField("HTTPS Endpoint", text: $endpoint)
                    TextField("Bucket Name", text: $bucket)
                    TextField("Region", text: $region)
                    TextField("Access Key ID", text: $accessKey)
                    SecureField("Secret Access Key", text: $secretKey)
                    Toggle("Path-Style Signing", isOn: $pathStyle)
                    Button("Register") {
                        let input = StorageBucketRegistration(label: label, endpoint: endpoint, bucket: bucket, region: region,
                                                              forcePathStyle: pathStyle, accessKeyId: accessKey, secretAccessKey: secretKey)
                        accessKey = ""
                        secretKey = ""
                        Task { await viewModel.saveStorageBucket(input) }
                    }
                    .disabled(viewModel.isBusy || [label, endpoint, bucket, region, accessKey, secretKey].contains(where: \.isEmpty))
                }
                if let error = viewModel.errorMessage { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("S3 Storage")
            .toolbar { Button("Done") { dismiss() } }
        }
    }
}
