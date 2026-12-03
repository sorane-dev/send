// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

public struct SendAppScreen: View {
    @ObservedObject var viewModel: SendViewModel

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
                                Button("Present Credential") {
                                    Task { await viewModel.presentOid4vp(req, replyToSenderDid: item.senderDid) }
                                }
                            case let .oid4vpResponse(resp):
                                Text("OID4VP Response (\(resp.protocolName))")
                            case let .json(type):
                                Text("Payload: \(type)")
                            }
                            Button("Acknowledge") {
                                Task { await viewModel.ackItem(item) }
                            }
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
        }
    }
}
