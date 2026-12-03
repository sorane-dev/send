// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
import SendKit

@MainActor
public final class SendViewModel: ObservableObject {
    @Published public var relayUrl: String = "https://send.sorane.dev/api/delivery/v1"
    @Published public var identity: SendIdentity?
    @Published public var aliasInput: String = ""
    @Published public var recipientInput: String = ""
    @Published public var messageText: String = ""
    @Published public var inbox: [InboxItem] = []
    @Published public var tofuEntries: [TofuEntry] = []
    @Published public var statusMessage: String?
    @Published public var errorMessage: String?
    @Published public var isBusy: Bool = false

    private let identityStore: IdentityStore
    private let tofuVaultStore: TofuVaultStore
    private var tofuVault: TofuVault
    private let credentialPresenter: DigitalCredentialPresenting

    public init(
        identityStore: IdentityStore? = nil,
        tofuVaultStore: TofuVaultStore? = nil,
        tofuVault: TofuVault = TofuVault(),
        credentialPresenter: DigitalCredentialPresenting = IosDigitalCredentialPresenter()
    ) {
        #if canImport(Security)
        let resolvedIdentityStore = identityStore ?? KeychainIdentityStore()
        let resolvedTofuStore = tofuVaultStore ?? KeychainTofuVaultStore()
        #else
        let resolvedIdentityStore = identityStore ?? InMemoryIdentityStore()
        let resolvedTofuStore = tofuVaultStore ?? InMemoryTofuVaultStore()
        #endif
        self.identityStore = resolvedIdentityStore
        self.tofuVaultStore = resolvedTofuStore
        self.tofuVault = tofuVault
        self.credentialPresenter = credentialPresenter
        self.identity = try? resolvedIdentityStore.load(account: "default")
        Task {
            if let loaded = try? await resolvedTofuStore.load(account: "default") {
                self.tofuVault = loaded
                self.tofuEntries = await loaded.allEntries()
            }
        }
    }

    private func makeClient() -> SendClient {
        SendClient(relayBase: relayUrl)
    }

    public func generateAndPublishIdentity() async {
        await runTask("Publishing manifest...") {
            let id = try SendIdentity.generate()
            try self.identityStore.save(id, account: "default")
            self.identity = id
            _ = try await self.makeClient().publishManifest(identity: id, seq: 1)
            self.statusMessage = "Identity created & manifest published (\(id.keyHash.prefix(12))...)"
        }
    }

    public func bindAlias() async {
        guard let identity, !aliasInput.trimmingCharacters(in: .whitespaces).isEmpty else {
            errorMessage = "Generate identity and enter an alias first."
            return
        }
        await runTask("Binding alias...") {
            let rec = try await self.makeClient().bindAlias(identity: identity, alias: self.aliasInput)
            self.statusMessage = "Bound alias \(rec.alias)"
        }
    }

    public func resolveAndPinRecipient() async {
        let target = recipientInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else { return }
        await runTask("Resolving recipient...") {
            let rec = try await self.makeClient().resolveAlias(alias: target)
            _ = try await self.tofuVault.pinOrVerify(
                alias: rec.alias,
                did: rec.did,
                keyHash: rec.keyHash,
                relays: [RelayEndpoint(priority: 1, url: self.relayUrl, provider: "custom")]
            )
            try await self.tofuVaultStore.save(self.tofuVault, account: "default")
            self.tofuEntries = await self.tofuVault.allEntries()
            self.statusMessage = "Pinned \(rec.alias) (\(rec.keyHash.prefix(12))...)"
        }
    }

    public func sendTextMessage() async {
        guard let identity else {
            errorMessage = "Generate identity first."
            return
        }
        let recipient = recipientInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let text = messageText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !recipient.isEmpty, !text.isEmpty else {
            errorMessage = "Recipient key hash and message text are required."
            return
        }
        await runTask("Sealing & sending X-Wing envelope...") {
            let keyHash: String
            if let entry = await self.tofuVault.get(alias: recipient) {
                keyHash = entry.keyHash
            } else {
                keyHash = recipient
            }
            let res = try await self.makeClient().sendText(sender: identity, recipientKeyHash: keyHash, text: text)
            self.messageText = ""
            self.statusMessage = "Sent envelope \(res.envelopeId.prefix(12))..."
        }
    }

    public func refreshInbox() async {
        guard let identity else {
            errorMessage = "Generate identity first."
            return
        }
        await runTask("Fetching & decrypting inbox...") {
            let items = try await self.makeClient().fetchInbox(recipient: identity)
            self.inbox = items
            self.statusMessage = "Fetched \(items.count) envelope(s)"
        }
    }

    public func ackItem(_ item: InboxItem) async {
        guard let identity else { return }
        await runTask("Sending delivery receipt...") {
            try await self.makeClient().ackEnvelope(recipient: identity, envelopeId: item.envelopeId)
            self.statusMessage = "Acked \(item.envelopeId.prefix(12))..."
        }
    }

    public func presentOid4vp(_ request: Oid4vpRequestPayload, replyToSenderDid: String) async {
        guard let identity else { return }
        await runTask("Presenting Digital Credential...") {
            let response = try await self.credentialPresenter.presentCredential(request: request)
            let senderKeyHash = try keyHashFromDidStr(did: replyToSenderDid)
            _ = try await self.makeClient().sendOid4vpResponse(
                sender: identity,
                recipientKeyHash: senderKeyHash,
                response: response
            )
            self.statusMessage = "Presented & sent OID4VP response"
        }
    }

    private func runTask(_ label: String, _ work: @escaping () async throws -> Void) async {
        isBusy = true
        errorMessage = nil
        statusMessage = label
        defer { isBusy = false }
        do {
            try await work()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
