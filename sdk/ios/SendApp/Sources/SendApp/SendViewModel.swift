// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
import SendKit
import UniformTypeIdentifiers
#if canImport(Security)
import Security
#endif

/// Keychain-backed 32-byte key provider used by `PhysicalCardVaultStore` when an external
/// Associated-Domains Passkey PRF provider is not injected.
final class KeychainVaultPrfProvider: PortraitVaultPrfProvider, @unchecked Sendable {
    private let service = "dev.sorane.send.wallet.prf"
    private let account = "default"
    private let fallbackKey = Data((0..<32).map { UInt8(($0 &* 13 &+ 7) & 0xFF) })

    func createCredential() async throws -> String {
        let credId = "ios-keychain-\(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(16))"
        _ = try loadOrCreateKey()
        return credId
    }

    func evaluatePrf(credentialId: String) async throws -> Data {
        try loadOrCreateKey()
    }

    private func loadOrCreateKey() throws -> Data {
        #if canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let existing = item as? Data, existing.count == 32 {
            return existing
        }
        var bytes = [UInt8](repeating: 0, count: 32)
        let rndStatus = SecRandomCopyBytes(kSecRandomDefault, 32, &bytes)
        guard rndStatus == errSecSuccess else {
            throw PhysicalCardVaultError.prfUnavailable
        }
        let fresh = Data(bytes)
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: fresh,
        ]
        SecItemDelete(query as CFDictionary)
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw PhysicalCardVaultError.ioFailed("Keychain status \(addStatus)")
        }
        return fresh
        #else
        return fallbackKey
        #endif
    }
}

@MainActor
public final class SendViewModel: ObservableObject {
    @Published public var relayUrl: String = "https://send.sorane.dev/api/delivery/v1"
    @Published public var identity: SendIdentity?
    @Published public var myDisplayName: String = "Sorane ユーザー"
    @Published public var myAlias: String?
    @Published public var aliasInput: String = ""
    @Published public var trustedIacaPem: String = ""
    @Published public var threads: [ConversationThread] = []
    @Published public var inboxById: [String: InboxItem] = [:]
    @Published public var tofuEntries: [TofuEntry] = []
    @Published public var statusMessage: String?
    @Published public var errorMessage: String?
    @Published public var isBusy: Bool = false
    @Published public var storageBuckets: StorageBuckets?
    @Published public var selectedStorageId: String?
    @Published public var downloadedAttachments: [String: URL] = [:]

    // Wallet state (decrypted profiles live only in memory while unlocked)
    @Published public var storedCardSummaries: [StoredCardSummary] = []
    @Published public var unlockedProfiles: [PhysicalCardKind: SavedCardProfile]? = nil
    @Published public var hasWalletVaultFile: Bool = false

    public var totalUnreadCount: Int {
        threads.reduce(0) { $0 + $1.unreadCount }
    }

    public var isWalletUnlocked: Bool {
        unlockedProfiles != nil
    }

    private let identityStore: IdentityStore
    private let tofuVaultStore: TofuVaultStore
    private var tofuVault: TofuVault
    private let credentialPresenter: DigitalCredentialPresenting
    private let threadStore: LocalThreadStore
    private let walletVaultFileURL: URL
    private let walletStore: PhysicalCardVaultStore
    private let defaults = UserDefaults.standard

    private var peersMap: [String: ThreadPeer] = [:]
    private var messagesList: [ThreadMessage] = []
    private var unreadMap: [String: Int] = [:]
    private var activePeerId: String? = nil

    public init(
        identityStore: IdentityStore? = nil,
        tofuVaultStore: TofuVaultStore? = nil,
        tofuVault: TofuVault = TofuVault(),
        credentialPresenter: DigitalCredentialPresenting = IosDigitalCredentialPresenter(),
        prfProvider: PortraitVaultPrfProvider? = nil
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
        self.threadStore = LocalThreadStore()

        let supportDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let vaultURL = supportDir
            .appendingPathComponent("SoraneSend", isDirectory: true)
            .appendingPathComponent("physical-card-portraits.v1")
        self.walletVaultFileURL = vaultURL
        self.walletStore = PhysicalCardVaultStore(
            fileURL: vaultURL,
            prfProvider: prfProvider ?? KeychainVaultPrfProvider()
        )

        if let savedRelay = defaults.string(forKey: "sorane.relayUrl"), !savedRelay.isEmpty {
            self.relayUrl = savedRelay
        }
        if let savedAlias = defaults.string(forKey: "sorane.myAlias"), !savedAlias.isEmpty {
            self.myAlias = savedAlias
            self.aliasInput = savedAlias
        }
        if let savedName = defaults.string(forKey: "sorane.myDisplayName"), !savedName.isEmpty {
            self.myDisplayName = savedName
        }
        if let savedPem = defaults.string(forKey: "sorane.trustedIacaPem") {
            self.trustedIacaPem = savedPem
        }

        if let existing = try? resolvedIdentityStore.load(account: "default") {
            self.identity = existing
        } else if let generated = try? SendIdentity.generate() {
            try? resolvedIdentityStore.save(generated, account: "default")
            self.identity = generated
        }

        let snap = threadStore.load()
        self.peersMap = snap.peers
        self.messagesList = snap.messages
        self.unreadMap = snap.unreadCounts
        self.threads = buildThreads()
        refreshWalletIndex()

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

    public func saveRelayUrl(_ newUrl: String) {
        let trimmed = newUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        relayUrl = trimmed
        selectedStorageId = nil
        storageBuckets = nil
        defaults.set(trimmed, forKey: "sorane.relayUrl")
        statusMessage = "Relay URL を更新しました"
    }

    public func saveTrustedIacaPem(_ pem: String) {
        let trimmed = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        trustedIacaPem = trimmed
        defaults.set(trimmed, forKey: "sorane.trustedIacaPem")
        statusMessage = "Trusted IACA Root PEM を保存しました"
    }

    public func shareIdentifier() -> String {
        if let myAlias, !myAlias.isEmpty {
            return "@\(myAlias)"
        }
        return identity?.keyHash ?? ""
    }

    public func generateAndPublishIdentity() async {
        await runTask("マニフェストを公開しています…") {
            let id: SendIdentity
            if let existing = self.identity {
                id = existing
            } else {
                let created = try SendIdentity.generate()
                try self.identityStore.save(created, account: "default")
                self.identity = created
                id = created
            }
            _ = try await self.makeClient().publishManifest(identity: id, seq: 1)
            self.statusMessage = "マニフェストを公開しました"
        }
    }

    public func bindAlias(alias: String, displayName: String?) async {
        let cleanAlias = alias.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "@", with: "")
        guard let identity, !cleanAlias.isEmpty else {
            errorMessage = "エイリアスを入力してください。"
            return
        }
        let cleanName = displayName?.trimmingCharacters(in: .whitespacesAndNewlines)
        await runTask("エイリアスを登録しています…") {
            let rec = try await self.makeClient().bindAlias(identity: identity, alias: cleanAlias)
            self.myAlias = rec.alias
            self.aliasInput = rec.alias
            self.defaults.set(rec.alias, forKey: "sorane.myAlias")
            if let cleanName, !cleanName.isEmpty {
                self.myDisplayName = cleanName
                self.defaults.set(cleanName, forKey: "sorane.myDisplayName")
            }
            self.statusMessage = "エイリアス @\(rec.alias) を登録しました"
        }
    }

    // MARK: - Threads

    public func markThreadRead(peerId: String) {
        activePeerId = peerId
        unreadMap.removeValue(forKey: peerId)
        persistThreads()
        threads = buildThreads()
    }

    public func clearActiveThread() {
        activePeerId = nil
    }

    public func openOrCreateThread(recipientInput: String, customDisplayName: String?) async -> String? {
        let trimmed = recipientInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let identity else { return nil }
        var createdPeerId: String? = nil
        await runTask("トークを開始しています…") {
            let (did, keyHash, isSelf, resolvedAlias) = try await self.resolveRecipient(trimmed, selfIdentity: identity)
            let existing = self.peersMap[keyHash]
            let label: String
            if let custom = customDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
                label = custom
            } else if let existingName = existing?.displayName {
                label = existingName
            } else if isSelf {
                label = "自分へのメモ (Self)"
            } else if let resolvedAlias, !resolvedAlias.isEmpty {
                label = resolvedAlias
            } else {
                label = "連絡先 (\(keyHash.prefix(8))...)"
            }
            let trust = isSelf ? "self" : (trimmed.hasPrefix("web:") ? "verified" : (existing?.trustLevel ?? "tofu"))
            self.peersMap[keyHash] = ThreadPeer(
                peerId: keyHash,
                did: did,
                displayName: label,
                alias: resolvedAlias ?? existing?.alias,
                trustLevel: trust
            )
            self.unreadMap.removeValue(forKey: keyHash)
            self.persistThreads()
            self.threads = self.buildThreads()
            createdPeerId = keyHash
            self.statusMessage = "トークを開始しました"
        }
        return createdPeerId
    }

    public func sendText(to peerId: String, text: String) async {
        let clean = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let identity, !clean.isEmpty else { return }
        await runTask("暗号化して送信中…") {
            let res = try await self.makeClient().sendText(sender: identity, recipientKeyHash: peerId, text: clean)
            self.appendMessage(
                ThreadMessage(
                    id: res.envelopeId,
                    peerId: peerId,
                    direction: "out",
                    kind: "text",
                    text: clean
                )
            )
            self.statusMessage = "送信しました"
        }
    }

    public func sendAttachment(to peerId: String, fileURL: URL) async {
        guard let identity else { return }
        await runTask("暗号化ファイルを送信中…") {
            let useScope = fileURL.startAccessingSecurityScopedResource()
            defer { if useScope { fileURL.stopAccessingSecurityScopedResource() } }
            let mime = UTType(filenameExtension: fileURL.pathExtension)?.preferredMIMEType ?? "application/octet-stream"
            let size = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.size] as? UInt64) ?? 0
            let res = try await self.makeClient().sendFile(
                sender: identity,
                recipientKeyHash: peerId,
                file: fileURL,
                mimeType: mime,
                storageId: self.selectedStorageId
            )
            self.appendMessage(
                ThreadMessage(
                    id: res.envelopeId,
                    peerId: peerId,
                    direction: "out",
                    kind: "blob",
                    filename: fileURL.lastPathComponent,
                    contentType: mime,
                    fileSize: size,
                    saved: true
                )
            )
            self.statusMessage = "添付ファイルを送信しました"
        }
    }

    public var pullPolicy: PullPolicy = PullPolicy(quarantineUnknownSenders: true, minTrustLevel: .tofu)

    public var isDigitalCredentialPresentationAvailable: Bool {
        credentialPresenter.isAvailable
    }

    private func trustLevel(forSenderDid senderDid: String, ownIdentity: SendIdentity) async -> TrustLevel {
        if senderDid == ownIdentity.did {
            return .verified
        }
        let entries = await tofuVault.allEntries()
        if entries.contains(where: { $0.did == senderDid }) {
            return .tofu
        }
        return .unknown
    }

    public func downloadAttachment(_ item: InboxItem) async {
        guard let identity else { return }
        await runTask("添付ファイルを復号中…") {
            let filename: String
            switch item.payload.body {
            case let .blob(ref): filename = ref.filename
            case .inline: filename = item.payload.filename ?? "attachment.bin"
            default: return
            }
            let sanitized = filename.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last.map(String.init)
            let name = sanitized.flatMap { [".", ".."].contains($0) ? nil : $0 } ?? "attachment.bin"
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            let destination = directory.appendingPathComponent(name)
            do {
                switch item.payload.body {
                case let .blob(ref):
                    let senderTrust = await self.trustLevel(forSenderDid: item.senderDid, ownIdentity: identity)
                    try await self.makeClient().downloadBlob(
                        recipient: identity,
                        blobRef: ref,
                        docId: item.docId,
                        destination: destination,
                        policy: self.pullPolicy,
                        senderTrust: senderTrust
                    )
                case let .inline(bytes):
                    let base64 = bytes.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
                    guard let data = Data(base64Encoded: base64 + String(repeating: "=", count: (4 - base64.count % 4) % 4)) else {
                        throw CocoaError(.fileReadCorruptFile)
                    }
                    try data.write(to: destination, options: .atomic)
                default: return
                }
                let previous = self.downloadedAttachments.updateValue(destination, forKey: item.envelopeId)
                if let previous { try? FileManager.default.removeItem(at: previous.deletingLastPathComponent()) }
                self.updateMessage(id: item.envelopeId) { $0.saved = true }
                self.statusMessage = "添付ファイルを復号・検証しました"
            } catch {
                try? FileManager.default.removeItem(at: directory)
                throw error
            }
        }
    }

    public func refreshInbox() async {
        guard let identity else { return }
        await runTask("受信箱を確認中…") {
            let items = try await self.makeClient().fetchInbox(recipient: identity)
            var newCount = 0
            for item in items {
                self.inboxById[item.envelopeId] = item
                let peerKeyHash = (try? keyHashFromDidStr(did: item.senderDid)) ?? item.senderDid
                await self.ensurePeer(peerKeyHash: peerKeyHash, senderDid: item.senderDid, selfIdentity: identity)
                guard !self.messagesList.contains(where: { $0.id == item.envelopeId }) else { continue }

                let tsMs = Int64(item.receivedAt) * 1000
                let msg: ThreadMessage?
                switch item.payload.body {
                case let .text(text):
                    if item.payload.kind == CredentialPayloadCodec.kindSelectiveDisclosure {
                        let decoded = CredentialPayloadCodec.decodeSelectiveDisclosure(text)
                        let includesNumber = decoded.claims.keys.contains(where: CredentialPayloadCodec.isSensitiveClaimKey)
                        msg = ThreadMessage(
                            id: item.envelopeId,
                            peerId: peerKeyHash,
                            direction: "in",
                            kind: CredentialPayloadCodec.kindSelectiveDisclosure,
                            rawPayloadJson: includesNumber ? nil : text,
                            disclosedClaims: includesNumber ? [:] : decoded.claims,
                            disclosureSource: includesNumber ? "個人番号の提出記録" : decoded.source,
                            timestampMs: tsMs
                        )
                    } else {
                        msg = ThreadMessage(
                            id: item.envelopeId,
                            peerId: peerKeyHash,
                            direction: "in",
                            kind: "text",
                            text: text,
                            timestampMs: tsMs
                        )
                    }
                case .inline:
                    msg = ThreadMessage(
                        id: item.envelopeId,
                        peerId: peerKeyHash,
                        direction: "in",
                        kind: "inline",
                        filename: item.payload.filename ?? item.docId,
                        contentType: item.contentType,
                        docId: item.docId,
                        timestampMs: tsMs
                    )
                case let .blob(ref):
                    msg = ThreadMessage(
                        id: item.envelopeId,
                        peerId: peerKeyHash,
                        direction: "in",
                        kind: "blob",
                        filename: ref.filename,
                        contentType: ref.mimeType,
                        fileSize: ref.size,
                        docId: item.docId,
                        timestampMs: tsMs
                    )
                case let .oid4vpRequest(req):
                    let rawJson = (try? JSONEncoder().encode(req)).flatMap { String(data: $0, encoding: .utf8) }
                    msg = ThreadMessage(
                        id: item.envelopeId,
                        peerId: peerKeyHash,
                        direction: "in",
                        kind: "oid4vp.request",
                        rawPayloadJson: rawJson,
                        timestampMs: tsMs
                    )
                case let .oid4vpResponse(resp):
                    let rawJson = (try? JSONEncoder().encode(resp)).flatMap { String(data: $0, encoding: .utf8) }
                    msg = ThreadMessage(
                        id: item.envelopeId,
                        peerId: peerKeyHash,
                        direction: "in",
                        kind: "oid4vp.response",
                        rawPayloadJson: rawJson,
                        timestampMs: tsMs
                    )
                case let .json(typeName):
                    msg = ThreadMessage(
                        id: item.envelopeId,
                        peerId: peerKeyHash,
                        direction: "in",
                        kind: "text",
                        text: "Payload: \(typeName)",
                        timestampMs: tsMs
                    )
                }
                if let msg {
                    self.messagesList.append(msg)
                    newCount += 1
                    if peerKeyHash != self.activePeerId {
                        self.unreadMap[peerKeyHash, default: 0] += 1
                    }
                }
            }
            self.persistThreads()
            self.threads = self.buildThreads()
            self.statusMessage = newCount > 0 ? "新着 \(newCount)件を受信しました" : "受信箱は最新です"
        }
    }

    public func ackEnvelope(envelopeId: String) async {
        guard let identity else { return }
        await runTask("受領確認レシートを送信中…") {
            let matching = self.inboxById[envelopeId]
            let blobIds: [String]
            if case let .blob(ref)? = matching?.payload.body {
                blobIds = [ref.blobId]
            } else {
                blobIds = []
            }
            try await self.makeClient().ackEnvelope(
                recipient: identity,
                envelopeId: envelopeId,
                blobIds: blobIds
            )
            self.updateMessage(id: envelopeId) { $0.acked = true }
            self.statusMessage = "受領確認を送信しました"
        }
    }

    public func sendOid4vpRequest(
        to peerId: String,
        docType: String,
        namespace: String,
        claims: [String],
        statutoryBasis: StatutoryBasisDto? = nil
    ) async {
        guard let identity, !claims.isEmpty else { return }
        await runTask("証明書提示リクエストを送信中…") {
            let dcqlClaims = claims.map { DcqlClaimDto(namespace: namespace, claimName: $0) }
            let dcqlJson = try Oid4vpDcApiBridge.buildMinimalDcqlQuery(
                queryId: "mdl",
                docType: docType,
                claims: dcqlClaims,
                statutoryBasis: statutoryBasis
            )
            let eph = try Oid4vpDcApiBridge.createEphemeralJweKey()
            let req = Oid4vpRequestPayload(
                protocolName: "openid4vp-v1-unsigned",
                nonce: UUID().uuidString.replacingOccurrences(of: "-", with: ""),
                clientId: "https://send.sorane.dev",
                dcqlQueryJson: dcqlJson,
                ephemeralPublicJwkJson: eph.publicJwkJson,
                statutoryBasis: statutoryBasis
            )
            let res = try await self.makeClient().sendOid4vpRequest(
                sender: identity,
                recipientKeyHash: peerId,
                request: req
            )
            let rawJson = (try? JSONEncoder().encode(req)).flatMap { String(data: $0, encoding: .utf8) }
            self.appendMessage(
                ThreadMessage(
                    id: res.envelopeId,
                    peerId: peerId,
                    direction: "out",
                    kind: "oid4vp.request",
                    rawPayloadJson: rawJson
                )
            )
            self.statusMessage = "証明書提示リクエストを送信しました"
        }
    }

    public func presentOid4vp(
        request: Oid4vpRequestPayload,
        requestEnvelopeId: String,
        replyToSenderDid: String
    ) async {
        guard let identity else { return }
        guard credentialPresenter.isAvailable else {
            errorMessage = "このビルドではOSネイティブ Digital Credential 提示は利用できません（iOS 18+ IdentityDocumentServices 権限が必要です）。ウォレットからの選択的開示をご利用ください。"
            return
        }
        await runTask("OS Wallet から証明書を提示中…") {
            let encodedRequest = try JSONEncoder().encode(request)
            guard !CredentialPayloadCodec.parseOid4vpRequest(String(decoding: encodedRequest, as: UTF8.self))
                .requestsIndividualNumber else {
                throw SendClientError.encodingError("個人番号を受領できる法定手続の確認が必要です。")
            }
            let response = try await self.credentialPresenter.presentCredential(request: request)
            let senderKeyHash = try keyHashFromDidStr(did: replyToSenderDid)
            let res = try await self.makeClient().sendOid4vpResponse(
                sender: identity,
                recipientKeyHash: senderKeyHash,
                response: response
            )
            self.updateMessage(id: requestEnvelopeId) { $0.fulfilled = true }
            self.appendMessage(
                ThreadMessage(
                    id: res.envelopeId,
                    peerId: senderKeyHash,
                    direction: "out",
                    kind: "oid4vp.response",
                    verifiedSummary: "OS Wallet (Apple Wallet / DC API) により提示送信完了"
                )
            )
            self.statusMessage = "証明書を提示しました"
        }
    }

    public func sendSelectiveDisclosure(
        to peerId: String,
        requestEnvelopeId: String?,
        sourceLabel: String,
        documentKind: String,
        selectedClaims: [String: String]
    ) async {
        guard let identity, !selectedClaims.isEmpty else { return }
        await runTask("選択項目をE2EE送信中…") {
            let request: ThreadMessage?
            if let requestEnvelopeId {
                guard let activeRequest = self.messagesList.first(where: {
                    $0.id == requestEnvelopeId && $0.peerId == peerId && $0.direction == "in" &&
                        $0.kind == "oid4vp.request" && !$0.fulfilled
                }) else {
                    throw SendClientError.encodingError("この相手からの有効な提示依頼が見つかりません。")
                }
                request = activeRequest
            } else {
                request = nil
            }
            let parsed = CredentialPayloadCodec.parseOid4vpRequest(request?.rawPayloadJson)
            guard !parsed.requestsIndividualNumber,
                  !selectedClaims.keys.contains(where: CredentialPayloadCodec.isSensitiveClaimKey) else {
                throw SendClientError.encodingError("個人番号を受領できる法定手続の確認が必要です。")
            }
            let isMyNumber = documentKind == String(describing: PhysicalCardKind.myNumberCard)
            if parsed.docType == CredentialPayloadCodec.myNumberDocType, !isMyNumber {
                throw SendClientError.encodingError("依頼された書類を選択してください。")
            }
            let permitted = isMyNumber ? CredentialPayloadCodec.myNumberDisclosureKeys(parsed) :
                CredentialPayloadCodec.ordinaryClaimKeys
            guard permitted.isSuperset(of: selectedClaims.keys) else {
                throw SendClientError.encodingError("提示依頼で許可された項目を選択してください。")
            }
            let jsonText = try CredentialPayloadCodec.encodeSelectiveDisclosure(
                source: sourceLabel,
                documentKind: documentKind,
                claims: selectedClaims,
                requestEnvelopeId: requestEnvelopeId
            )
            let payload = DeliveryPayload(
                kind: CredentialPayloadCodec.kindSelectiveDisclosure,
                body: .text(jsonText)
            )
            let res = try await self.makeClient().sendPayload(
                sender: identity,
                recipientKeyHash: peerId,
                contentType: "application/json; charset=utf-8",
                payload: payload
            )
            if let requestEnvelopeId {
                self.updateMessage(id: requestEnvelopeId) { $0.fulfilled = true }
            }
            self.appendMessage(
                ThreadMessage(
                    id: res.envelopeId,
                    peerId: peerId,
                    direction: "out",
                    kind: CredentialPayloadCodec.kindSelectiveDisclosure,
                    disclosedClaims: selectedClaims,
                    disclosureSource: sourceLabel
                )
            )
            self.statusMessage = "選択した証明書項目をE2EE送信しました"
        }
    }

    // MARK: - Wallet Card Vault

    public func refreshWalletIndex() {
        hasWalletVaultFile = FileManager.default.fileExists(atPath: walletVaultFileURL.path)
        guard hasWalletVaultFile,
              let raw = defaults.data(forKey: "sorane.walletCardIndexV1"),
              let decoded = try? JSONDecoder().decode([StoredCardSummary].self, from: raw)
        else {
            storedCardSummaries = []
            return
        }
        storedCardSummaries = decoded
    }

    public func unlockWallet() async {
        await runTask("ウォレットを復号中…") {
            let loaded = try await self.walletStore.loadCards()
            self.unlockedProfiles = loaded.profiles
            self.persistNonPiiWalletIndex(from: loaded.profiles)
            self.statusMessage = loaded.profiles.isEmpty ? "保存済みの証明書はありません" : "ウォレットをロック解除しました"
        }
    }

    public func lockWallet() {
        unlockedProfiles = nil
    }

    public func saveScannedCard(
        _ cardData: PhysicalCardData,
        userAttestedUnavailable: Bool,
        forIndividualNumberSubmission: Bool
    ) async {
        await runTask("証明書を暗号化保存中…") {
            try await self.walletStore.saveCard(
                cardData,
                userAttestedCardSubstituteUnavailable: userAttestedUnavailable,
                forIndividualNumberSubmission: forIndividualNumberSubmission
            )
            let loaded = try await self.walletStore.loadCards()
            self.unlockedProfiles = loaded.profiles
            self.persistNonPiiWalletIndex(from: loaded.profiles)
            self.statusMessage = "\(cardData.kind.displayTitle) を暗号化してウォレットに保存しました"
        }
    }

    public func deleteSavedCard(kind: PhysicalCardKind) async {
        await runTask("証明書を削除中…") {
            try await self.walletStore.delete(kind: kind)
            let loaded = try await self.walletStore.loadCards()
            self.unlockedProfiles = loaded.profiles.isEmpty ? nil : loaded.profiles
            self.persistNonPiiWalletIndex(from: loaded.profiles)
            self.statusMessage = "\(kind.displayTitle) を削除しました"
        }
    }

    private func persistNonPiiWalletIndex(from profiles: [PhysicalCardKind: SavedCardProfile]) {
        let summaries = PhysicalCardKind.allCases.compactMap { kind -> StoredCardSummary? in
            guard let p = profiles[kind] else { return nil }
            return StoredCardSummary(
                kind: kind,
                hasPortrait: p.portraitData != nil,
                hasIndividualNumber: !(p.individualNumber ?? "").isEmpty,
                hasPassportEvidence: p.hasPassportEvidence
            )
        }
        storedCardSummaries = summaries
        hasWalletVaultFile = FileManager.default.fileExists(atPath: walletVaultFileURL.path)
        if let encoded = try? JSONEncoder().encode(summaries) {
            defaults.set(encoded, forKey: "sorane.walletCardIndexV1")
        }
    }

    // MARK: - S3 Storage

    public func saveStorageBucket(_ registration: StorageBucketRegistration) async {
        guard let identity else { return }
        await runTask("S3バケットを登録中…") {
            _ = try await self.makeClient().registerStorageBucket(identity: identity, input: registration)
            try await self.reloadStorageBuckets(identity)
        }
    }

    public func loadStorageBuckets() async {
        guard let identity else { return }
        await runTask("S3設定を読み込み中…") { try await self.reloadStorageBuckets(identity) }
    }

    public func setDefaultStorageBucket(_ id: String?) async {
        guard let identity else { return }
        await runTask("デフォルトバケットを更新中…") {
            try await self.makeClient().setDefaultStorageBucket(identity: identity, id: id)
            try await self.reloadStorageBuckets(identity)
        }
    }

    public func disableStorageBucket(_ id: String) async {
        guard let identity else { return }
        await runTask("バケットを無効化中…") {
            try await self.makeClient().disableStorageBucket(identity: identity, id: id)
            try await self.reloadStorageBuckets(identity)
        }
    }

    private func reloadStorageBuckets(_ identity: SendIdentity) async throws {
        let buckets = try await makeClient().storageBuckets(identity: identity)
        storageBuckets = buckets
        if let id = selectedStorageId, !buckets.buckets.contains(where: { $0.id == id && $0.active }) {
            selectedStorageId = nil
        }
        statusMessage = "ストレージ設定を更新しました"
    }

    // MARK: - Helpers

    private func resolveRecipient(
        _ input: String,
        selfIdentity: SendIdentity
    ) async throws -> (did: String, keyHash: String, isSelf: Bool, alias: String?) {
        if input.lowercased() == "self" {
            return (selfIdentity.did, selfIdentity.keyHash, true, "self")
        }
        if input.hasPrefix("did:jwk:") {
            let kh = try keyHashFromDidStr(did: input)
            return (input, kh, kh == selfIdentity.keyHash, nil)
        }
        let isHex64 = input.count == 64 && input.allSatisfy { $0.isHexDigit }
        if isHex64 {
            let kh = input.lowercased()
            if kh == selfIdentity.keyHash {
                return (selfIdentity.did, kh, true, "self")
            }
            let manifestJson = try await makeClient().getManifestJson(keyHash: kh)
            if let data = manifestJson.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let did = obj["subject_did"] as? String {
                return (did, kh, false, nil)
            }
            return ("", kh, false, nil)
        }
        let cleanAlias = input.hasPrefix("@") ? String(input.dropFirst()) : input
        if let existing = await tofuVault.get(alias: cleanAlias) {
            return (existing.did, existing.keyHash, existing.keyHash == selfIdentity.keyHash, cleanAlias)
        }
        let rec = try await makeClient().resolveAlias(alias: cleanAlias)
        _ = try await tofuVault.pinOrVerify(
            alias: rec.alias,
            did: rec.did,
            keyHash: rec.keyHash,
            relays: [RelayEndpoint(priority: 1, url: relayUrl, provider: "custom")]
        )
        try? await tofuVaultStore.save(tofuVault, account: "default")
        tofuEntries = await tofuVault.allEntries()
        return (rec.did, rec.keyHash, rec.keyHash == selfIdentity.keyHash, rec.alias)
    }

    private func ensurePeer(peerKeyHash: String, senderDid: String, selfIdentity: SendIdentity) async {
        let existing = peersMap[peerKeyHash]
        let isSelf = peerKeyHash == selfIdentity.keyHash
        let allTofu = await tofuVault.allEntries()
        let tofuMatch = allTofu.first { $0.keyHash == peerKeyHash }
        let name = existing?.displayName ?? (isSelf ? "自分へのメモ (Self)" : (tofuMatch?.alias ?? "連絡先 (\(peerKeyHash.prefix(8))...)"))
        let trust = isSelf ? "self" : (tofuMatch?.alias.hasPrefix("web:") == true ? "verified" : (tofuMatch != nil ? "tofu" : (existing?.trustLevel ?? "unverified")))
        peersMap[peerKeyHash] = ThreadPeer(
            peerId: peerKeyHash,
            did: senderDid,
            displayName: name,
            alias: existing?.alias ?? tofuMatch?.alias,
            trustLevel: trust
        )
    }

    private func appendMessage(_ msg: ThreadMessage) {
        messagesList.append(msg)
        persistThreads()
        threads = buildThreads()
    }

    private func updateMessage(id: String, mutate: (inout ThreadMessage) -> Void) {
        if let idx = messagesList.firstIndex(where: { $0.id == id }) {
            mutate(&messagesList[idx])
            persistThreads()
            threads = buildThreads()
        }
    }

    private func buildThreads() -> [ConversationThread] {
        let grouped = Dictionary(grouping: messagesList, by: \.peerId)
        let allIds = Array(Set(peersMap.keys).union(grouped.keys))
        return allIds.map { peerId in
            let peer = peersMap[peerId] ?? ThreadPeer(
                peerId: peerId,
                displayName: peerId == identity?.keyHash ? "自分へのメモ (Self)" : "連絡先 (\(peerId.prefix(8))...)",
                trustLevel: peerId == identity?.keyHash ? "self" : "tofu"
            )
            let msgs = (grouped[peerId] ?? []).sorted { $0.timestampMs < $1.timestampMs }
            return ConversationThread(
                peer: peer,
                messages: msgs,
                unreadCount: unreadMap[peerId] ?? 0
            )
        }.sorted { $0.lastTimestampMs > $1.lastTimestampMs }
    }

    private func persistThreads() {
        threadStore.save(
            ThreadStoreSnapshot(
                peers: peersMap,
                messages: messagesList,
                unreadCounts: unreadMap
            )
        )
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
