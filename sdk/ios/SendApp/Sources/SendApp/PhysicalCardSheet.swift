// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

struct PhysicalCardSheet: View {
    @ObservedObject var viewModel: SendViewModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    @State private var selectedKind: PhysicalCardKind
    @State private var accessCode: String = ""
    @State private var licencePin2: String = ""
    @State private var includePortrait: Bool
    @State private var collectPassportEvidence: Bool = true
    @State private var isReading: Bool = false
    @State private var discardReadResult = false
    @State private var cardData: PhysicalCardData?
    @State private var errorMessage: String?

    private let reader = PhysicalCardReader()

    init(viewModel: SendViewModel, initialKind: PhysicalCardKind = .myNumberCard) {
        self.viewModel = viewModel
        _selectedKind = State(initialValue: initialKind)
        _includePortrait = State(initialValue: initialKind == .drivingLicence)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("証明書の種類") {
                    Picker("カード", selection: $selectedKind) {
                        Text("マイナンバーカード").tag(PhysicalCardKind.myNumberCard)
                        Text("運転免許証").tag(PhysicalCardKind.drivingLicence)
                        Text("電子旅券（パスポート）").tag(PhysicalCardKind.passport)
                    }
                    .onChange(of: selectedKind) { next in
                        wipeSensitiveState()
                        includePortrait = next == .drivingLicence
                        errorMessage = nil
                    }

                    if selectedKind == .myNumberCard {
                        Text("4桁の暗証番号で読み取り、顔写真・個人番号・基本情報をこの端末に暗号化保存します。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .disabled(isReading || cardData != nil)

                Section("アクセス情報・読取オプション") {
                    switch selectedKind {
                    case .myNumberCard:
                        SecureField("券面事項入力補助用PIN（4桁）", text: $accessCode)
                    case .drivingLicence:
                        SecureField("暗証番号1（4桁・未設定カードは空欄）", text: $accessCode)
                        Toggle("顔写真を読み取る（暗証番号2）", isOn: $includePortrait)
                        if includePortrait {
                            SecureField("暗証番号2（4桁）", text: $licencePin2)
                        }
                    case .passport:
                        TextField("MRZ 下段（44文字）", text: $accessCode)
                            .autocorrectionDisabled()
                        Toggle("旅券データをローカル控えとして保存", isOn: $collectPassportEvidence)
                    }
                }

                .disabled(isReading || cardData != nil)

                Section {
                    Button(isReading ? "NFC読み取り中…" : "NFCスキャンを開始") {
                        Task { await startRead() }
                    }
                    .disabled(isReading || cardData != nil || !canStart)
                }

                if let data = cardData {
                    Section("読み取りプレビュー（ローカル控え・未検証）") {
                        let preview = SavedCardProfile(
                            kind: data.kind,
                            name: data.name,
                            dateOfBirth: data.dateOfBirth,
                            address: data.address,
                            sex: data.sex,
                            nationality: data.nationality,
                            expiryDate: data.expiryDate,
                            individualNumber: data.individualNumber,
                            portraitData: data.portraitData,
                            hasPassportEvidence: data.hasPassportEvidence
                        )
                        IdentityCardFaceView(
                            kind: data.kind,
                            unlocked: true,
                            profile: preview,
                            expanded: true
                        )
                        .listRowInsets(EdgeInsets(top: 8, leading: 0, bottom: 8, trailing: 0))
                    }

                    Section("ウォレット保存") {
                        if data.kind == .myNumberCard && data.individualNumber != nil {
                            Text("個人番号（12桁）もこの端末に暗号化保存します。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        } else if data.kind == .passport {
                            Text("発行国の署名は未検証です。この読み取り結果は端末内の控えとして扱われます。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        } else if data.kind == .drivingLicence {
                            Text("運転免許証は端末で暗号化保存できます。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        Button("暗号化してウォレットに保存") {
                            Task {
                                await viewModel.saveScannedCard(data)
                                wipeSensitiveState()
                                dismiss()
                            }
                        }
                        .disabled(viewModel.isBusy)
                    }
                }

                if let errorMessage {
                    Section("エラー") {
                        Text(errorMessage).foregroundStyle(.red).font(.footnote)
                    }
                }
            }
            .navigationTitle("NFC証明書取り込み")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("閉じる") {
                        wipeSensitiveState()
                        dismiss()
                    }
                }
            }
            .onChange(of: scenePhase) { newPhase in
                if newPhase != .active {
                    wipeSensitiveState()
                }
                if newPhase == .background { discardReadResult = true }
            }
            .onDisappear {
                discardReadResult = true
                wipeSensitiveState()
            }
        }
    }

    private func wipeSensitiveState() {
        accessCode = ""
        licencePin2 = ""
        cardData?.clearSensitiveData()
        cardData = nil
    }

    private var canStart: Bool {
        let input = accessCode.isEmpty ? nil : accessCode
        if selectedKind == .myNumberCard {
            return selectedKind.acceptsAccessCode(input)
        }
        return selectedKind.acceptsAccessCode(
            input,
            includePortrait: includePortrait,
            licencePin2: licencePin2.isEmpty ? nil : licencePin2
        )
    }

    @MainActor
    private func startRead() async {
        guard !isReading, canStart else { return }
        isReading = true
        discardReadResult = false
        errorMessage = nil
        defer { isReading = false }
        let input = accessCode.isEmpty ? nil : accessCode
        let pin2 = licencePin2.isEmpty ? nil : licencePin2
        let kind = selectedKind
        let readPortrait = includePortrait
        wipeSensitiveState()
        do {
            let result: PhysicalCardData
            switch kind {
            case .myNumberCard:
                guard let input else { return }
                result = try await reader.readMyNumberForWallet(inputPin: input)
            case .passport where collectPassportEvidence:
                guard let input else { return }
                result = try await reader.readPassportForStorage(mrzLine: input)
            default:
                result = try await reader.read(
                    kind: kind, accessCode: input, includePortrait: readPortrait, licencePin2: pin2
                )
            }
            guard !discardReadResult else {
                result.clearSensitiveData()
                return
            }
            cardData = result
        } catch let error as PhysicalCardReadError where kind == .myNumberCard && error.reason == .pinBlocked {
            guard !discardReadResult else { return }
            errorMessage = "券面事項入力補助用PINが使えないカードです。暗証番号の設定・ロック状態は市区町村の窓口で確認できます。"
        } catch {
            guard !discardReadResult else { return }
            errorMessage = error.localizedDescription
        }
    }
}
