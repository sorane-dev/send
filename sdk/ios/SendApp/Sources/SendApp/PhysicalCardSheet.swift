// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

struct PhysicalCardSheet: View {
    @ObservedObject var viewModel: SendViewModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    @State private var selectedKind: PhysicalCardKind
    @State private var accessCode: String = ""
    @State private var myNumberPinForEf01: String = ""
    @State private var licencePin2: String = ""
    @State private var includePortrait: Bool = true
    @State private var includeIndividualNumber: Bool = false
    @State private var collectPassportEvidence: Bool = true
    @State private var myNumberAttestedUnavailable: Bool = false
    @State private var isReading: Bool = false
    @State private var cardData: PhysicalCardData?
    @State private var errorMessage: String?

    private let reader = PhysicalCardReader()
    private let deviceSupport = PhysicalCardImportPolicy.detectCurrentDeviceSupport()

    init(viewModel: SendViewModel, initialKind: PhysicalCardKind = .myNumberCard) {
        self.viewModel = viewModel
        _selectedKind = State(initialValue: initialKind)
        _includePortrait = State(initialValue: initialKind != .passport)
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
                        includePortrait = next != .passport
                        includeIndividualNumber = false
                        myNumberAttestedUnavailable = false
                        errorMessage = nil
                    }

                    if selectedKind == .myNumberCard {
                        Text(preScanMyNumberPolicyNote)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                Section("アクセス情報・読取オプション") {
                    switch selectedKind {
                    case .myNumberCard:
                        Toggle("顔写真を読み取る（照合番号B）", isOn: $includePortrait)
                            .onChange(of: includePortrait) { _ in
                                accessCode = ""
                                myNumberPinForEf01 = ""
                            }
                        Toggle("個人番号（12桁）も読み取って暗号化保存する（提出用・任意）", isOn: $includeIndividualNumber)
                            .onChange(of: includeIndividualNumber) { _ in
                                myNumberPinForEf01 = ""
                            }
                        SecureField(includePortrait ? "照合番号B（14桁）" : "券面事項入力補助用PIN（4桁）", text: $accessCode)
                        if includePortrait && includeIndividualNumber {
                            SecureField("券面事項入力補助用PIN（4桁・個人番号読取用）", text: $myNumberPinForEf01)
                        }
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

                Section {
                    Button(isReading ? "NFC読み取り中…" : "NFCスキャンを開始") {
                        Task { await startRead() }
                    }
                    .disabled(isReading || !canStart)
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

                    let decision = PhysicalCardImportPolicy.evaluate(
                        kind: data.kind,
                        deviceSupport: deviceSupport,
                        cardData: data,
                        userAttestedUnavailable: myNumberAttestedUnavailable,
                        forIndividualNumberSubmission: includeIndividualNumber
                    )
                    Section("ウォレット保存") {
                        if data.kind == .myNumberCard {
                            Text(postScanMyNumberPolicyNote(for: decision))
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            if decision.requiresUserAttestation || decision.reason == .userAttestedUnavailable {
                                Toggle(
                                    "カード代替電磁的記録を利用できない端末・カードであることを確認しました",
                                    isOn: $myNumberAttestedUnavailable
                                )
                            }
                        } else if data.kind == .passport {
                            Text("発行国の署名は未検証です。この読み取り結果は端末内の控えとして扱われます。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("運転免許証は端末で暗号化保存できます。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        Button("暗号化してウォレットに保存") {
                            Task {
                                await viewModel.saveScannedCard(
                                    data,
                                    userAttestedUnavailable: myNumberAttestedUnavailable,
                                    forIndividualNumberSubmission: includeIndividualNumber
                                )
                                wipeSensitiveState()
                                dismiss()
                            }
                        }
                        .disabled(!decision.allowed || viewModel.isBusy)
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
            }
            .onDisappear {
                wipeSensitiveState()
            }
        }
    }

    private func wipeSensitiveState() {
        accessCode = ""
        myNumberPinForEf01 = ""
        licencePin2 = ""
        cardData?.clearSensitiveData()
        cardData = nil
    }

    private var preScanMyNumberPolicyNote: String {
        if deviceSupport == .unsupported {
            return "この端末は iPhone マイナンバーカード（カード代替電磁的記録）非対応のため、ローカル暗号化保存が有効です。"
        }
        return "通常の本人確認は Apple Wallet（カード代替電磁的記録）を推奨します。番号提出シナリオや非対応カード（15歳未満・顔認証カード等）向けに端末内暗号化保存が可能です。"
    }

    private func postScanMyNumberPolicyNote(for decision: CardImportDecision) -> String {
        switch decision.reason {
        case .deviceUnsupported:
            return "非対応端末のためローカル暗号化保存が有効です。"
        case .cardHolderUnder15:
            return "15歳未満のカードのためローカル暗号化保存が有効です。"
        case .faceAuthOrPinDisabledCard:
            return "顔認証カード・PIN無効カードのためローカル暗号化保存が有効です。"
        case .individualNumberSubmissionOptIn:
            return "番号提出シナリオの選択的開示用として暗号化保存が許可されました。"
        case .requiresAttestation, .userAttestedUnavailable:
            return "この端末は Apple Wallet（カード代替電磁的記録）に対応している可能性があります。非対応またはローカル控えが必要な場合のみ確認をオンにしてください。"
        case .alwaysAllowedDocument:
            return "暗号化保存が可能です。"
        }
    }

    private var canStart: Bool {
        let pin1 = accessCode.isEmpty ? nil : accessCode
        let pin2 = licencePin2.isEmpty ? nil : licencePin2
        let ef01Pin = (selectedKind == .myNumberCard && includePortrait && includeIndividualNumber)
            ? (myNumberPinForEf01.isEmpty ? nil : myNumberPinForEf01)
            : nil
        let readPortrait = selectedKind == .passport ? false : includePortrait
        let readIndividual = selectedKind == .myNumberCard && includeIndividualNumber
        return selectedKind.acceptsAccessCode(
            pin1,
            includePortrait: readPortrait,
            licencePin2: pin2,
            includeIndividualNumber: readIndividual,
            myNumberInputPin: ef01Pin
        )
    }

    @MainActor
    private func startRead() async {
        isReading = true
        errorMessage = nil
        myNumberAttestedUnavailable = false
        defer { isReading = false }
        let pin1 = accessCode.isEmpty ? nil : accessCode
        let pin2 = licencePin2.isEmpty ? nil : licencePin2
        let ef01Pin = (selectedKind == .myNumberCard && includePortrait && includeIndividualNumber)
            ? (myNumberPinForEf01.isEmpty ? nil : myNumberPinForEf01)
            : nil
        let readPortrait = selectedKind == .passport ? false : includePortrait
        let readIndividual = selectedKind == .myNumberCard && includeIndividualNumber
        do {
            cardData?.clearSensitiveData()
            if selectedKind == .passport && collectPassportEvidence, let mrz = pin1 {
                cardData = try await reader.readPassportForStorage(mrzLine: mrz)
            } else {
                cardData = try await reader.read(
                    kind: selectedKind,
                    accessCode: pin1,
                    includePortrait: readPortrait,
                    licencePin2: pin2,
                    includeIndividualNumber: readIndividual,
                    myNumberInputPin: ef01Pin
                )
            }
            // Clear PIN/MRZ inputs immediately after reading so secrets do not linger in UI state.
            accessCode = ""
            licencePin2 = ""
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
