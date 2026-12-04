// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

struct PhysicalCardSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    @State private var selectedKind: PhysicalCardKind = .myNumberCard
    @State private var accessCode: String = ""
    @State private var licencePin2: String = ""
    @State private var includePortrait: Bool = false
    @State private var collectPassportEvidence: Bool = true
    @State private var myNumberAttestedUnavailable: Bool = false
    @State private var isReading: Bool = false
    @State private var cardData: PhysicalCardData?
    @State private var errorMessage: String?

    private let reader = PhysicalCardReader()
    private let deviceSupport = PhysicalCardImportPolicy.detectCurrentDeviceSupport()

    var body: some View {
        NavigationStack {
            Form {
                Section("Card Type") {
                    Picker("Card", selection: $selectedKind) {
                        Text("My Number Card").tag(PhysicalCardKind.myNumberCard)
                        Text("Driving Licence").tag(PhysicalCardKind.drivingLicence)
                        Text("Passport (ICAO 9303)").tag(PhysicalCardKind.passport)
                    }
                    .onChange(of: selectedKind) { _ in
                        wipeSensitiveState()
                        includePortrait = false
                        myNumberAttestedUnavailable = false
                        errorMessage = nil
                    }

                    if selectedKind == .myNumberCard {
                        Text(preScanMyNumberPolicyNote)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                Section("Access Credentials") {
                    switch selectedKind {
                    case .myNumberCard:
                        SecureField(includePortrait ? "14-digit Card Info Input Code B" : "4-digit PIN", text: $accessCode)
                        Toggle("Include Portrait (Code B)", isOn: $includePortrait)
                    case .drivingLicence:
                        SecureField("4-digit PIN 1 (optional if no PIN)", text: $accessCode)
                        Toggle("Include Portrait (PIN 2)", isOn: $includePortrait)
                        if includePortrait {
                            SecureField("4-digit PIN 2", text: $licencePin2)
                        }
                    case .passport:
                        TextField("44-char MRZ Line 2", text: $accessCode)
                            .autocorrectionDisabled()
                        Toggle("Read passport data for saving", isOn: $collectPassportEvidence)
                    }
                }

                Section {
                    Button(isReading ? "Reading NFC…" : "Scan Card via NFC") {
                        Task { await startRead() }
                    }
                    .disabled(isReading || !canStart)
                }

                if let data = cardData {
                    Section("Local Chip Data (Unverified)") {
                        LabeledContent("Name", value: data.name)
                        LabeledContent("Date of Birth", value: data.dateOfBirth)
                        if let address = data.address {
                            LabeledContent("Address", value: address)
                        }
                        if let sex = data.sex {
                            LabeledContent("Sex", value: sex)
                        }
                        if let nationality = data.nationality {
                            LabeledContent("Nationality", value: nationality)
                        }
                        if let expiry = data.expiryDate {
                            LabeledContent("Expiry", value: expiry)
                        }
                        if let portrait = data.portraitData {
                            LabeledContent("Portrait", value: "\(portrait.count) bytes")
                        }
                        if data.hasPassportEvidence {
                            LabeledContent("Passport Evidence", value: "Captured")
                        }
                    }

                    if data.portraitData != nil || data.hasPassportEvidence {
                        let decision = PhysicalCardImportPolicy.evaluate(
                            kind: data.kind,
                            deviceSupport: deviceSupport,
                            cardData: data,
                            userAttestedUnavailable: myNumberAttestedUnavailable
                        )
                        Section("Local Storage Eligibility") {
                            if data.kind == .myNumberCard {
                                Text(postScanMyNumberPolicyNote(for: decision))
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                if decision.requiresUserAttestation || decision.reason == .userAttestedUnavailable {
                                    Toggle(
                                        "My device or card cannot use カード代替電磁的記録 (e.g. unsupported OS/model, under 15, face-auth card, or no signing certificate)",
                                        isOn: $myNumberAttestedUnavailable
                                    )
                                }
                            } else {
                                Text("Driving licences and electronic passports are eligible for local encrypted vault storage on all devices.")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                            LabeledContent("Eligible for Vault Save", value: decision.allowed ? "Yes" : "Requires confirmation")
                        }
                    }
                }

                if let errorMessage {
                    Section("Error") {
                        Text(errorMessage).foregroundStyle(.red).font(.footnote)
                    }
                }
            }
            .navigationTitle("Physical ID Card")
            .toolbar {
                Button("Done") {
                    wipeSensitiveState()
                    dismiss()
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

    private var preScanMyNumberPolicyNote: String {
        if deviceSupport == .unsupported {
            return "This device does not support iPhone My Number Card attribute credentials (カード代替電磁的記録). Local My Number Card import is enabled."
        }
        return "Use iPhone My Number Card (カード代替電磁的記録) in Apple Wallet when available. Local My Number Card saving is intended for users whose device or card cannot use it (e.g. unsupported OS/model, under 15, face-auth card, or no signing certificate)."
    }

    private func postScanMyNumberPolicyNote(for decision: CardImportDecision) -> String {
        switch decision.reason {
        case .deviceUnsupported:
            return "Local saving is enabled because this device does not support iPhone My Number Card attribute credentials (カード代替電磁的記録)."
        case .cardHolderUnder15:
            return "Local saving is enabled because card holders under 15 cannot add カード代替電磁的記録."
        case .faceAuthOrPinDisabledCard:
            return "Local saving is enabled because this card's 4-digit PIN is disabled or locked (e.g. face-auth My Number Card)."
        case .requiresAttestation, .userAttestedUnavailable:
            return "This device may support iPhone My Number Card (カード代替電磁的記録). Prefer Apple Wallet when supported; only confirm below if your device or card cannot use カード代替電磁的記録."
        case .alwaysAllowedDocument:
            return "Eligible for local encrypted vault storage."
        }
    }

    private func wipeSensitiveState() {
        accessCode = ""
        licencePin2 = ""
        cardData?.clearSensitiveData()
        cardData = nil
    }

    private var canStart: Bool {
        let pin1 = accessCode.isEmpty ? nil : accessCode
        let pin2 = licencePin2.isEmpty ? nil : licencePin2
        return selectedKind.acceptsAccessCode(pin1, includePortrait: includePortrait, licencePin2: pin2)
    }

    @MainActor
    private func startRead() async {
        isReading = true
        errorMessage = nil
        myNumberAttestedUnavailable = false
        defer { isReading = false }
        let pin1 = accessCode.isEmpty ? nil : accessCode
        let pin2 = licencePin2.isEmpty ? nil : licencePin2
        do {
            cardData?.clearSensitiveData()
            if selectedKind == .passport && collectPassportEvidence, let mrz = pin1 {
                cardData = try await reader.readPassportForStorage(mrzLine: mrz)
            } else {
                cardData = try await reader.read(
                    kind: selectedKind,
                    accessCode: pin1,
                    includePortrait: includePortrait,
                    licencePin2: pin2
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
