// SPDX-License-Identifier: MIT OR Apache-2.0
import SwiftUI
import SendKit

struct PhysicalCardSheet: View {
    @Environment(\.dismiss) private var dismiss

    @State private var selectedKind: PhysicalCardKind = .myNumberCard
    @State private var accessCode: String = ""
    @State private var licencePin2: String = ""
    @State private var includePortrait: Bool = false
    @State private var isReading: Bool = false
    @State private var cardData: PhysicalCardData?
    @State private var errorMessage: String?

    private let reader = PhysicalCardReader()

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
                        accessCode = ""
                        licencePin2 = ""
                        includePortrait = false
                        cardData = nil
                        errorMessage = nil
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
                }

                if let errorMessage {
                    Section("Error") {
                        Text(errorMessage).foregroundStyle(.red).font(.footnote)
                    }
                }
            }
            .navigationTitle("Physical ID Card")
            .toolbar {
                Button("Done") { dismiss() }
            }
        }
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
        defer { isReading = false }
        let pin1 = accessCode.isEmpty ? nil : accessCode
        let pin2 = licencePin2.isEmpty ? nil : licencePin2
        do {
            cardData = try await reader.read(
                kind: selectedKind,
                accessCode: pin1,
                includePortrait: includePortrait,
                licencePin2: pin2
            )
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
