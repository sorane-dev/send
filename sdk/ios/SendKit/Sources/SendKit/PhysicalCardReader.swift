// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(CoreNFC) && os(iOS)
import CoreNFC
#endif

/// Foreground NFC card reader for Japanese My Number Card, Driving Licence, and ICAO 9303 Passport.
public final class PhysicalCardReader: NSObject, @unchecked Sendable {
    private var reading = false

    public override init() {
        super.init()
    }

    public var isNfcAvailable: Bool {
        #if canImport(CoreNFC) && os(iOS)
        return NFCTagReaderSession.readingAvailable
        #else
        return false
        #endif
    }

    public func read(
        kind: PhysicalCardKind,
        accessCode: String?,
        includePortrait: Bool = false,
        licencePin2: String? = nil,
        includeIndividualNumber: Bool = false,
        myNumberInputPin: String? = nil
    ) async throws -> PhysicalCardData {
        try await readInternal(
            kind: kind,
            accessCode: accessCode,
            includePortrait: includePortrait,
            licencePin2: licencePin2,
            includeIndividualNumber: includeIndividualNumber,
            myNumberInputPin: myNumberInputPin,
            collectPassportEvidence: false
        )
    }

    public func readPassportForStorage(mrzLine: String) async throws -> PhysicalCardData {
        try await readInternal(
            kind: .passport,
            accessCode: mrzLine,
            includePortrait: false,
            licencePin2: nil,
            includeIndividualNumber: false,
            myNumberInputPin: nil,
            collectPassportEvidence: true
        )
    }

    private func readInternal(
        kind: PhysicalCardKind,
        accessCode: String?,
        includePortrait: Bool,
        licencePin2: String?,
        includeIndividualNumber: Bool,
        myNumberInputPin: String?,
        collectPassportEvidence: Bool
    ) async throws -> PhysicalCardData {
        guard kind.acceptsAccessCode(
            accessCode,
            includePortrait: includePortrait,
            licencePin2: licencePin2,
            includeIndividualNumber: includeIndividualNumber,
            myNumberInputPin: myNumberInputPin
        ) else {
            throw PhysicalCardReadError(reason: .invalidAccessCode)
        }
        guard !reading else {
            throw PhysicalCardReadError(reason: .connectionLost)
        }

        #if canImport(CoreNFC) && os(iOS)
        guard NFCTagReaderSession.readingAvailable else {
            throw PhysicalCardReadError(reason: .nfcUnavailable)
        }
        reading = true
        defer { reading = false }

        let sessionBridge = CoreNfcIso7816Session(
            kind: kind,
            accessCode: accessCode,
            includePortrait: includePortrait,
            licencePin2: licencePin2,
            includeIndividualNumber: includeIndividualNumber,
            myNumberInputPin: myNumberInputPin,
            collectPassportEvidence: collectPassportEvidence
        )
        return try await sessionBridge.run()
        #else
        throw PhysicalCardReadError(reason: .nfcUnavailable)
        #endif
    }
}

#if canImport(CoreNFC) && os(iOS)
private final class CoreNfcIso7816TagTransport: CardTransport {
    private let tag: NFCISO7816Tag

    init(tag: NFCISO7816Tag) {
        self.tag = tag
    }

    func exchange(_ command: Data) throws -> Data {
        guard let apdu = NFCISO7816APDU(data: command) else {
            throw PhysicalCardReadError(reason: .invalidCardData)
        }
        let sem = DispatchSemaphore(value: 0)
        var outData = Data()
        var outError: Error?
        tag.sendCommand(apdu: apdu) { responseData, sw1, sw2, error in
            if let error {
                outError = error
            } else {
                outData = responseData
                outData.append(sw1)
                outData.append(sw2)
            }
            sem.signal()
        }
        let waitResult = sem.wait(timeout: .now() + 5)
        if waitResult == .timedOut {
            throw PhysicalCardReadError(reason: .timedOut)
        }
        if outError != nil {
            throw PhysicalCardReadError(reason: .connectionLost)
        }
        return outData
    }
}

private final class CoreNfcIso7816Session: NSObject, NFCTagReaderSessionDelegate {
    private let kind: PhysicalCardKind
    private let accessCode: String?
    private let includePortrait: Bool
    private let licencePin2: String?
    private let includeIndividualNumber: Bool
    private let myNumberInputPin: String?
    private let collectPassportEvidence: Bool

    private var session: NFCTagReaderSession?
    private var continuation: CheckedContinuation<PhysicalCardData, Error>?
    private var completed = false

    init(
        kind: PhysicalCardKind,
        accessCode: String?,
        includePortrait: Bool,
        licencePin2: String?,
        includeIndividualNumber: Bool,
        myNumberInputPin: String?,
        collectPassportEvidence: Bool
    ) {
        self.kind = kind
        self.accessCode = accessCode
        self.includePortrait = includePortrait
        self.licencePin2 = licencePin2
        self.includeIndividualNumber = includeIndividualNumber
        self.myNumberInputPin = myNumberInputPin
        self.collectPassportEvidence = collectPassportEvidence
    }

    func run() async throws -> PhysicalCardData {
        try await withCheckedThrowingContinuation { cont in
            self.continuation = cont
            guard let nfcSession = NFCTagReaderSession(pollingOption: .iso14443, delegate: self) else {
                self.finish(with: .failure(PhysicalCardReadError(reason: .nfcUnavailable)))
                return
            }
            nfcSession.alertMessage = "Hold your iPhone near the card."
            self.session = nfcSession
            nfcSession.begin()
        }
    }

    private func finish(with result: Result<PhysicalCardData, Error>) {
        guard !completed else { return }
        completed = true
        session?.invalidate()
        continuation?.resume(with: result)
        continuation = nil
    }

    func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {}

    func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        if let nfcErr = error as? NFCReaderError, nfcErr.code == .readerSessionInvalidationErrorSessionTimeout {
            finish(with: .failure(PhysicalCardReadError(reason: .timedOut)))
        } else {
            finish(with: .failure(PhysicalCardReadError(reason: .connectionLost)))
        }
    }

    func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        guard let first = tags.first, case let .iso7816(isoTag) = first else {
            return
        }
        session.connect(to: first) { error in
            if error != nil {
                self.finish(with: .failure(PhysicalCardReadError(reason: .connectionLost)))
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                let transport = CoreNfcIso7816TagTransport(tag: isoTag)
                do {
                    let result: PhysicalCardData
                    if self.kind == .passport, let mrz = self.accessCode, let parsed = parsePassportAccessKey(mrz) {
                        result = try readPassport(
                            mrzLine2: parsed,
                            card: transport,
                            maxTransceiveLength: 261,
                            collectEvidence: self.collectPassportEvidence
                        )
                    } else {
                        result = try readJapaneseCard(
                            kind: self.kind,
                            pin: self.accessCode,
                            card: transport,
                            includePortrait: self.includePortrait,
                            licencePin2: self.licencePin2,
                            includeIndividualNumber: self.includeIndividualNumber,
                            myNumberInputPin: self.myNumberInputPin
                        ).attributes
                    }
                    session.alertMessage = "Card read complete."
                    self.finish(with: .success(result))
                } catch {
                    self.finish(with: .failure(error))
                }
            }
        }
    }
}
#endif
