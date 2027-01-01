// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(CoreNFC) && os(iOS)
import CoreNFC
#endif

/// Foreground NFC card reader for Japanese My Number Card, Driving Licence, and ICAO 9303 Passport.
public final class PhysicalCardReader: NSObject, @unchecked Sendable {
    private let stateLock = NSLock()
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
            forPersonalWallet: false,
            collectPassportEvidence: false
        )
    }

    /// Reads a personal wallet copy using the four-digit input-support PIN.
    public func readMyNumberForWallet(inputPin: String) async throws -> PhysicalCardData {
        try await readInternal(
            kind: .myNumberCard,
            accessCode: inputPin,
            includePortrait: true,
            licencePin2: nil,
            includeIndividualNumber: true,
            myNumberInputPin: nil,
            forPersonalWallet: true,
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
            forPersonalWallet: false,
            collectPassportEvidence: true
        )
    }

    /// Reads only `EF.DG1`, `EF.SOD`, and optional `EF.DG11` for Mikaki's `link_only` intake contract.
    /// Never selects or reads `EF.DG2` portraits.
    public func readPassportForMikakiLinkOnly(mrzLine: String) async throws -> MikakiPassportLinkOnlyPayload {
        guard PhysicalCardKind.passport.acceptsAccessCode(mrzLine),
              let parsed = parsePassportAccessKey(mrzLine)
        else {
            throw PhysicalCardReadError(reason: .invalidAccessCode)
        }

        #if canImport(CoreNFC) && os(iOS)
        guard NFCTagReaderSession.readingAvailable else {
            throw PhysicalCardReadError(reason: .nfcUnavailable)
        }
        guard acquireReadLock() else {
            throw PhysicalCardReadError(reason: .connectionLost)
        }
        defer { releaseReadLock() }

        let sessionBridge = CoreNfcMikakiPassportSession(mrzLine2: parsed)
        return try await sessionBridge.run()
        #else
        throw PhysicalCardReadError(reason: .nfcUnavailable)
        #endif
    }

    private func acquireReadLock() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !reading else { return false }
        reading = true
        return true
    }

    private func releaseReadLock() {
        stateLock.lock()
        reading = false
        stateLock.unlock()
    }

    private func readInternal(
        kind: PhysicalCardKind,
        accessCode: String?,
        includePortrait: Bool,
        licencePin2: String?,
        includeIndividualNumber: Bool,
        myNumberInputPin: String?,
        forPersonalWallet: Bool,
        collectPassportEvidence: Bool
    ) async throws -> PhysicalCardData {
        guard kind.acceptsAccessCode(
            accessCode,
            includePortrait: includePortrait,
            licencePin2: licencePin2,
            includeIndividualNumber: includeIndividualNumber,
            myNumberInputPin: myNumberInputPin,
            forPersonalWallet: forPersonalWallet
        ) else {
            throw PhysicalCardReadError(reason: .invalidAccessCode)
        }

        #if canImport(CoreNFC) && os(iOS)
        guard NFCTagReaderSession.readingAvailable else {
            throw PhysicalCardReadError(reason: .nfcUnavailable)
        }
        guard acquireReadLock() else {
            throw PhysicalCardReadError(reason: .connectionLost)
        }
        defer { releaseReadLock() }

        let sessionBridge = CoreNfcIso7816Session(
            kind: kind,
            accessCode: accessCode,
            includePortrait: includePortrait,
            licencePin2: licencePin2,
            includeIndividualNumber: includeIndividualNumber,
            myNumberInputPin: myNumberInputPin,
            forPersonalWallet: forPersonalWallet,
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
        let resultLock = NSLock()
        var outData = Data()
        var outError: Error?
        tag.sendCommand(apdu: apdu) { responseData, sw1, sw2, error in
            resultLock.lock()
            if let error {
                outError = error
            } else {
                var combined = responseData
                combined.append(sw1)
                combined.append(sw2)
                outData = combined
            }
            resultLock.unlock()
            sem.signal()
        }
        let waitResult = sem.wait(timeout: .now() + 5)
        if waitResult == .timedOut {
            throw PhysicalCardReadError(reason: .timedOut)
        }
        resultLock.lock()
        defer { resultLock.unlock() }
        if outError != nil {
            throw PhysicalCardReadError(reason: .connectionLost)
        }
        return outData
    }
}

private final class CoreNfcIso7816Session: NSObject, NFCTagReaderSessionDelegate, @unchecked Sendable {
    private let kind: PhysicalCardKind
    private let accessCode: String?
    private let includePortrait: Bool
    private let licencePin2: String?
    private let includeIndividualNumber: Bool
    private let myNumberInputPin: String?
    private let forPersonalWallet: Bool
    private let collectPassportEvidence: Bool

    private let lock = NSLock()
    private var session: NFCTagReaderSession?
    private var continuation: CheckedContinuation<PhysicalCardData, Error>?
    private var completed = false
    private var tagClaimed = false

    init(
        kind: PhysicalCardKind,
        accessCode: String?,
        includePortrait: Bool,
        licencePin2: String?,
        includeIndividualNumber: Bool,
        myNumberInputPin: String?,
        forPersonalWallet: Bool,
        collectPassportEvidence: Bool
    ) {
        self.kind = kind
        self.accessCode = accessCode
        self.includePortrait = includePortrait
        self.licencePin2 = licencePin2
        self.includeIndividualNumber = includeIndividualNumber
        self.myNumberInputPin = myNumberInputPin
        self.forPersonalWallet = forPersonalWallet
        self.collectPassportEvidence = collectPassportEvidence
    }

    func run() async throws -> PhysicalCardData {
        try await withCheckedThrowingContinuation { cont in
            guard let nfcSession = NFCTagReaderSession(pollingOption: .iso14443, delegate: self) else {
                cont.resume(throwing: PhysicalCardReadError(reason: .nfcUnavailable))
                return
            }
            lock.lock()
            self.continuation = cont
            self.session = nfcSession
            lock.unlock()

            nfcSession.alertMessage = "Hold your iPhone near the card."
            nfcSession.begin()
        }
    }

    private func finish(with result: Result<PhysicalCardData, Error>) {
        lock.lock()
        guard !completed else {
            lock.unlock()
            return
        }
        completed = true
        let activeSession = session
        session = nil
        let cont = continuation
        continuation = nil
        lock.unlock()

        activeSession?.invalidate()
        cont?.resume(with: result)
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
        lock.lock()
        if completed || tagClaimed {
            lock.unlock()
            return
        }
        tagClaimed = true
        lock.unlock()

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
                            myNumberInputPin: self.myNumberInputPin,
                            forPersonalWallet: self.forPersonalWallet
                        ).attributes
                    }
                    if self.forPersonalWallet, result.portraitData?.isEmpty != false {
                        throw PhysicalCardReadError(reason: .invalidCardData)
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

private final class CoreNfcMikakiPassportSession: NSObject, NFCTagReaderSessionDelegate, @unchecked Sendable {
    private let mrzLine2: String

    private let lock = NSLock()
    private var session: NFCTagReaderSession?
    private var continuation: CheckedContinuation<MikakiPassportLinkOnlyPayload, Error>?
    private var completed = false
    private var tagClaimed = false

    init(mrzLine2: String) {
        self.mrzLine2 = mrzLine2
    }

    func run() async throws -> MikakiPassportLinkOnlyPayload {
        try await withCheckedThrowingContinuation { cont in
            guard let nfcSession = NFCTagReaderSession(pollingOption: .iso14443, delegate: self) else {
                cont.resume(throwing: PhysicalCardReadError(reason: .nfcUnavailable))
                return
            }
            lock.lock()
            self.continuation = cont
            self.session = nfcSession
            lock.unlock()

            nfcSession.alertMessage = "Hold your iPhone near the passport."
            nfcSession.begin()
        }
    }

    private func finish(with result: Result<MikakiPassportLinkOnlyPayload, Error>) {
        lock.lock()
        guard !completed else {
            lock.unlock()
            return
        }
        completed = true
        let activeSession = session
        session = nil
        let cont = continuation
        continuation = nil
        lock.unlock()

        activeSession?.invalidate()
        cont?.resume(with: result)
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
        lock.lock()
        if completed || tagClaimed {
            lock.unlock()
            return
        }
        tagClaimed = true
        lock.unlock()

        session.connect(to: first) { error in
            if error != nil {
                self.finish(with: .failure(PhysicalCardReadError(reason: .connectionLost)))
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                let transport = CoreNfcIso7816TagTransport(tag: isoTag)
                do {
                    let payload = try SendKit.readPassportForMikakiLinkOnly(
                        mrzLine2: self.mrzLine2,
                        card: transport,
                        maxTransceiveLength: 261
                    )
                    session.alertMessage = "Passport read complete."
                    self.finish(with: .success(payload))
                } catch {
                    self.finish(with: .failure(error))
                }
            }
        }
    }
}
#endif
