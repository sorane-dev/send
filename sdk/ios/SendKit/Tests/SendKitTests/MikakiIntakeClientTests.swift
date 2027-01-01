// SPDX-License-Identifier: MIT OR Apache-2.0
import XCTest
@testable import SendKit

private final class ScriptedPassportCard: CardTransport {
    var commands: [Data] = []
    func exchange(_ command: Data) throws -> Data {
        commands.append(command)
        return commands.count == 1 ? Data([0x90, 0x00]) : Data([0x69, 0x82])
    }
}

final class MikakiIntakeClientTests: XCTestCase {
    private let txId = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    private let origin = "https://app.mikaki.org"

    private func b64url(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func requestJSON(includeDg11: Bool = false) -> String {
        let dg1 = b64url(Data(repeating: 0x61, count: MikakiIntakeContract.dg1Bytes))
        let sod = b64url(Data(repeating: 0x77, count: 16))
        if includeDg11 {
            let dg11 = b64url(Data(repeating: 0x6b, count: 12))
            return "{\"evidence\":{\"dg1\":\"\(dg1)\",\"sod\":\"\(sod)\",\"dg11\":\"\(dg11)\"},\"mode\":\"link_only\"}"
        }
        return "{\"evidence\":{\"dg1\":\"\(dg1)\",\"sod\":\"\(sod)\"},\"mode\":\"link_only\"}"
    }

    func testValidatesIssuerOriginStrictly() {
        XCTAssertEqual(try MikakiIntakeContract.validateIssuerOrigin(origin), origin)
        XCTAssertEqual(try MikakiIntakeContract.validateIssuerOrigin("\(origin)/"), origin)
        for bad in [
            "",
            "http://app.mikaki.org",
            "https://127.0.0.1",
            "https://localhost",
            "https://service.local",
            "https://service.internal",
            "https://app.mikaki.org:8443",
            "https://app.mikaki.org/identity",
            "https://app.mikaki.org?a=1",
            "https://app.mikaki.org#frag",
            "https://user@app.mikaki.org",
            "https://APP.MIKAKI.ORG",
            "https://app.mikaki.org ",
        ] {
            XCTAssertThrowsError(try MikakiIntakeContract.validateIssuerOrigin(bad), "expected rejection for \(bad)") { err in
                XCTAssertEqual(err as? MikakiIntakeError, .invalidIssuerOrigin)
            }
        }
    }

    func testValidatesRequestJSONAndBlocksDg2OrHolderJwk() {
        XCTAssertEqual(try MikakiIntakeContract.validateRequestJSON(requestJSON(includeDg11: false)), false)
        XCTAssertEqual(try MikakiIntakeContract.validateRequestJSON(requestJSON(includeDg11: true)), true)

        let dg1 = b64url(Data(repeating: 0x61, count: MikakiIntakeContract.dg1Bytes))
        let sod = b64url(Data(repeating: 0x77, count: 16))
        let badCases = [
            "{\"evidence\":{\"dg1\":\"\(dg1)\",\"sod\":\"\(sod)\",\"dg2\":\"AAAA\"},\"mode\":\"link_only\"}",
            "{\"evidence\":{\"dg1\":\"\(dg1)\",\"sod\":\"\(sod)\"},\"mode\":\"link_only\",\"holder_jwk\":{}}",
            "{\"evidence\":{\"dg1\":\"\(b64url(Data(count: 92)))\",\"sod\":\"\(sod)\"},\"mode\":\"link_only\"}",
            "{\"evidence\":{\"dg1\":\"\(dg1)\",\"sod\":\"\(b64url(Data(repeating: 0x77, count: 8193)))\"},\"mode\":\"link_only\"}",
            "{\"evidence\":{\"dg1\":\"\(dg1)\",\"sod\":\"\(sod)\",\"dg11\":\"\(b64url(Data(repeating: 0x6b, count: 4097)))\"},\"mode\":\"link_only\"}",
            "{\"evidence\":{\"dg1\":\"\(dg1)\",\"sod\":\"AQ==\"},\"mode\":\"link_only\"}",
        ]
        for bad in badCases {
            XCTAssertThrowsError(try MikakiIntakeContract.validateRequestJSON(bad)) { err in
                XCTAssertEqual(err as? MikakiIntakeError, .invalidEvidence)
            }
        }
    }

    func testRoundtripAndErrorMappingsWithoutPii() async throws {
        func makeResponse(status: Int, body: String) -> (Data, HTTPURLResponse) {
            (
                Data(body.utf8),
                HTTPURLResponse(url: URL(string: "\(origin)/identity/passport/intake")!, statusCode: status, httpVersion: nil, headerFields: nil)!
            )
        }

        let dg1Client = MikakiIntakeClient(origin: origin, enforceSsrf: false) { _ in
            makeResponse(
                status: 200,
                body: "{\"transaction_id\":\"\(self.txId)\",\"mode\":\"link_only\",\"approval_url\":\"\(self.origin)/identity/passport/approve?tx=\(self.txId)\",\"expires_in\":600,\"checked_data_groups\":[1]}"
            )
        }
        let r1 = try await dg1Client.submitPassportLinkOnly(requestJSON: requestJSON(includeDg11: false))
        XCTAssertEqual(r1.checkedDataGroups, [1])
        XCTAssertEqual(r1.approvalURL.absoluteString, "\(origin)/identity/passport/approve?tx=\(txId)")

        let dg11Client = MikakiIntakeClient(origin: origin, enforceSsrf: false) { _ in
            makeResponse(
                status: 200,
                body: "{\"transaction_id\":\"\(self.txId)\",\"mode\":\"link_only\",\"approval_url\":\"\(self.origin)/identity/passport/approve?tx=\(self.txId)\",\"expires_in\":600,\"checked_data_groups\":[1,11]}"
            )
        }
        let r2 = try await dg11Client.submitPassportLinkOnly(requestJSON: requestJSON(includeDg11: true))
        XCTAssertEqual(r2.checkedDataGroups, [1, 11])

        // Reject foreign approval_url and unexpected [1, 11] for DG1-only input.
        let evilClient = MikakiIntakeClient(origin: origin, enforceSsrf: false) { _ in
            makeResponse(
                status: 200,
                body: "{\"transaction_id\":\"\(self.txId)\",\"mode\":\"link_only\",\"approval_url\":\"https://evil.example/identity/passport/approve?tx=\(self.txId)\",\"expires_in\":600,\"checked_data_groups\":[1]}"
            )
        }
        do {
            _ = try await evilClient.submitPassportLinkOnly(requestJSON: requestJSON(includeDg11: false))
            XCTFail("expected invalidResponse")
        } catch let err as MikakiIntakeError {
            XCTAssertEqual(err, .invalidResponse)
        }

        let mappings: [(Int, MikakiIntakeError)] = [
            (400, .invalidEvidence),
            (404, .featureUnavailable),
            (422, .verificationFailed),
            (429, .rateLimited),
            (503, .serviceUnavailable),
        ]
        for (status, expected) in mappings {
            let errClient = MikakiIntakeClient(origin: origin, enforceSsrf: false) { _ in
                makeResponse(status: status, body: "{\"error\":\"secret-pii-marker\"}")
            }
            do {
                _ = try await errClient.submitPassportLinkOnly(requestJSON: requestJSON(includeDg11: false))
                XCTFail("expected error for \(status)")
            } catch let err as MikakiIntakeError {
                XCTAssertEqual(err, expected)
                XCTAssertFalse("\(err)".contains("secret-pii-marker"))
            }
        }
    }

    func testUniFfiReadPassportForMikakiLinkOnlyPropagatesError() {
        let card = ScriptedPassportCard()
        XCTAssertThrowsError(
            try readPassportForMikakiLinkOnly(
                mrzLine2: "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
                card: card,
                maxTransceiveLength: 261
            )
        ) { err in
            XCTAssertEqual((err as? PhysicalCardReadError)?.reason, .passportAccessFailed)
        }
        XCTAssertEqual(card.commands.count, 2)
    }

    func testEnforcesExternalIssuerSeparationAndExactCompletionCue() {
        XCTAssertEqual(
            try MikakiIntakeContract.validateExternalIssuerOrigin(MikakiIntakeContract.defaultIssuerOrigin),
            "https://auth.mikaki.org"
        )
        XCTAssertThrowsError(try MikakiIntakeContract.validateExternalIssuerOrigin("https://send.sorane.dev")) { err in
            XCTAssertEqual(err as? MikakiIntakeError, .invalidIssuerOrigin)
        }
        XCTAssertTrue(MikakiIntakeContract.isLinkCompletionURL("https://send.sorane.dev/identity/complete"))
        for bad in [
            "https://send.sorane.dev/identity/complete/",
            "https://send.sorane.dev/identity/complete?tx=1",
            "https://send.sorane.dev/identity/complete#frag",
            "http://send.sorane.dev/identity/complete",
            "https://SEND.SORANE.DEV/identity/complete",
            "https://auth.mikaki.org/identity/complete",
        ] {
            XCTAssertFalse(MikakiIntakeContract.isLinkCompletionURL(bad), "expected false for \(bad)")
        }
    }
}
