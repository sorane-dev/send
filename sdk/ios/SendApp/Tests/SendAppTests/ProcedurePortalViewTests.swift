// SPDX-License-Identifier: MIT OR Apache-2.0
@testable import SendApp
import SendKit
import XCTest

final class ProcedurePortalViewTests: XCTestCase {
    @MainActor
    func testRouteParsingAndSessionDelegatedLabelAndNoAutoCommit() {
        let id = String(repeating: "A", count: 86)
        XCTAssertEqual(
            ProcedureRoute.parse(url: "https://send.sorane.dev/app/guide/#\(id)"),
            .portal(.onlinePortal(id: id))
        )
        XCTAssertEqual(
            ProcedureRoute.parse(url: "https://send.sorane.dev/app/form/#\(id)"),
            .form(id: id)
        )
        XCTAssertNil(ProcedureRoute.parse(url: "https://evil.example/app/guide/#\(id)"))

        let session = ProcedurePortalSession()
        let delegatedTarget = PortalProcedureTarget(
            signerDid: "did:jwk:dept",
            departmentName: "児童・福祉課",
            departmentId: "welfare-dept",
            delegated: true,
            organizerCode: "ABCD1234-EFGH5678",
            expiresAt: 2_000_000_000
        )
        XCTAssertEqual(
            session.recipientLabel(for: delegatedTarget),
            "送信先: 児童・福祉課（確認コード ABCD1234-EFGH5678 / 担当課委任）"
        )

        let question = ProcedureQuestion(
            id: "full_name",
            label: "申請者氏名",
            type: "text",
            required: true,
            fromIdClaim: "full_name"
        )
        let profile = SavedCardProfile(
            kind: .myNumberCard,
            name: "山田 太郎",
            individualNumber: "123456789012"
        )
        // Inspecting Wallet candidates never mutates session.answers (zero auto-commit)
        let candidates = session.walletCandidates(for: question, profiles: [profile])
        XCTAssertEqual(candidates, ["山田 太郎"])
        XCTAssertNil(session.answers["full_name"])

        // Only explicit confirmation writes the value
        session.applyConfirmedWalletClaim(fieldId: "full_name", value: "山田 太郎")
        XCTAssertEqual(session.answers["full_name"], .string("山田 太郎"))

        // My Number question never produces Wallet autofill candidates
        let myNumberQuestion = ProcedureQuestion(
            id: "individual_number",
            label: "マイナンバー",
            type: "text",
            required: false,
            fromIdClaim: "individual_number"
        )
        XCTAssertTrue(session.walletCandidates(for: myNumberQuestion, profiles: [profile]).isEmpty)
    }

    func testMikakiBrowserApprovalURLAndCompletionCueValidation() {
        let txId = String(repeating: "A", count: 43)
        XCTAssertTrue(
            MikakiBrowserSession.validateApprovalURL(
                URL(string: "https://auth.mikaki.org/identity/passport/approve?tx=\(txId)")!
            )
        )
        for bad in [
            "http://auth.mikaki.org/identity/passport/approve?tx=\(txId)",
            "https://send.sorane.dev/identity/passport/approve?tx=\(txId)",
            "https://auth.mikaki.org:8443/identity/passport/approve?tx=\(txId)",
            "https://user@auth.mikaki.org/identity/passport/approve?tx=\(txId)",
            "https://auth.mikaki.org/identity/passport/approve?tx=\(txId)#frag",
            "https://auth.mikaki.org/identity/passport/approve?tx=\(txId)&extra=1",
            "https://auth.mikaki.org/identity/passport/approve?tx=short",
            "https://auth.mikaki.org/identity/approve?tx=\(txId)",
            "https://AUTH.MIKAKI.ORG/identity/passport/approve?tx=\(txId)",
        ] {
            XCTAssertFalse(
                MikakiBrowserSession.validateApprovalURL(URL(string: bad)!),
                "expected rejection for \(bad)"
            )
        }
        XCTAssertTrue(MikakiIntakeContract.isLinkCompletionURL("https://send.sorane.dev/identity/complete"))
        XCTAssertFalse(MikakiIntakeContract.isLinkCompletionURL("https://send.sorane.dev/identity/complete?tx=\(txId)"))
        XCTAssertThrowsError(try MikakiIntakeContract.validateExternalIssuerOrigin("https://send.sorane.dev"))
        let errMessage = MikakiBrowserSession.describeIntakeError(.verificationFailed)
        XCTAssertFalse(errMessage.isEmpty)
        XCTAssertFalse(errMessage.contains(txId))
    }
}
