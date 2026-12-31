// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
@testable import SendKit
import XCTest

final class ProcedurePortalTests: XCTestCase {
    private func b64u(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    func testParsesCanonicalGuideAndFormLinks() {
        let id = String(repeating: "A", count: 86)
        XCTAssertEqual(onlineProcedureId(url: "https://send.sorane.dev/app/form/#\(id)"), id)
        XCTAssertNil(onlineProcedureId(url: "http://send.sorane.dev/app/form/#\(id)"))
        XCTAssertNil(onlineProcedureId(url: "https://evil.example/app/form/#\(id)"))
        XCTAssertNil(onlineProcedureId(url: "https://send.sorane.dev/app/form/?x=1#\(id)"))

        XCTAssertEqual(
            procedurePortalLink(url: "https://send.sorane.dev/app/guide/#\(id)"),
            .onlinePortal(id: id)
        )
        let owner = String(repeating: "a", count: 64)
        XCTAssertEqual(
            procedurePortalLink(url: "https://send.sorane.dev/app/guide/#site=example.lg.jp%2Fportal&owner=\(owner)"),
            .sitePointer(siteOrigin: "https://example.lg.jp/portal", ownerKeyHash: owner)
        )
        XCTAssertNil(procedurePortalLink(url: "https://send.sorane.dev/app/guide/#site=127.0.0.1&owner=\(owner)"))
        XCTAssertNil(procedurePortalLink(url: "https://send.sorane.dev/app/guide/#site=example.lg.jp&owner=bad"))
        XCTAssertNil(procedurePortalLink(url: "https://send.sorane.dev/app/guide/#site=example.lg.jp/..&owner=\(owner)"))
    }

    func testClosedWorldConciergeAndDepartmentDelegation() throws {
        let org = try SendIdentity.generate()
        let dept = try SendIdentity.generate()
        let otherDept = try SendIdentity.generate()
        let now: Int64 = 1_780_000_000

        let dummyFormToken = "sorane-spot:test"
        let deptOwnerBytes = stride(from: 0, to: dept.keyHash.count, by: 2).compactMap { idx -> UInt8? in
            let s = dept.keyHash.index(dept.keyHash.startIndex, offsetBy: idx)
            let e = dept.keyHash.index(s, offsetBy: 2)
            return UInt8(dept.keyHash[s..<e], radix: 16)
        }
        let deptFormId = b64u(Data(deptOwnerBytes) + Data(repeating: 0x11, count: 32))

        let otherOwnerBytes = stride(from: 0, to: otherDept.keyHash.count, by: 2).compactMap { idx -> UInt8? in
            let s = otherDept.keyHash.index(otherDept.keyHash.startIndex, offsetBy: idx)
            let e = otherDept.keyHash.index(s, offsetBy: 2)
            return UInt8(otherDept.keyHash[s..<e], radix: 16)
        }
        let otherFormId = b64u(Data(otherOwnerBytes) + Data(repeating: 0x22, count: 32))
        _ = dummyFormToken

        let portalJson = """
        {
          "schema": "sorane.procedure.portal.v1",
          "portal_id": "city-portal",
          "version": "1.0.0",
          "title": "そらね市 総合窓口",
          "organizer_did": "\(org.did)",
          "organizer_name": "そらね市",
          "welcome_message": "ご相談ください。",
          "quick_prompts": ["児童手当"],
          "faqs": [{
            "id": "faq-child",
            "question": "児童手当の申請窓口はどこですか",
            "answer": "児童・福祉課（委任窓口）です。",
            "keywords": ["児童手当"],
            "related_procedure_ids": ["child-proc"]
          }],
          "triage_questions": [{
            "id": "has_child",
            "prompt": "対象児童がいますか？",
            "type": "boolean"
          }],
          "delegated_departments": [{
            "department_id": "welfare-dept",
            "department_name": "児童・福祉課",
            "department_did": "\(dept.did)",
            "allowed_procedure_ids": ["child-proc"],
            "expires_at": \(now + 1800)
          }],
          "procedures": [{
            "procedure_id": "child-proc",
            "title": "児童手当 認定請求",
            "summary": "児童・福祉課への給付申請",
            "department_id": "welfare-dept",
            "triggers": ["児童手当"],
            "eligibility": { "question": "has_child", "equals": true },
            "match_reason": "児童手当の対象",
            "form_ref": { "kind": "online_form_id", "value": "\(deptFormId)" }
          }],
          "fallback_guidance": { "out_of_scope_message": "対象外のご相談です。" },
          "issued_at": \(now - 60),
          "expires_at": \(now + 3600)
        }
        """

        let portal = try OpenProcedurePortal.fromVerifiedJson(portalJson, expectedOrganizerDid: org.did, nowSec: now)

        let needsInput = portal.runConciergeTurn(query: "児童手当を申請したい")
        XCTAssertFalse(needsInput.outOfScope)
        XCTAssertEqual(needsInput.nextQuestions.map(\.id), ["has_child"])
        XCTAssertEqual(needsInput.recommendations.first?.status, .needsInput)

        let matched = portal.runConciergeTurn(query: "児童手当", triageAnswers: ["has_child": .bool(true)])
        XCTAssertEqual(matched.recommendations.first?.status, .matched)

        let oos = portal.runConciergeTurn(query: "パスポート更新の手数料")
        XCTAssertTrue(oos.outOfScope)
        XCTAssertTrue(oos.recommendations.isEmpty)
        XCTAssertNotNil(oos.fallbackGuidance)

        let target = try portal.expectedSignerForProcedure(procedureId: "child-proc", nowSec: now)
        XCTAssertTrue(target.delegated)
        XCTAssertEqual(target.signerDid, dept.did)
        XCTAssertEqual(target.departmentName, "児童・福祉課")

        // Expired department delegation rejected fail-closed
        XCTAssertThrowsError(try portal.expectedSignerForProcedure(procedureId: "child-proc", nowSec: now + 2000))

        // Cross-department form substitution rejected fail-closed
        let badJson = portalJson.replacingOccurrences(of: deptFormId, with: otherFormId)
        XCTAssertThrowsError(try OpenProcedurePortal.fromVerifiedJson(badJson, expectedOrganizerDid: org.did, nowSec: now))

        // Unknown department rejected fail-closed
        let unknownDepJson = portalJson.replacingOccurrences(of: "\"department_id\": \"welfare-dept\",\n    \"triggers\"", with: "\"department_id\": \"ghost\",\n    \"triggers\"")
        if unknownDepJson != portalJson {
            XCTAssertThrowsError(try OpenProcedurePortal.fromVerifiedJson(unknownDepJson, expectedOrganizerDid: org.did, nowSec: now))
        }
    }

    func testWalletClaimAutofillExcludesMyNumber() {
        let profile = SavedCardProfile(
            kind: .myNumberCard,
            name: "山田 太郎",
            dateOfBirth: "1990-01-01",
            address: "東京都千代田区1-1",
            sex: "男性",
            individualNumber: "123456789012"
        )
        XCTAssertEqual(WalletClaimAutofill.extractSafeClaim("full_name", from: profile), "山田 太郎")
        XCTAssertEqual(WalletClaimAutofill.extractSafeClaim("date_of_birth", from: profile), "1990-01-01")
        XCTAssertEqual(WalletClaimAutofill.extractSafeClaim("resident_address", from: profile), "東京都千代田区1-1")
        XCTAssertEqual(WalletClaimAutofill.extractSafeClaim("sex", from: profile), "男性")
        XCTAssertNil(WalletClaimAutofill.extractSafeClaim("individual_number", from: profile))
        XCTAssertNil(WalletClaimAutofill.extractSafeClaim("my_number", from: profile))
        XCTAssertNil(WalletClaimAutofill.extractSafeClaim("personal_number", from: profile))
        XCTAssertFalse(WalletClaimAutofill.isSafeClaim("individual_number"))
    }

    func testDeterministicCborCanonicalVectorAndRejectsFloats() throws {
        let a = try DeterministicCbor.encodeJson(#"{"b":1,"a":2}"#)
        let b = try DeterministicCbor.encodeJson(#"{"a":2,"b":1}"#)
        XCTAssertEqual(a, b)
        XCTAssertEqual(a, Data([0xa2, 0x61, 0x61, 0x02, 0x61, 0x62, 0x01]))
        let decoded = try DeterministicCbor.decodeToJson(a)
        XCTAssertTrue(decoded.contains("\"a\":2") && decoded.contains("\"b\":1"))
        XCTAssertThrowsError(try DeterministicCbor.encodeJson(#"{"x":1.5}"#))
        XCTAssertThrowsError(try DeterministicCbor.decodeToJson(Data([0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02])))
    }

    func testApplicationPayloadPinRoundTripAndSealWithForm() throws {
        let now: UInt64 = 1_780_000_000
        let org = try SendIdentity.generate()
        let relaysJson = #"[{"priority":1,"url":"https://send.sorane.dev/api/delivery/v1","provider":"cloudflare"}]"#
        let manifestJson = try buildAndSignManifest(
            identityJson: org.identityJson,
            seq: 1,
            relaysJson: relaysJson,
            nowSec: now,
            ttlSec: 3600
        )
        let formJson = """
        {"id":"spot-ios-1","rosterId":"roster_ios_01","receiverDid":"\(org.did)","procedure":{"id":"ios-sample-v1","version":"1.0.0"},"fields":[{"id":"full_name","type":"text","required":true,"sensitivity":"general"},{"id":"birth_date","type":"date","required":true,"sensitivity":"general"},{"id":"child_count","type":"number","required":true,"sensitivity":"general"},{"id":"has_consent","type":"boolean","required":true,"sensitivity":"general"},{"id":"my_number_secret","type":"text","required":false,"sensitivity":"restricted"}]}
        """
        let answersJson = """
        {"full_name":"Sorane Taro","birth_date":"1990-04-01","child_count":2,"has_consent":true,"individual_number":"123456789012","my_number_secret":"must-not-appear"}
        """

        let pinJson = try DeterministicCbor.buildApplicationPayloadPin(
            formJson: formJson,
            answersJson: answersJson,
            entryId: "ent_ios_1",
            nowSec: now
        )
        let verifiedJson = try DeterministicCbor.verifyApplicationPayloadPin(formJson: formJson, pinJson: pinJson)
        XCTAssertTrue(verifiedJson.contains(#""procedure_id":"ios-sample-v1""#))
        XCTAssertTrue(verifiedJson.contains(#""field_count":4"#))
        XCTAssertFalse(verifiedJson.contains("individual_number"))
        XCTAssertFalse(verifiedJson.contains("my_number_secret"))

        XCTAssertThrowsError(try DeterministicCbor.verifyApplicationPayloadPin(formJson: formJson, pinJson: #"{"schema":"bad"}"#))
        XCTAssertThrowsError(try DeterministicCbor.buildApplicationPayloadPin(
            formJson: formJson,
            answersJson: #"{"full_name":"Taro","birth_date":"1990-04-01","child_count":1.5,"has_consent":true}"#,
            entryId: "ent_float",
            nowSec: now
        ))

        let sealed = try sealProcedureResponseWithForm(
            recipientManifestJson: manifestJson,
            formJson: formJson,
            formSha256: String(repeating: "a", count: 64),
            rosterId: "roster_ios_01",
            entryId: "ent_ios_1",
            answersJson: answersJson,
            nowSec: now + 5
        )
        let openedJson = try openProcedureResponseJson(
            coseBytes: sealed.coseBytes,
            recipientIdentityJson: org.identityJson,
            nowSec: now + 10
        )
        let openedData = try XCTUnwrap(openedJson.data(using: .utf8))
        let openedObj = try XCTUnwrap(JSONSerialization.jsonObject(with: openedData) as? [String: Any])
        let pinObj = try XCTUnwrap(openedObj["application_payload_cbor"])
        let pinData = try JSONSerialization.data(withJSONObject: pinObj)
        let embeddedPinJson = try XCTUnwrap(String(data: pinData, encoding: .utf8))
        let embeddedVerified = try DeterministicCbor.verifyApplicationPayloadPin(
            formJson: formJson,
            pinJson: embeddedPinJson
        )
        XCTAssertTrue(embeddedVerified.contains(#""procedure_id":"ios-sample-v1""#))
    }
}
