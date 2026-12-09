// SPDX-License-Identifier: MIT OR Apache-2.0
import XCTest
@testable import SendApp

final class MyNumberDisclosureTests: XCTestCase {
    func testAllowsOnlySupportedClaimsFromMyNumberNamespace() {
        let request = CredentialPayloadCodec.parseOid4vpRequest("""
        {"credentials":[{"meta":{"doctype_value":"jp.go.digital.mynumber.1"},"claims":[
          {"path":["jp.go.digital.mynumber.1","name"]},
          {"path":["jp.go.digital.mynumber.1","family_name"]},
          {"path":["other","address"]},
          {"path":["jp.go.digital.mynumber.1","portrait"]}
        ]}]}
        """)
        XCTAssertEqual(CredentialPayloadCodec.myNumberDisclosureKeys(request), ["name"])
    }

    func testRecognizesNumberRequestedInAnotherCredential() {
        let request = CredentialPayloadCodec.parseOid4vpRequest("""
        {"credentials":[{"meta":{"doctype_value":"jp.go.digital.mynumber.1"},"claims":[
          {"path":["jp.go.digital.mynumber.1","name"]}
        ]},{"claims":[{"path":["other","kojinBango"]}]}]}
        """)
        XCTAssertTrue(request.requestsIndividualNumber)
        XCTAssertTrue(CredentialPayloadCodec.myNumberDisclosureKeys(request).isEmpty)
    }
}
