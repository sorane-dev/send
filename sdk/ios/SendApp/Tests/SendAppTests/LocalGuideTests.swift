// SPDX-License-Identifier: MIT OR Apache-2.0
import XCTest
@testable import SendApp

final class LocalGuideTests: XCTestCase {
    func testRanksJapaneseAndEnglishQueries() {
        XCTAssertEqual(LocalGuide.search("パスポートはどう読み取れますか？").first?.title, "カードを読み取る")
        XCTAssertEqual(LocalGuide.search("保存したカードをパスキーで開きたい").first?.title, "保存したカードを開く")
        XCTAssertEqual(LocalGuide.search("How do I present a CREDENTIAL?").first?.title, "証明書を提示する")
        XCTAssertEqual(LocalGuide.search("Ｓ３ バケットを登録").first?.title, "添付用の S3 ストレージを設定する")
        XCTAssertEqual(LocalGuide.search("ＮＦＣでカードを読み取り、パスキーで保存").count, 2)
    }

    func testUnmatchedQuestionsHaveNoAnswer() {
        for question in ["", "　 ", "?", "weather forecast", "chatty", "profile"] {
            XCTAssertTrue(LocalGuide.search(question).isEmpty, question)
        }
    }

    func testSessionKeepsRecentTurnsAndClearsTheInput() {
        var session = LocalGuideSession()
        session.updateQuestion("　")
        session.submit()
        XCTAssertTrue(session.turns.isEmpty)

        session.updateQuestion("  添付ファイルを送りたい  ")
        session.submit()
        XCTAssertEqual(session.question, "")
        XCTAssertEqual(session.turns.first?.question, "添付ファイルを送りたい")
        XCTAssertEqual(session.turns.first?.articles.first?.title, "ファイルを送る・保存する")

        for index in 0..<31 {
            session.submit("トーク \(index)")
        }
        XCTAssertEqual(session.turns.count, 30)
        XCTAssertEqual(session.turns.first?.question, "トーク 1")
        XCTAssertEqual(session.turns.last?.question, "トーク 30")
    }

    func testTypedAndDirectlySubmittedQuestionsHaveTheSameLimit() {
        var session = LocalGuideSession()
        let longQuestion = String(repeating: "a", count: 700)
        session.updateQuestion(longQuestion)
        XCTAssertEqual(session.question.count, LocalGuide.maxQuestionLength)
        session.submit(longQuestion)
        XCTAssertEqual(session.turns.first?.question.count, LocalGuide.maxQuestionLength)
        XCTAssertEqual(session.turns.first?.articles.count, 0)
    }
}
