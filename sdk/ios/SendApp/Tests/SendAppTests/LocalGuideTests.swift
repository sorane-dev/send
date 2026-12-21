// SPDX-License-Identifier: MIT OR Apache-2.0
import SendKit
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

    func testSessionSearchesInstalledKnowledgePackAndRespectsScope() {
        let records = [
            KnowledgePackRecord(
                id: "A-b-26",
                kind: "faq",
                topic: "子育て",
                question: "他の市区町村へ転居した場合、児童手当の手続きはどうなりますか。",
                answer: "転入先の市区町村で申請手続を行ってください。",
                pageUrl: "https://faq.sorane.dev/a-b-26.html"
            ),
        ]
        let index = KnowledgePackIndex(
            packId: "govbot-ja",
            docCount: 1,
            aliases: ["引っ越し": "転居"],
            postings: ["児童": [0, 7500], "手当": [0, 7500], "転居": [0, 7500]]
        )
        let manifest = KnowledgePackManifest(
            packId: "govbot-ja",
            title: "くらしの行政FAQ（総務省 Govbot）",
            version: "2026-12-18-0123456789abcdef",
            generatedAt: "2026-12-19T21:45:02.016Z",
            checkedAt: "2026-12-19T21:45:02.016Z",
            source: KnowledgePackSource(
                id: "govbot",
                title: "総務省 Govbot FAQ",
                publisher: "総務省",
                role: "distribution",
                url: "https://www.soumu.go.jp/main_sosiki/hyouka/soudan_n/kyotsucb_top.html#faq",
                licenseUrl: "https://www.soumu.go.jp/menu_kyotsuu/policy/tyosaku.html",
                workbookUrl: "https://www.soumu.go.jp/main_content/001107411.xlsx",
                workbookDate: "2026-12-18",
                workbookSha256: String(repeating: "0", count: 64)
            ),
            counts: KnowledgePackCounts(total: 1, faq: 1, contact: 0, topics: 1),
            files: KnowledgePackFiles(
                records: KnowledgePackFileRef(path: "records.json", bytes: 10, sha256: String(repeating: "0", count: 64)),
                index: KnowledgePackFileRef(path: "index.json", bytes: 10, sha256: String(repeating: "0", count: 64))
            )
        )
        let prepared = prepareKnowledgePack(LoadedKnowledgePack(
            packId: "govbot-ja",
            manifestUrl: defaultGovbotPackManifestURL,
            manifest: manifest,
            records: records,
            index: index
        ))

        var session = LocalGuideSession()
        session.setPack(prepared)
        session.submit("児童手当 引っ越し")
        XCTAssertEqual(session.turns.last?.packHits.first?.record.id, "A-b-26")

        let turn = session.turns.last!
        XCTAssertTrue(try XCTUnwrap(turn.summaryPrompt()).contains("[1]"))
        session.updateSummary(id: turn.id, text: "転入先", pending: true)
        XCTAssertEqual(session.turns.last?.summary, "転入先")
        session.selectScope(.sendGuide)
        session.submit("児童手当 引っ越し")
        XCTAssertEqual(session.turns.last?.packHits.count, 0)

        session.updateSummary(id: turn.id, text: "late", pending: false)
        XCTAssertNil(session.turns.first?.summary)
        XCTAssertNil(session.turns.last?.summary)
        XCTAssertNil(try session.turns.last?.summaryPrompt())
        session.selectScope(.knowledgePack)
        session.submit("パスキー")
        XCTAssertEqual(session.turns.last?.articles.count, 0)
    }
}
