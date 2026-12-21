// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import dev.sorane.send.DEFAULT_GOVBOT_PACK_MANIFEST_URL
import dev.sorane.send.KnowledgePackCounts
import dev.sorane.send.KnowledgePackFileRef
import dev.sorane.send.KnowledgePackFiles
import dev.sorane.send.KnowledgePackIndex
import dev.sorane.send.KnowledgePackManifest
import dev.sorane.send.KnowledgePackRecord
import dev.sorane.send.KnowledgePackSource
import dev.sorane.send.LoadedKnowledgePack
import dev.sorane.send.prepareKnowledgePack
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalGuideTest {
    @Test
    fun ranksJapaneseAndEnglishQueries() {
        assertEquals("カードを読み取る", LocalGuide.search("パスポートはどう読み取れますか？").first().title)
        assertEquals("保存したカードを開く", LocalGuide.search("保存したカードをパスキーで開きたい").first().title)
        assertEquals("証明書を提示する", LocalGuide.search("How do I present a CREDENTIAL?").first().title)
        assertEquals("添付用の S3 ストレージを設定する", LocalGuide.search("Ｓ３ バケットを登録").first().title)
        assertEquals(2, LocalGuide.search("ＮＦＣでカードを読み取り、パスキーで保存").size)
    }

    @Test
    fun doesNotInventAnswersForUnmatchedOrEmptyQuestions() {
        for (question in listOf("", "　 ", "?", "weather forecast", "chatty", "profile")) {
            assertTrue(question, LocalGuide.search(question).isEmpty())
        }
    }

    @Test
    fun retainsRecentTurnsInMemoryAndClearsTheInput() {
        val model = LocalGuideViewModel()
        model.updateQuestion("　")
        model.submit()
        assertTrue(model.turns.isEmpty())

        model.updateQuestion("  添付ファイルを送りたい  ")
        model.submit()
        assertEquals("", model.question)
        assertEquals("添付ファイルを送りたい", model.turns.single().question)
        assertEquals("ファイルを送る・保存する", model.turns.single().articles.first().title)

        repeat(31) { model.submit("トーク $it") }
        assertEquals(30, model.turns.size)
        assertEquals("トーク 1", model.turns.first().question)
        assertEquals("トーク 30", model.turns.last().question)
    }

    @Test
    fun limitsTypedAndDirectlySubmittedQuestions() {
        val model = LocalGuideViewModel()
        val longQuestion = "a".repeat(700)
        model.updateQuestion(longQuestion)
        assertEquals(LocalGuide.maxQuestionLength, model.question.length)
        model.submit(longQuestion)
        assertEquals(LocalGuide.maxQuestionLength, model.turns.single().question.length)
        assertTrue(model.turns.single().articles.isEmpty())
    }

    @Test
    fun searchesInstalledKnowledgePackAndRespectsScope() {
        val records = listOf(
            KnowledgePackRecord(
                id = "A-b-26",
                kind = "faq",
                topic = "子育て",
                question = "他の市区町村へ転居した場合、児童手当の手続きはどうなりますか。",
                answer = "転入先の市区町村で申請手続を行ってください。",
                pageUrl = "https://faq.sorane.dev/a-b-26.html",
            ),
        )
        val index = KnowledgePackIndex(
            schemaVersion = 1,
            packId = "govbot-ja",
            algorithm = "bm25f-ja-v1",
            docCount = 1,
            aliases = mapOf("引っ越し" to "転居"),
            postings = mapOf("児童" to listOf(0, 7500), "手当" to listOf(0, 7500), "転居" to listOf(0, 7500)),
        )
        val manifest = KnowledgePackManifest(
            schemaVersion = 1,
            packId = "govbot-ja",
            title = "くらしの行政FAQ（総務省 Govbot）",
            lang = "ja",
            version = "2026-12-18-0123456789abcdef",
            generatedAt = "2026-12-19T21:45:02.016Z",
            checkedAt = "2026-12-19T21:45:02.016Z",
            source = KnowledgePackSource(
                id = "govbot",
                title = "総務省 Govbot FAQ",
                publisher = "総務省",
                role = "distribution",
                url = "https://www.soumu.go.jp/main_sosiki/hyouka/soudan_n/kyotsucb_top.html#faq",
                licenseUrl = "https://www.soumu.go.jp/menu_kyotsuu/policy/tyosaku.html",
                workbookUrl = "https://www.soumu.go.jp/main_content/001107411.xlsx",
                workbookDate = "2026-12-18",
                workbookSha256 = "0".repeat(64),
            ),
            counts = KnowledgePackCounts(total = 1, faq = 1, contact = 0, topics = 1),
            files = KnowledgePackFiles(
                records = KnowledgePackFileRef("records.json", 10L, "0".repeat(64)),
                index = KnowledgePackFileRef("index.json", 10L, "0".repeat(64)),
            ),
        )
        val prepared = prepareKnowledgePack(LoadedKnowledgePack("govbot-ja", DEFAULT_GOVBOT_PACK_MANIFEST_URL, manifest, records, index))

        val model = LocalGuideViewModel()
        model.installPack(prepared)
        model.submit("児童手当 引っ越し", markAiPending = true)
        val id = model.turns.last().id
        model.updateAiSummary(id, "転入先", pending = true)
        assertTrue(model.turns.last().aiSummaryPending)
        assertEquals("転入先", model.turns.last().aiSummary)
        model.updateAiSummary(id, null)
        assertTrue(!model.turns.last().aiSummaryPending)
        assertEquals(null, model.turns.last().aiSummary)
        assertEquals("A-b-26", model.turns.last().packHits.first().record.id)

        model.selectScope(GuideScope.SEND_GUIDE)
        model.submit("児童手当 引っ越し")
        assertTrue(model.turns.last().packHits.isEmpty())

        model.selectScope(GuideScope.KNOWLEDGE_PACK)
        model.submit("パスキー")
        assertTrue(model.turns.last().articles.isEmpty())
    }
}
