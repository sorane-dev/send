// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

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
}
