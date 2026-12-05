// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import java.text.Normalizer
import java.util.Locale

internal data class GuideArticle(
    val title: String,
    val keywords: List<String>,
    val answer: String,
)

internal object LocalGuide {
    const val maxQuestionLength = 512

    val starterQuestions = listOf("トークを始めるには？", "カードを読み取るには？", "証明書を提示するには？")

    private val asciiWord = Regex("[a-z0-9]+")

    private val articles = listOf(
        GuideArticle(
            "トークを始める",
            listOf("新規トーク", "トーク", "スレッド", "招待", "相手", "招待リンク", "invite", "chat", "contact", "thread"),
            "「トーク」→「新規トーク」で、相手から受け取った招待リンク、DID、または公開エイリアスを入力してください。",
        ),
        GuideArticle(
            "ファイルを送る・保存する",
            listOf("ファイル", "添付", "文書", "ダウンロード", "attachment", "file", "download"),
            "相手のトークを開き、添付ボタンからファイルを選びます。受信したファイルはトーク内の添付から保存できます。",
        ),
        GuideArticle(
            "カードを読み取る",
            listOf("読み取", "スキャン", "nfc", "マイナンバー", "免許証", "パスポート", "旅券", "カード", "passport", "scan"),
            "「ウォレット」→「追加」で書類の種類を選び、画面に沿って必要なアクセス情報を入力します。読み取りを開始したら、書類を端末の NFC アンテナに当ててください。",
        ),
        GuideArticle(
            "保存したカードを開く",
            listOf("パスキー", "暗号化保存", "保存したカード", "ロック解除", "顔写真", "ウォレット", "passkey", "unlock", "wallet"),
            "ウォレットのカードをタップし、パスキーで認証すると保存した券面を表示できます。新しく読み取った券面を残す場合は、読み取り結果の保存操作を使ってください。",
        ),
        GuideArticle(
            "証明書を提示する",
            listOf("提示", "選択的開示", "証明書", "資格情報", "oid4vp", "credential", "disclosure", "present"),
            "相手のトーク内にある証明書提示リクエストを開きます。利用できる提示方法を選び、相手と開示項目を確認してから送信してください。",
        ),
        GuideArticle(
            "受信箱を更新する",
            listOf("受信箱", "同期", "届かない", "更新", "inbox", "sync", "refresh"),
            "トーク一覧の更新ボタンを押して受信箱を確認できます。届かない場合は、ネットワークと設定のリレー URL を確認してください。",
        ),
        GuideArticle(
            "添付用の S3 ストレージを設定する",
            listOf("ストレージ", "バケット", "s3", "storage", "bucket"),
            "「設定」から S3 ストレージを開き、利用するバケットを登録できます。登録後は添付ファイルの送信時に保存先を選べます。",
        ),
    )

    fun search(question: String): List<GuideArticle> {
        val query = normalize(question)
        if (query.isBlank()) return emptyList()
        val words = asciiWord.findAll(query).map { it.value }.toSet()
        return articles
            .map { article ->
                val score = article.keywords.sumOf { keyword ->
                    val matches = if (keyword.first() in 'a'..'z') keyword in words else keyword in query
                    if (matches) keyword.length else 0
                }
                article to score
            }
            .filter { (_, score) -> score > 0 }
            .sortedByDescending { (_, score) -> score }
            .take(2)
            .map { (article, _) -> article }
    }

    private fun normalize(text: String): String =
        Normalizer.normalize(text, Normalizer.Form.NFKC).lowercase(Locale.ROOT)
}
