// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

struct GuideArticle: Hashable {
    let title: String
    let keywords: [String]
    let answer: String
}

enum LocalGuide {
    static let maxQuestionLength = 512
    static let starterQuestions = ["トークを始めるには？", "カードを読み取るには？", "証明書を提示するには？"]

    private static let asciiWordCharacters = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789")
    private static let articles = [
        GuideArticle(
            title: "トークを始める",
            keywords: ["新規トーク", "トーク", "スレッド", "招待", "相手", "招待リンク", "invite", "chat", "contact", "thread"],
            answer: "「トーク」→「新規トーク」で、相手から受け取った招待リンク、DID、または公開エイリアスを入力してください。"
        ),
        GuideArticle(
            title: "ファイルを送る・保存する",
            keywords: ["ファイル", "添付", "文書", "ダウンロード", "attachment", "file", "download"],
            answer: "相手のトークを開き、添付ボタンからファイルを選びます。受信したファイルはトーク内の添付から保存できます。"
        ),
        GuideArticle(
            title: "カードを読み取る",
            keywords: ["読み取", "スキャン", "nfc", "マイナンバー", "免許証", "パスポート", "旅券", "カード", "passport", "scan"],
            answer: "「ウォレット」→「追加」で書類の種類を選び、画面に沿って必要なアクセス情報を入力します。読み取りを開始したら、書類を端末の NFC アンテナに当ててください。"
        ),
        GuideArticle(
            title: "保存したカードを開く",
            keywords: ["パスキー", "暗号化保存", "保存したカード", "ロック解除", "顔写真", "ウォレット", "passkey", "unlock", "wallet"],
            answer: "ウォレットのカードをタップし、パスキーで認証すると保存した券面を表示できます。新しく読み取った券面を残す場合は、読み取り結果の保存操作を使ってください。"
        ),
        GuideArticle(
            title: "証明書を提示する",
            keywords: ["提示", "選択的開示", "証明書", "資格情報", "oid4vp", "credential", "disclosure", "present"],
            answer: "相手のトーク内にある証明書提示リクエストを開きます。利用できる提示方法を選び、相手と開示項目を確認してから送信してください。"
        ),
        GuideArticle(
            title: "受信箱を更新する",
            keywords: ["受信箱", "同期", "届かない", "更新", "inbox", "sync", "refresh"],
            answer: "トーク一覧の更新ボタンを押して受信箱を確認できます。届かない場合は、ネットワークと設定のリレー URL を確認してください。"
        ),
        GuideArticle(
            title: "添付用の S3 ストレージを設定する",
            keywords: ["ストレージ", "バケット", "s3", "storage", "bucket"],
            answer: "「設定」から S3 ストレージを開き、利用するバケットを登録できます。登録後は添付ファイルの送信時に保存先を選べます。"
        ),
    ]

    static func search(_ question: String) -> [GuideArticle] {
        let query = question.precomposedStringWithCompatibilityMapping.lowercased()
        guard !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return [] }
        let words = Set(query.components(separatedBy: asciiWordCharacters.inverted))
        return articles.enumerated()
            .compactMap { index, article -> (index: Int, score: Int, article: GuideArticle)? in
                let score = article.keywords.reduce(0) { score, keyword in
                    let startsWithASCII = keyword.unicodeScalars.first.map(asciiWordCharacters.contains) ?? false
                    let matches = startsWithASCII ? words.contains(keyword) : query.contains(keyword)
                    return score + (matches ? keyword.count : 0)
                }
                return score > 0 ? (index, score, article) : nil
            }
            .sorted { lhs, rhs in
                lhs.score == rhs.score ? lhs.index < rhs.index : lhs.score > rhs.score
            }
            .prefix(2)
            .map(\.article)
    }
}

struct GuideTurn: Identifiable {
    let id = UUID()
    let question: String
    let articles: [GuideArticle]
}

struct LocalGuideSession {
    private(set) var question = ""
    private(set) var turns: [GuideTurn] = []

    mutating func updateQuestion(_ value: String) {
        question = String(value.prefix(LocalGuide.maxQuestionLength))
    }

    mutating func submit(_ value: String? = nil) {
        let input = String((value ?? question).prefix(LocalGuide.maxQuestionLength))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !input.isEmpty else { return }
        turns.append(GuideTurn(question: input, articles: LocalGuide.search(input)))
        if turns.count > 30 {
            turns.removeFirst(turns.count - 30)
        }
        question = ""
    }
}
