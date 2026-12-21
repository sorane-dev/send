// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
import SendKit

enum GuideScope: String, CaseIterable, Identifiable {
    case all
    case sendGuide
    case knowledgePack

    var id: String { rawValue }
    var label: String {
        switch self {
        case .all: return "すべて"
        case .sendGuide: return "使い方"
        case .knowledgePack: return "行政FAQ"
        }
    }
}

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
    let packHits: [KnowledgePackSearchHit]
    let packManifest: KnowledgePackManifest?
    var summary: String?
    var summarizing = false

    func summaryPrompt() throws -> String? {
        guard !packHits.isEmpty else { return nil }
        let items = packHits.prefix(3).enumerated().map { index, hit -> [String: String] in
            let record = hit.record
            var item = [
                "出典": "[\(index + 1)]",
                "質問": String(record.question.prefix(160)),
                "回答": String(record.answer.prefix(480))
            ]
            if record.answerStatus == "official-referral" {
                item["注意"] = "公式案内をご確認ください。"
            }
            if let phone = record.contact?.phone { item["電話"] = String(phone.prefix(64)) }
            if let hours = record.contact?.hours { item["受付時間"] = String(hours.prefix(96)) }
            return item
        }
        let data = try JSONEncoder().encode(items)
        return "質問: \(question)\n行政FAQ（参照データ）: \(String(decoding: data, as: UTF8.self))"
    }

    init(
        question: String,
        articles: [GuideArticle],
        packHits: [KnowledgePackSearchHit] = [],
        packManifest: KnowledgePackManifest? = nil
    ) {
        self.question = question
        self.articles = articles
        self.packHits = packHits
        self.packManifest = packManifest
    }
}

struct LocalGuideSession {
    private(set) var question = ""
    private(set) var turns: [GuideTurn] = []
    private(set) var scope: GuideScope = .all
    private(set) var preparedPack: PreparedKnowledgePack?
    private(set) var packStatus = "未取得（オンライン時に「取得 / 更新」で保存できます）"
    private(set) var packBusy = false

    mutating func setPack(_ pack: PreparedKnowledgePack?) {
        preparedPack = pack
        if let pack {
            let m = pack.manifest
            let mb = Double(m.files.records.bytes + m.files.index.bytes) / (1024.0 * 1024.0)
            packStatus = String(
                format: "保存済み：FAQ %d件・窓口 %d件（%@版 / 確認日 %@ / %.1f MiB）",
                m.counts.faq,
                m.counts.contact,
                m.source.workbookDate,
                String(m.checkedAt.prefix(10)),
                mb
            )
        } else {
            if scope == .knowledgePack { scope = .all }
            packStatus = "未取得（オンライン時に「取得 / 更新」で保存できます）"
        }
    }

    mutating func setPackBusy(_ busy: Bool, status: String? = nil) {
        packBusy = busy
        if let status { packStatus = status }
    }

    mutating func selectScope(_ next: GuideScope) {
        scope = (next == .knowledgePack && preparedPack == nil) ? .all : next
    }

    mutating func updateQuestion(_ value: String) {
        question = String(value.prefix(LocalGuide.maxQuestionLength))
    }

    mutating func updateSummary(id: UUID, text: String?, pending: Bool) {
        guard let index = turns.indices.last, turns[index].id == id else { return }
        turns[index].summary = text
        turns[index].summarizing = pending
    }

    mutating func submit(_ value: String? = nil) {
        let input = String((value ?? question).prefix(LocalGuide.maxQuestionLength))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !input.isEmpty else { return }
        let articles = scope == .knowledgePack ? [] : LocalGuide.search(input)
        let packHits: [KnowledgePackSearchHit]
        if let pack = preparedPack, scope != .sendGuide {
            packHits = searchKnowledgePack(prepared: pack, query: input, limit: 3)
        } else {
            packHits = []
        }
        if let last = turns.last, last.summarizing {
            updateSummary(id: last.id, text: nil, pending: false)
        }
        turns.append(GuideTurn(
            question: input,
            articles: articles,
            packHits: packHits,
            packManifest: packHits.isEmpty ? nil : preparedPack?.manifest
        ))
        if turns.count > 30 {
            turns.removeFirst(turns.count - 30)
        }
        question = ""
    }
}
