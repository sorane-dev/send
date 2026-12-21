# アプリ内ガイドと AI アシスタントの設計

[English](ai-assistant-and-byoai.md) · **日本語**

soraneSend は同梱ガイドを使い、暗号化配信、ウォレット、代理委任の操作を案内する。公開アプリの評価には合成データとテスト鍵を使う。

## プラットフォーム別の対応

| クライアント | アプリ内ガイド | オプションの推論 |
| --- | --- | --- |
| [Web アプリ](../../site/app/app.js) | AI 画面から同梱ガイドと任意のオフライン行政 FAQ パック（`govbot-ja`）を検索できる。自動設定では、ブラウザーの `LanguageModel` API が利用可能なら端末内モデルを選び、それ以外の場合はローカル検索を使う。モデルの初回利用時はダウンロードが必要な場合がある。 | GitHub App と OAuth 交換先を設定し、GitHub Models を明示的に選択して利用する。 |
| [Android](../../sdk/android/app/src/main/kotlin/dev/sorane/send/app/LocalGuideTab.kt) | AI タブが同梱の記事と任意のオフライン行政 FAQ パック（`send-core` の [`KnowledgePack.kt`](../../sdk/android/send-core/src/main/kotlin/dev/sorane/send/KnowledgePack.kt)）を検索し、出典・窓口カード付きで表示する。 | ML Kit GenAI Prompt（AICore 対応端末）が利用可能な場合、パック検索結果から参考要約をストリーミング表示する。 |
| [iOS](../../sdk/ios/SendApp/Sources/SendApp/LocalGuideTab.swift) | AI タブが同梱の記事と任意のオフライン行政 FAQ パック（`SendKit` の [`KnowledgePack.swift`](../../sdk/ios/SendKit/Sources/SendKit/KnowledgePack.swift)）を検索し、出典・窓口カード付きで表示する。 | iOS 26 以降で Apple Foundation Models が利用できる場合、行政 FAQ の参考要約を順次表示する。 |

Web 版の [`AiProvider`](../../protocol/ai-assistant.ts) は、同梱ガイドの検索、ブラウザーの端末内モデル、GitHub Models に対応する。OpenAI 互換のカスタム接続先は設計上の拡張候補とする。

## Web 版のコンテキストと同意

| コンテキスト | 含まれる情報 | GitHub Models に送信する条件 |
| --- | --- | --- |
| ガイド | 入力した質問、関連する同梱ガイドの抜粋、現在の画面モード | GitHub Models を選択して質問を送信するとき |
| チャット | チャットの添付を選択した場合、現在の会話の最新テキストメッセージと送信者ラベル | その質問について外部送信を確認したとき |
| ウォレットのメタデータ | メタデータの添付を選択した場合、DID の先頭部分、パスキーによる保護の有無、委任先数、承認待ち件数 | その質問について外部送信を確認したとき |

アプリは決められた項目からコンテキストを組み立てる。ウォレット内の書類データ、顔写真、添付ファイルの内容、保管庫の鍵はこの経路の対象外とする。チャット本文は最大 1,200 文字に制限し、外部入力として区切ってモデルに渡す。マスキングは特定の鍵情報を含む JSON フィールドに限られるため、質問や添付するメッセージには機密情報を含めない。

AI 画面には現在の推論先を表示する。クラウド推論には、チャットやウォレットの情報を添付せずに以前クラウドへ送ったやり取りから最大 6 件の履歴項目を含める。チャットやウォレットの情報を添付する場合は、送信ごとに同意を得る。モデルの回答はテキストとして表示する。メッセージ送信、証明書の提示、代理操作の承認は、それぞれ既存の操作画面で行う。代理権限の範囲と承認条件は [Profile E の設計](agent-delegation-and-mcp-ja.md) に規定する。

## GitHub 認証と公開別名

Web アプリは PKCE を用いて GitHub App OAuth を開始し、コールバックの `state` を照合する。[Worker の OAuth ハンドラー](../../worker/github-oauth.ts) は、配備時に設定した GitHub App のクライアント ID とシークレットを使ってコードを交換する。運用者は許可するコールバック URL を `GITHUB_APP_ALLOWED_REDIRECT_URIS` に完全一致で設定しなければならず、未設定または空の場合はコード交換を拒否する。ブラウザーは推論セッションをメモリに保持し、GitHub Models に直接リクエストする。リレーにはトークンの永続ストアを設けない。

公開別名 `github:<login>` を登録するには、ウォレットから別途操作する。GitHub アカウントを確認した上で、現在の署名付き Manifest に別名を紐づける。信頼モデルは [DID 名前解決の設計](did-name-resolution-ja.md) を参照。

## オフライン行政 FAQ ナレッジパック（Web / Android / iOS）

Web / Android / iOS 各クライアントは任意のオプトイン機能として、`faq.sorane.dev` が配信する Sorane Knowledge Pack v1（初期対象：`govbot-ja` — 総務省 Govbot 由来 FAQ 全分野および相談窓口）を端末内に保存してローカル検索・RAG に利用できる（実装：[`protocol/knowledge-pack.ts`](../../protocol/knowledge-pack.ts)、[`site/app/knowledge-pack-store.js`](../../site/app/knowledge-pack-store.js)、[`KnowledgePack.kt`](../../sdk/android/send-core/src/main/kotlin/dev/sorane/send/KnowledgePack.kt)、[`KnowledgePack.swift`](../../sdk/ios/SendKit/Sources/SendKit/KnowledgePack.swift)）。

* **通信境界と検証**: ネットワーク通信はユーザーが「取得 / 更新」を押したときのマニフェスト・パック取得のみ。`records` / `index` ファイルは manifest と同一オリジンの相対パス・サイズ上限（16 MiB）・SHA-256 を検証し、両方成功した場合のみ保存を切り替える（モバイルは読み込み時にも SHA-256 を再検証）。質問と検索は 100% 端末内で完結する。
* **Vault との分離**: Web はアカウント Vault（`sorane-send-vault`）とは別の IndexedDB（`sorane-send-knowledge-packs`）、Android は `filesDir/knowledge-packs/`、iOS は `Application Support/knowledge-packs/`（`isExcludedFromBackup = true`）に保存し、起動時には読み込まない。
* Web の Auto は準備済みのモデルを使う。初回ダウンロードが必要な場合は Browser Built-in AI を選択する。各端末でモデルが利用できない場合や要約に失敗した場合も、原文と出典から確認できる。生成に失敗した場合にクラウドへ自動転送することはない。
* iOS は最大 3 件の質問・回答・注意事項・連絡先を JSON にして端末内モデルに渡す。生成中に次の質問をすると未完の要約を破棄する。
* **Web のプロンプト隔離と出典表示**: パック由来の検索候補（最大 3 件・合計 2,400 文字目安）は `<untrusted_knowledge_pack>` ブロック内に `<` / `>` をエスケープした JSON として隔離し、信頼できない参照データとして扱う。回答の下部には `textContent` / DOM 生成のみで参照元カード（FAQ 原文展開・`official-referral` 注記・関連リンク・相談窓口の電話番号・配布元と確認日・利用条件）を表示する。
* **検索対象切替**: 既存の soraneSend 操作ガイド（`SEND_HELP_CORPUS`）と行政 FAQ パックは分離管理し、UI で `すべて` / `soraneSend の使い方` / `行政FAQ（Govbot）` を切り替えられる。公開データのためパック参照自体は `L0_help` 扱いとし、`L1` / `L2` コンテキスト添付時の外部クラウド同意要件は維持する。
