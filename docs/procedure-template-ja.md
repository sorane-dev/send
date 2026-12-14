# フォームテンプレートの作り方と書式

トークの「＋」から「イベント・受付を作る」を選ぶと、[勉強会の参加登録](templates/study-session.procedure.md)、[飲み会の参加登録](templates/social-gathering.procedure.md)、[避難所登録](templates/shelter-registration.procedure.md)を試せます。氏名のみで提出でき、備考と連絡先電話番号は任意です。電話番号は受付で確認でき、CSVでは省略します。

イベント名を入れて表示内容を確認し、「受付を開始」を押します。「共有」に回答URLと掲示用QRが表示されます。トーク一覧の「管理中のイベント・受付」からイベントを開くと回答を確認できます。同じテンプレートで次回を作ると、新しい回答リンクと回答一覧ができます。

[入構申請の試用サンプル](templates/site-entry.procedure.md) を使うと、ファイルの読み込みから soraneSend の対話入力、暗号化送信、台帳への回収まで試せます。合成データと試験用の鍵を使ってください。

[入社時届出サンプル](templates/employee-onboarding.procedure.md) は、氏名、入社予定日、連絡先、通勤費の申請予定、通勤経路、片道運賃、扶養手続きの案内希望を受け付ける例です。作成時に「入社時届出」を選びます。申請者は確認画面から回答を項目ごとに修正できます。担当者は「受付設定」から通勤経路と運賃をCSVに出力できます。提出後に連絡する場合は、申請者が同じブラウザで Send アカウントを作成してから招待を開き、担当者は回答一覧の「補正・連絡」を使います。

## 原本から受付を作る

1. soraneDocs で対象シートを開き、「フォーム入力支援」の「申請テンプレートの下書きを作成」を選びます。
2. 原本と照合して、申請者の欄を `intake_fields`、審査担当の欄を `review_fields` に置きます。欄の抜け、必須条件、選択肢を確認し、記入例や入力時の注意を `input_help` に書きます。
3. 「テンプレートを管理」から `.procedure.md` を読み込み、「申請者として試す」で入力欄と確認画面を確認して保存します。「イベント・受付を作る」で保存済みテンプレートを選び、受付を開始します。URLと主催者確認コードを案内してください。会話にURLを貼ると「フォームに回答」から開けます。
4. 申請者は soraneSend の回答ページを開き、チャットで一項目ずつ回答し、書き方や主催者からの案内について質問できます。回答にはアカウント作成が不要です。一覧形式のフォームにも切り替えられます。確認画面で主催者確認コードを照合して回答を見直し、自分で「内容を承認して暗号化送信」を押します。確認中に修正すると、改めて承認画面に戻ります。送信を承認する前の回答は、開いているページ内に保持します。

オンラインの回答リンクで公開されるのは署名付きのフォーム定義と公開案内です。QRに入るのはURLだけです。リンクの有効期間は最大30日で、「共有」にリレーが返した有効期限が表示されます。期限切れで開けなくなったときは同じURLで再発行できます。回答者の入力内容は承認後に暗号化し、担当者の受信箱に送ります。オフライン受付用の名簿では、soraneSpot の招待QRを利用できます。

## ファイルの書式

UTF-8 の Markdown ファイルの冒頭を、`---` で囲んだ YAML の設定にします。本文は Markdown の申請案内です。設定にはブロック形式のマップとリスト、スカラー値のインラインリストを使えます。インラインマップ、YAML のアンカーと別名、複数行スカラーは対象外です。`#` のコメントは独立した行に置き、版や数値に見える選択肢は引用符で囲みます。

| 設定 | 内容 |
| --- | --- |
| `schema` | `sorane.procedure.template.v1`。必須。 |
| `id` | 手続き ID。必須。半角英数字と `_`、`-` の1〜64文字。 |
| `title` | 申請名。必須。Web の上限は120文字。 |
| `version` | 64文字までの文字列。既定値は `"1.0.0"`。改版時は既存の `id` を保ち、版を更新します。Send は新しい版を別台帳として登録します。旧招待は旧版の台帳に紐づきます。 |
| `intake_fields` | 申請者が記入する項目のリスト。1件以上。Web は最大24件。 |
| `review_fields` | 審査担当の項目のリスト。省略時は空。申請者には受付項目と公開案内を表示します。 |
| `category`、`legal_basis`、`issuer_role` | 任意の分類、根拠、発行担当のメタデータ。 |
| `applicant_guide` | 回答ページに含める公開案内。`overview`、`purpose`、`instructions`、`documents`、`deadline`、`contact` は各240文字まで。`faq` は質問と回答の一覧。いずれも任意。 |
| `identity_verification`、`workflow`、`credential` | 本人確認、手順、証明書を定義する拡張設定。下記参照。 |

設定を読み込めることと、その設定で Web の回答リンクを発行できることは別の判定です。本人確認や限定閲覧の受付条件を含む手続きは、現在の Web では定義の登録と確認まで利用できます。Web から届いた回答の初期状態は自己申告・審査待ちです。

`applicant_guide` は署名付きフォーム定義の公開情報です。申請者全員に示す案内を記入してください。`purpose` には申請者の回答を何に使うかを書きます。たとえば「給与所得の源泉徴収票を作成するため」です。送信前の確認画面に宛先と一緒に表示されます。回答ページのチャットはこの案内から該当する節を選び、記載がない事項は主催者への確認を案内します。チャットの回答・質問はページ内で扱います。Markdown 本文は登録者側の申請案内と AI Hub で使います。

`applicant_guide.documents` と `applicant_guide.deadline` は申請者への案内文です。添付を受け取るにはファイル項目を設定します。受付を所定の締切に停止するには、その機能のある受付方法を用意してください。

`applicant_guide.instructions` に短い入力要領を書けます。`applicant_guide.faq` はそれぞれに `question` と `answer` を持つ最大8件の一覧です。案内とFAQは同じ署名付きフォーム定義に含まれ、申請者が確認できます。

### 項目の設定

| 設定 | 内容 |
| --- | --- |
| `id`、`label` | 必須。`id` は小文字英字で始まる半角小文字・数字・`_` の1〜32文字。受付項目と審査項目で重複できません。`label` は64文字まで。 |
| `type` | `text`（既定）、`textarea`、`select`、`multiselect`、`boolean`、`number`、`date`。日付は `YYYY-MM-DD`。添付は `file` を指定します。 |
| `options` | `select` と `multiselect` の選択肢。空欄や重複を含まない文字列の一覧。 |
| `accept`、`max_file_bytes` | ファイル項目の許可 MIME タイプと容量。上限は1ファイル256 KiB。 |
| `required` | `true` または `false`。省略時は `false`。 |
| `input_help` | 受付項目だけに指定できる公開の補足。160文字まで。チャットとフォームの入力欄に表示し、チャットで書き方を尋ねたときにも使います。 |
| `input_hint` | 受付のテキスト項目に `name`（氏名）または `tel`（電話番号）を指定できます。Android版では氏名欄でWalletを、電話番号欄で端末の番号選択を本人が開けます。 |
| `sensitivity`、`allowed_roles` | `general`（既定）または `restricted`。限定閲覧の項目にはロール名の一覧が必要です。 |
| `export_mask` | マスク付き CSV で `none` はそのまま出力、`partial` は部分マスク、`omit` は列を省略。 |
| `dedup_key`、`from_id_claim` | 重複照合の対象かを示す真偽値と、本人確認の `claims` に定義した ID への参照。 |

## 本人確認・審査・証明書の設計例

| 節 | 設定と既定値 |
| --- | --- |
| `identity_verification` | `required` と `require_identity_match` は真偽値で、既定値は `false`。`accepted_documents` は文書名の一覧です。`statutory_basis` を指定する場合は `law` と `purpose` を記載します。`claims` は `id`、`doctype`、`namespace`、`element` と任意の真偽値 `required` を持つ項目の一覧です。 |
| `workflow` | `initial_status` は `pending`（既定）または `active`。Web の申請受付は常に `pending` で作成します。`issue_allowed_statuses` は既定で `[active]`、`auto_revoke_on_statuses` は既定で `[checked_out, removed]`。状態一覧では `pending`、`active`、`temporarily_away`、`checked_out`、`removed` を使います。`require_hitl_for_issue` と `allow_reinspection_supersede` の既定値は `true`。 |
| `credential` | `template_id` と `claims` は必須。`formats` は `mso_mdoc` または `dc+sd-jwt` の一覧で、既定値は両形式。`validity_days` は正の整数で、既定値は365日。`mdoc` に `doctype` と `namespace`、`sd_jwt` に `vct` を記載します。各 claim には一意の `name`、定義済み項目を指す `source_field`、任意の真偽値 `selective_disclosure`（既定値 `true`）を指定します。 |

[罹災証明書の参照例](templates/risai-shomei.procedure.md) は、本人確認・内部審査・証明書発行を含む定義とコンパイラ出力を確認するための例です。写真添付や実際の本人確認を試す場合は、それらに対応する受付環境が別途必要です。Web 受付の試用には入構申請の例を使ってください。

## ブラウザでの回帰確認

リポジトリのルートで `npm ci --ignore-scripts`、`npx playwright-core install --only-shell chromium`、`npm run test:procedure-browser` を実行します。テストは合成データで、入構申請の入力・修正・承認と、入社時届出の項目別修正と台帳回収を確認します。PDFの受付と暗号化ファイル転送は、書類提出用フォームを使う別のテストで確認します。WebKit で再確認する場合は `npx playwright-core install webkit` の後に `SEND_TEST_BROWSER=webkit npm run test:procedure-browser` を実行します。
