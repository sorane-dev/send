# 申請テンプレートの作り方と書式

[入構申請の試用サンプル](templates/site-entry.procedure.md) を使うと、ファイルの読み込みから Spot での暗号化送信、台帳への回収まで試せます。合成データと試験用の鍵を使ってください。

## 原本から受付を作る

1. soraneDocs で対象シートを開き、「フォーム入力支援」の「申請テンプレートの下書きを作成」を選びます。
2. 原本と照合して、申請者の欄を `intake_fields`、審査担当の欄を `review_fields` に置きます。欄の抜け、記入例、必須条件、選択肢を確認します。
3. 編集した `.procedure.md` を soraneSend の名簿画面で選び、プレビューを確認して台帳に登録します。受付できるテンプレートでは Spot 招待を発行し、回答を台帳に回収できます。

## ファイルの書式

UTF-8 の Markdown ファイルの冒頭を、`---` で囲んだ YAML の設定にします。本文は Markdown の申請案内です。設定にはブロック形式のマップとリスト、スカラー値のインラインリストを使えます。インラインマップ、YAML のアンカーと別名、複数行スカラーは対象外です。`#` のコメントは独立した行に置き、版や数値に見える選択肢は引用符で囲みます。

| 設定 | 内容 |
| --- | --- |
| `schema` | `sorane.procedure.template.v1`。必須。 |
| `id` | 手続き ID。必須。半角英数字と `_`、`-` の1〜64文字。 |
| `title` | 申請名。必須。Web の上限は120文字。 |
| `version` | 版。既定値は `"1.0.0"`。改版時は既存の `id` を保ち、版を更新します。Send は新しい版を別台帳として登録します。旧招待は旧版の台帳に紐づきます。 |
| `intake_fields` | 申請者が記入する項目のリスト。1件以上。Web は最大24件かつ署名済み招待が QR コード1枚に収まる範囲。 |
| `review_fields` | 審査担当の項目のリスト。省略時は空。申請者の Spot 帳票から除外します。 |
| `category`、`legal_basis`、`issuer_role` | 任意の分類、根拠、発行担当のメタデータ。 |
| `identity_verification`、`workflow`、`credential` | 本人確認、手順、証明書を定義する拡張設定。下記参照。 |

設定を読み込めることと、その設定で Web 招待を発行できることは別の判定です。本人確認や限定閲覧の受付条件を含む手続きは、現在の Web では定義の登録と確認まで利用できます。Web から届いた回答の初期状態は自己申告・審査待ちです。

### 項目の設定

| 設定 | 内容 |
| --- | --- |
| `id`、`label` | 必須。`id` は小文字英字で始まる半角小文字・数字・`_` の1〜32文字。受付項目と審査項目で重複できません。`label` は64文字まで。 |
| `type` | `text`（既定）、`textarea`、`select`、`multiselect`、`boolean`、`number`、`date`。日付は `YYYY-MM-DD`。 |
| `options` | `select` と `multiselect` の選択肢。空欄や重複を含まない文字列の一覧。 |
| `required` | `true` または `false`。省略時は `false`。 |
| `sensitivity`、`allowed_roles` | `general`（既定）または `restricted`。限定閲覧の項目にはロール名の一覧が必要です。 |
| `export_mask` | マスク付き CSV で `none` はそのまま出力、`partial` は部分マスク、`omit` は列を省略。 |
| `dedup_key`、`from_id_claim` | 重複照合の対象かを示す真偽値と、本人確認の `claims` に定義した ID への参照。 |

## 本人確認・審査・証明書の設計例

`identity_verification` には `required`、`require_identity_match`、`accepted_documents`、`statutory_basis` と `claims` を記述できます。`workflow` には初期状態、証明書を発行できる状態、自動失効対象の状態、発行時の人による確認、再審査時の扱いを記述できます。`credential` には `template_id`、発行形式、`validity_days`、形式別のメタデータと `claims` を記述します。claim の `source_field` は定義済みの申請項目か審査項目を指します。

[罹災証明書の参照例](templates/risai-shomei.procedure.md) は、本人確認・内部審査・証明書発行を含む定義とコンパイラ出力を確認するための例です。写真添付や実際の本人確認を試す場合は、それらに対応する受付環境が別途必要です。Web 受付の試用には入構申請の例を使ってください。
