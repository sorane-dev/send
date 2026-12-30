# 決定論的 CBOR（dCBOR）＋ CDDL による申請書ペイロード交換仕様

> - **ステータス**: 仕様・リファレンス実装 v1.0（`sorane.application.payload.v1`）
> - **関連ドキュメント**: [文書配信プロトコル設計書](distributed-document-delivery-ja.md) / [対話申請コンシェルジュ UX 設計書](procedure-concierge-ux-ja.md) / [申請テンプレート書式](../procedure-template-ja.md) / [機関間の個人情報引継ぎ 設計案](inter-organizational-handoff-ja.md)
> - **標準スキーマ**: [`docs/schemas/application-payload-v1.cddl`](../schemas/application-payload-v1.cddl) / 児童手当スキーマ例 [`docs/schemas/examples/child-allowance-v1.cddl`](../schemas/examples/child-allowance-v1.cddl)
> - **リファレンス実装**: [`protocol/application-payload.ts`](../../protocol/application-payload.ts) / Rust パリティ [`crates/send-crypto/src/cbor.rs`](../../crates/send-crypto/src/cbor.rs)

---

## 1. 設計目的と背景

行政手続き・企業申請・機関間データ連携において、申請書本体と添付書類を**「暗号学的に決定論的な単一バイト列」**かつ**「国際標準のスキーマ言語で厳密に検証可能な構造化データ」**として受け渡す必要がある。

特に日本の電子申請（デジタル庁 自治体システム標準化仕様、マイナポータル ぴったりサービス、e-Tax、APPLIC 教育データ標準など）では、長らく XML（XSD + XML-DSig / C14N）が使われてきたが、次の課題があった。

| 比較軸 | XML + C14N + XML-DSig | JSON + JCS (RFC 8785) | **dCBOR (RFC 8949 §4.2) + CDDL (RFC 8610) + COSE (RFC 9052)** |
| :--- | :--- | :--- | :--- |
| **暗号学的決定論性** | C14N の名前空間接頭辞・空白・属性順の実装差異が多く脆弱 | 文字列・整数は決定的だが、IEEE 754 浮動小数点と大容量整数の罠あり | **最短長・確定長・エンコード済みキーのバイト辞書順ソート（CDE）で完全決定的** |
| **バイナリ添付・署名** | Base64 必須（+33% 膨張） | Base64 必須（+33% 膨張） | **生 `bstr` ネイティブ対応（膨張ゼロ・COSE と同一データモデル）** |
| **型厳密性（日付・金額・コード）** | XSD で詳細指定可 | 文字列頼り（数値は float のみ） | **CBOR Tag（Tag 1004 日付 / Tag 0 日時 / Tag 4 固定小数）＋厳密整数＋正規表現制約** |
| **スキーマ標準** | XSD 1.0/1.1（冗長・外部実体 XXE 等の攻撃面） | JSON Schema（バイナリ/タグ非対応） | **IETF CDDL（RFC 8610 / 9165 / 9682）：COSE・ISO mdoc・WebAuthn・C2PA と共通** |
| **XML 資産との互換性** | ネイティブ | 表現不足（`choice`・属性・原本バイト列） | **構造を 1:1 写像しつつ、既存 XML 原本も `xml_document` 添付として非破壊同封可能** |

`soraneSend` はすでに暗号トランスポート層に **COSE（RFC 9052）** と **CBOR** を採用しているため、申請書ペイロード層にも **RFC 8949 Section 4.2 Core Deterministic Encoding（dCBOR）** と **CDDL（RFC 8610）** を統一採用する。

---

## 2. 暗号学的決定論性ルール（dCBOR / RFC 8949 §4.2 準拠）

`sorane.application.payload.v1` のペイロードバイト列は、以下の Core Deterministic Encoding（CDE）規則を **エンコード時に強制し、デコード時に fail-closed 検証**する。

1. **最短長エンコーディング（Preferred Serialization）**: 整数・長さ・タグ番号は最小バイト長（0..23 は 1 バイト、24..255 は `ai=24` など）のみ許可する。非最短エンコードはデコード時に拒否する。
2. **確定長のみ（Definite-Length Only）**: 不定長（`ai=31`）の配列・マップ・文字列・バイト列はすべて禁止する。
3. **マップキーの決定論的ソート（RFC 8949 §4.2.1）**: マップのキーは**キー自身を dCBOR エンコードしたバイト列の辞書順（bytewise lexicographic order）**で厳密昇順に並べる。未ソートまたは重複キーを含む CBOR はデコード時に拒否する。
4. **浮動小数点の原則禁止（Exact Numeric Semantics）**: 申請書ペイロードでは IEEE 754 浮動小数点（major 7 `ai=25/26/27`）を禁止する。金額は最小通貨単位の整数（円単位 `int`）を用い、小数が必要な数値（割合・面積など）は CBOR Tag 4 `decimal-fraction = #6.4([exponent, mantissa])` で厳密表現する。
5. **型付き日時・日付タグ**:
   - 日付（生年月日・認定請求日・転入日等）: **CBOR Tag 1004**（RFC 8943 `full-date`, `YYYY-MM-DD`）
   - タイムスタンプ: **CBOR Tag 0**（RFC 3339 UTC `tdate`）または整数 Unix 秒（`uint`）
6. **深さ制限と末尾バイト禁止**: ネスト深さ上限 32、余剰末尾バイト禁止（`TrailingBytes` 拒否）。

これにより、TypeScript（[`protocol/application-payload.ts`](../../protocol/application-payload.ts)）と Rust（[`crates/send-crypto/src/cbor.rs`](../../crates/send-crypto/src/cbor.rs)）の間で **1 ビットも違わない同一バイト列・同一 SHA-256 ダイジェスト**が保証され、`COSE_Sign1` の署名対象および External AAD へそのままバインドできる。

---

## 3. 現行 XML 電子申請データとの対応表（概ね全カバー）

| XML / XSD 概念（ぴったりサービス・児童手当・e-Gov・APPLIC 等） | dCBOR + CDDL での表現 | 設計意図 |
| :--- | :--- | :--- |
| 名前空間 `xmlns` + スキーマ版 `schemaLocation` | `schema_uri` + `schema_version` + `cddl_sha256`（＋任意 `xml_interop`） | URL の解決に頼らず、`cddl_sha256`（32B）でスキーマ定義自体を暗号学的にピン留め |
| 複合型・階層構造 (`xs:complexType`) | ネストした CBOR マップ（例: `claimant`, `spouse`, `bank_account`） | フラットな文字列辞書ではなく業務ドメイン構造をそのまま保持 |
| 繰り返し要素 (`minOccurs` / `maxOccurs`) | CDDL 配列＋回数制約（例: `[1*20 ChildEntry]`） | 対象児童・監護相当確認対象・複数添付の件数制約をスキーマで強制 |
| 排他的選択 (`xs:choice`) | CDDL 直和 `/` ＋明示判別子 `kind`（例: `DomesticBankAccount / YuchoBankAccount`） | 銀行口座とゆうちょ銀行、年金種別ごとの証明形態を曖昧さなく分岐 |
| 桁固定コード・先頭ゼロ保持 (`xs:pattern`) | `tstr .regexp "^[0-9]{4}$"`（金融機関コード・支店コード・郵便番号・自治体コード・個人番号） | 数値型による先頭ゼロ欠落を構造的に防止 |
| 氏名・異体字・フリガナ | `PersonName = { kanji: tstr, kana: tstr }`（UTF-8 NFC 強制せず IVS/MJ 字形保全） | 戸籍・住基の異体字（IVS）を非破壊保持し、名寄せ正規化は `send-identity-match` に分離 |
| 和暦・西暦日付 (`xs:date`) | CBOR Tag 1004 (`#6.1004(tstr)`) で ISO 8601 `YYYY-MM-DD` 統一 | 改元・表記揺れを排除し、和暦表示は UI/帳票層で決定論的変換 |
| 金額・数量 (`xs:integer` / `xs:decimal`) | 円単位整数 `int` または Tag 4 `#6.4([exp, mantissa])` | 浮動小数点誤差を完全排除 |
| 添付書類（構造化様式・VC・XML 原本・PDF/写真・大容量） | `ApplicationAttachment` 5 形態ユニオン（下記 §4） | 構造化添付・デジタル証明書・既存 XML 原本・スキャン画像を統一モデルで署名バインド |
| 権限別閲覧項目（個人番号・DV 支援措置・医療・口座） | `restricted_blocks`（役割名 → COSE 暗号化ブロック） | 一般審査担当には見せず、特定ロール鍵（`my_number_officer` 等）でのみ復号可能 |

---

## 4. 添付書類の 5 形態ユニオン設計（将来の児童手当添付書類を見据えて）

児童手当の認定請求や現況届・額改定請求では、申請本体に加えて多様な添付書類が発生する。

- **監護相当・生計費の負担についての確認書**（令和 6 年 10 月改正で第 3 子以降のカウント対象となる大学生年代＝18 歳〜22 歳年度末の子に関する確認書）
- **別居監護申立書**（単身赴任・就学等で請求者と児童が別居している場合の申立書＋児童の個人番号）
- **健康保険被保険者証・年金加入証明書**（3 歳未満の児童がいる場合の被用者区分確認）
- **所得証明書・課税証明書**（マイナポータル情報連携で代替できない場合やデジタル VC 提示）
- **住民票・戸籍関係・離婚協議中証明・事実婚解消申立書・留学証明書 等**

これらを 1 つの `ApplicationAttachment` 判別ユニオンで統一表現する（[`docs/schemas/application-payload-v1.cddl`](../schemas/application-payload-v1.cddl)）。

| `kind` | 内容 | 主なユースケース（児童手当・自治体申請） |
| :--- | :--- | :--- |
| **`structured_cbor`** | 添付書類自身が CDDL スキーマ付き dCBOR（`schema_uri`, `cddl_sha256`, `cbor_body: bstr`） | 監護相当・生計費負担確認書、別居監護申立書、職場の年金加入証明など（将来的に紙 PDF を構造化データへ置換） |
| **`credential_presentation`** | SD-JWT VC (`dc+sd-jwt`) / ISO mdoc (`mso_mdoc`) / COSE 署名付き証明提示 | マイナンバーカード属性・所得証明 VC・健康保険資格 VC・罹災証明 VC（Wallet 最小開示で即自動検証） |
| **`xml_document`** | 既存 XML 原本バイト列（`xml_bytes: bstr`, `sha256`, `namespace`, `root_element`, `xsd_ref`） | ぴったりサービス XML・e-Tax 控除証明 XML・APPLIC 指導要録 XML・電子署名付き公文書 XML の非破壊同封 |
| **`binary_file`** | PDF / JPEG / PNG 等の小容量インライン添付（`bytes: bstr`, `mime`, `filename`, `sha256`） | 紙の在学証明書・診断書・協議離婚申入書のスキャンや写真 |
| **`blob_ref`** | E2EE 大容量 Blob 参照（Claim Check: `blob_id`, `ciphertext_sha256`, `plaintext_sha256`, `size_bytes`, `mime`） | 高解像度被害写真群・大容量 PDF 一式 |

いずれの形態でも、添付の暗号学的ダイジェスト（`sha256`）とスロット ID（`slot_id`）・法的根拠（任意 `statutory_basis`）が親の `ApplicationPayloadV1` dCBOR に組み込まれ、単一の `COSE_Sign1` で一体署名される。

---

## 5. `.procedure.md` からの自動 CDDL 生成と `SpotFormV2` 互換

既存の `.procedure.md`（[`protocol/procedure-template.ts`](../../protocol/procedure-template.ts)）の資産をそのまま活かせるよう、[`protocol/application-payload.ts`](../../protocol/application-payload.ts) に `compileProcedureToCddl(compiledTemplate)` を実装する。

1. `.procedure.md` の `intake_fields`（`text` / `textarea` / `date` / `number` / `boolean` / `select` / `multiselect` / `file` / `repeatable_group` / `accept_credentials` / `sensitivity: restricted`）を解析し、**決定論的な CDDL スキーマ文字列**と **`cddl_sha256`** を自動生成する。
2. 簡易な受付（`SpotFormV2` フォーム回答）は `applicationPayloadFromSpotValues()` により即座に `ApplicationPayloadV1` dCBOR へ変換でき、高度な手続（児童手当・指導要録等）では手書き・標準機関配布の CDDL（例: [`child-allowance-v1.cddl`](../schemas/examples/child-allowance-v1.cddl)）を直接指定できる。
3. 外側の COSE 暗号化・署名封筒（`DeliveryEnvelope` / `SpotSubmissionV2`）は `content_type: "application/vnd.sorane.application-payload-v1+cbor"` としてそのまま搬送できるため、既存リレー・E2EE Blob・監査チェーンの変更を要しない。
