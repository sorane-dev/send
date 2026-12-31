# URLスコープ型 対話申請コンシェルジュ UX 設計書

> - **ステータス**: 実装済み（Phase 1〜3 主要基盤反映済み；iOS ネイティブ Digital Credentials 提示のみ Apple `IdentityDocumentServices` 権限待ち）
> - **位置づけ**: `soraneSend` の既存基盤（`SpotFormV2`・`.procedure.md`・`online-form`・OID4VP / mdoc / SD-JWT VC・端末内暗号化ウォレット・`Knowledge Pack v1`）を統合し、**URL ごとにカスタマイズされた FAQ と申請手続きの閉じたセット**の範囲で、「相談 → 手続き勧奨 → チャット内申請書記入 → Wallet からの属性・添付書類引き出し → E2EE 暗号化提出」を一貫提供する申請者 UX の設計仕様。
> - **関連設計書**: [名簿管理・QR・VC・AI 補助](roster-management-ja.md) / [電子申請スイート統合ガイド](electronic-application-suite-ja.md) / [避難所 BCP 設計書（Step 1）](shelter-bcp-step1-ja.md) / [罹災証明書モデル設計書（Step 2）](risai-shomei-step2-ja.md) / [アプリ内 AI・BYOAI 設計](ai-assistant-and-byoai-ja.md) / [OID4VP / mdoc / DC API](oid4vp-mdoc-dc-api.md) / [申請テンプレート書式](../procedure-template-ja.md) / [ADR-0003: OKFC 手続きポータル連携・AI FAQ 調製パイプライン](https://github.com/sorane-dev/sorane/blob/main/docs/adr/0003-okfc-procedure-portal-and-ai-faq-pipeline.md)

---

## 1. 背景・プロダクト方針（なぜ URL スコープ型なのか）

`faq.sorane.dev` は全国の公開行政 FAQ を網羅するゼロ PII の公開知識基盤である一方、`soraneSend` は署名付き手続き定義・E2EE 暗号化提出・本人確認（OID4VP / mdoc）・端末内ウォレット・台帳回収を担う基盤である。

本設計では、全国全量の `govbot-ja` パック（数 MB）を申請者画面に常時読み込ませるのではなく、**URL ごとにカスタマイズされた「FAQ ＋ 申請手続きのセット（Scoped Portal）」の閉世界（Closed-World）で動かす**ことを核とする。

### 5 つの設計原則

1. **閉世界グラウンディング（Closed-World Grounding）**
   その URL が指す窓口ポータルに含まれる FAQ と申請手続きのみを根拠に回答・勧奨を行う。範囲外の質問には推測で答えず、スコープ外である旨と代表窓口（および任意設定の外部 FAQ リンク）を案内する。
2. **URL による暗号学的バインディング**
   既存の [`protocol/online-form-link.ts`](../../protocol/online-form-link.ts)（`base64url(owner_key_hash_32B || sha256(token)_32B)` の 86 文字 ID）と同型のダイジェスト固定リンクを採用する。主催者 DID とカスタム FAQ・手続きセットの完全性をサーバー非依存で検証し、改ざん・差し替えを fail-closed で拒否する。
3. **軽量・即起動・オフライン耐性**
   1 窓口セット（数十 KiB）単位でキャッシュ・PWA 動作が可能であり、災害時の回線不安定環境や完全オフライン環境（`SPOT1:` QR 持ち回り提出）でも継続利用できる。
4. **ゼロ摩擦入口と PII の端末内隔離**
   初期画面は `faq.sorane.dev` に寄せた、アカウント不要・ログイン不要・Passkey 不要のシンプルなチャット UI とする。相談発話・要件回答・未承認ドラフトは端末内メモリに留め、サーバーや外部 LLM へは一切送らない。Wallet のロック解除は本人が引き出し操作を行った瞬間のみオンデマンドで実行する。
5. **決定的判定 × 任意ローカル AI**
   手続き勧奨の要件判定、申請書への値反映、Wallet 最小開示、最終承認はすべて決定的ロジックと本人の明示確認を通す。端末内 AI（Chrome `LanguageModel` / Android ML Kit / iOS Apple Foundation Models）が利用できる環境では、質問の言い換え・要約・自由文からの下書き候補抽出補助に活用し、非対応環境でもルール＋BM25F 検索＋選択肢 UI だけで 100% 動作させる。

---

## 2. URL 設計と署名済み「窓口セット」データモデル（`sorane.procedure.portal.v1`）

### 2.1 URL 形式と配信方式

| 用途 | URL 形式 | 検証・配信方式 |
| --- | --- | --- |
| **オンライン標準（本番・試用）** | `/app/guide/#<86文字 portal_id>` | `portal_id = base64url(owner_key_hash_32B \|\| sha256(cose_token)_32B)`。既存の [`protocol/online-form.ts`](../../protocol/online-form.ts) と同じ `/api/delivery/v1/forms/:id`（上限 `ONLINE_FORM_TOKEN_MAX_BYTES = 64 KiB`）を流用し、TS / Rust 両リレーで `sorane-portal:`（`sorane.procedure.portal.v1`）を `sorane-spot:` と並んで検証・保存する（新設エンドポイント・KVS 変更なし）。 |
| **評価用デモモード** | `/app/guide/#demo=disaster-bcp` | 合成鍵で署名された防災デモバンドルをローカル完結で検証して開く。**本番ポータルでは必ず `owner + digest` 検証を必須とし、未署名データや不一致は fail-closed 拒否する。** |

ポータル本体は `COSE_Sign1` で署名された `ProcedurePortalV1` トークンとし、64 KiB の上限内に収めるため以下の構成を推奨する。

- ポータル本体: 窓口メタデータ、カスタム FAQ、要件確認質問、勧奨ルール、各手続きへの `form_ref`。
- `form_ref`: 同一主催者 `owner` が公開した 86 文字の `online_form_id`（`GET /api/delivery/v1/forms/:id` で取得・検証）、または軽量手続き向けのインライン `SpotFormV2` 署名トークン。
- `form_ref` を解決した際は、**`form_ref` の署名者 `owner` がポータル自身の `owner` または期限内 `delegated_departments` に委任された担当課 DID と一致すること**を必ず検証する（実装済み）。

### 2.2 スキーマ定義（TypeScript 案）

```ts
// SPDX-License-Identifier: MIT OR Apache-2.0
// 実装済み: protocol/procedure-portal.ts

export const PROCEDURE_PORTAL_SCHEMA = 'sorane.procedure.portal.v1';

export type PortalEligibilityCondition =
  | { all: PortalEligibilityCondition[] }
  | { any: PortalEligibilityCondition[] }
  | { question: string; equals: string | boolean }
  | { question: string; in: string[] };

export interface PortalFaqEntry {
  id: string;                        // ^[a-z0-9][a-z0-9_-]{0,63}$
  question: string;
  answer: string;
  keywords?: string[];
  category?: string;
  related_procedure_ids?: string[];
  contact?: {
    label: string;
    phone?: string;
    hours?: string;
    url?: string;
  };
  updated_at?: string;               // YYYY-MM-DD
  source_url?: string;               // 公式出典 URL（safeExternalHttpUrl 検証済み）
}

export interface PortalTriageQuestion {
  id: string;                        // ^[a-z][a-z0-9_]{0,31}$
  prompt: string;
  type: 'boolean' | 'select' | 'multiselect';
  options?: string[];                // select / multiselect 時必須
  prefill_key?: string;              // 相談回答を申請書の共通項目候補へ橋渡し
}

export interface PortalFormRef {
  kind: 'online_form_id' | 'inline_spot_v2';
  value: string;                     // 86文字 ID または署名済み SpotFormV2 トークン
}

export interface PortalProcedureEntry {
  procedure_id: string;              // .procedure.md の id と一致
  title: string;
  summary: string;
  estimated_minutes?: number;
  form_ref: PortalFormRef;
  triggers: string[];                // 勧奨候補に上げる検索語・ライフイベント語
  eligibility?: PortalEligibilityCondition; // 未指定時は常に対象候補
  match_reason: string;              // なぜ勧奨したかの決定的説明文
  ineligible_reason?: string;        // 要件非該当時の説明文
  related_faq_ids?: string[];
  shared_prefill_keys?: string[];    // 他手続き・Wallet と共有する項目キー
  wallet_hints?: string[];           // 例: ["マイナンバーカード（氏名・住所・生年月日）"]
}

export interface ProcedurePortalV1 {
  schema: 'sorane.procedure.portal.v1';
  portal_id: string;
  version: string;
  title: string;
  organizer_name: string;
  organizer_did: string;             // did:jwk:...
  welcome_message: string;
  quick_prompts: string[];           // 3〜5 件の初期チップ
  fallback_guidance: {
    out_of_scope_message: string;
    contact_label?: string;
    contact_phone?: string;
    external_faq_url?: string;       // 任意: faq.sorane.dev 等の公式参照先
  };
  faqs: PortalFaqEntry[];
  triage_questions: PortalTriageQuestion[];
  procedures: PortalProcedureEntry[];
  issued_at: number;                 // unix sec
  expires_at: number;                // unix sec
}
```

> **FAQ 既存資産との互換性**: `PortalFaqEntry` は [`protocol/knowledge-pack.ts`](../../protocol/knowledge-pack.ts) の `KnowledgePackRecord`（および `faq` リポの自治体オーバーレイパック）のサブセットから機械抽出・変換できる形に揃える。これにより、全国の `govbot-ja` や自治体パックから**当該窓口に必要な数件〜数十件だけを抽出してカスタマイズ**する運用が容易になる。

### 2.3 アーキテクチャ構成図

```mermaid
flowchart TB
  URL["窓口 URL (/app/guide/#portal_id)"] --> Verify["Portal 署名・ダイジェスト検証 (owner + sha256)"]
  Verify --> RelayGet["Relay GET /api/delivery/v1/forms/:id"]
  RelayGet --> Verify

  subgraph Browser["申請者ブラウザ (端末内完結・ゼロPII相談)"]
    UI["単一チャット UI + ライブ申請書プレビュー (/app/guide/)"]
    Engine["Concierge Engine (BM25F + 決定的 eligibility 判定)"]
    LocalAI["任意: 端末内 AI (言い換え / 下書き候補抽出のみ)"]
    SpotEngine["SpotFormV2 入力・確認・COSE 暗号化"]
    Picker["wallet-picker (オンデマンド最小開示)"]
  end

  subgraph Sources["Wallet / 書類引き出し元"]
    DCAPI["OS ウォレット / マイナンバーカード (DC API / OID4VP)"]
    Vault["Send 端末内暗号化ウォレット (Passkey PRF)"]
    FileSel["通常ファイル選択 (PDF / 画像 / SD-JWT)"]
  end

  Verify --> Engine
  UI <--> Engine
  Engine -.->|"利用可能時のみ補助"| LocalAI
  Engine -->|"勧奨手続き選択・共通項目プリフィル"| SpotEngine
  UI <--> SpotEngine
  SpotEngine <--> Picker
  Picker <--> DCAPI
  Picker <--> Vault
  Picker <--> FileSel

  SpotEngine -->|"本人の最終承認後のみ E2EE 送信"| Submit["Relay POST /submit (または E2EE Blob)"]
  SpotEngine -.->|"オフライン時"| QR["SPOT1: 暗号化 QR コード"]
  Submit --> Ledger["主催者 /app/ 台帳回収・審査・VC 発行"]
  QR --> Ledger
```

---

## 3. `.procedure.md`・`RosterField` 拡張と Wallet 引き出し設計

### 3.1 属性の自動転記（既存 `from_id_claim` の活用）

既存の [`protocol/spot-oid4vp.ts`](../../protocol/spot-oid4vp.ts) と `.procedure.md` の `identity_verification.claims` / `intake_fields[].from_id_claim` をそのまま活用する。

- チャット内で最初の `from_id_claim` 項目（例: `full_name`）に到達したタイミングで、単一項目ずつではなく**同一手続き内で紐づく属性群（氏名・生年月日・住所など）をまとめて Wallet から引き出す**選択肢を提示する。
- 取得した値は直ちに申請書へ確定反映せず、チャット内の**「一括プリフィル確認カード」**で提示し、本人の確認後に未入力項目へスキップする。
- 既存の手入力照合・異体字 fail-closed 判定（`exact` / `hitl_review_required` / `mismatch`）は変更せずそのまま維持する。

### 3.2 添付書類としての Wallet 証明書引き出し（新設 `accept_credentials`）

[`protocol/roster.ts`](../../protocol/roster.ts) および [`protocol/procedure-template.ts`](../../protocol/procedure-template.ts) の `type: 'file'` フィールドに、後方互換な任意属性 `accept_credentials` を追加する。これにより、1 つの添付欄で「Wallet 内の証明書（SD-JWT VC / mdoc）の提示」と「従来の写真・PDF ファイル添付」を統一表現できる。

#### YAML 記述例（`.procedure.md`）

```yaml
- id: disaster_certificate
  label: 罹災証明書
  type: file
  required: true
  accept: [application/pdf, image/jpeg, image/png]
  max_file_bytes: 5242880
  input_help: ウォレットに交付済みの罹災証明 VC がある場合はそのまま引き出せます。紙の証明書は写真または PDF で添付してください。
  accept_credentials:
    - label: 罹災証明書（デジタル証明書）
      formats: [dc+sd-jwt, mso_mdoc]
      vct: https://send.sorane.dev/vct/disaster-certificate/v1
      doctype: dev.sorane.disaster-certificate.1
      required_claims: [certificate_no, issuing_municipality, damage_level]
      optional_claims: [disaster_name, disaster_date, dwelling_address]
```

#### TypeScript 型案（`RosterField` 拡張 & 提出ペイロード）

```ts
export interface AcceptedCredentialSpec {
  label: string;
  formats: Array<'dc+sd-jwt' | 'mso_mdoc'>;
  vct?: string;
  doctype?: string;
  required_claims: string[];
  optional_claims?: string[];
}

export interface RosterCredentialAttachmentValue {
  kind: 'credential_presentation';
  format: 'dc+sd-jwt' | 'mso_mdoc';
  vct?: string;
  doctype?: string;
  disclosed_claims: Record<string, unknown>;
  presentation_token?: string;     // dc+sd-jwt 用
  device_response_b64u?: string;   // mso_mdoc 用
  presented_at: number;            // unix sec
  sha256: string;                  // 提示バイト列の SHA-256 hex
}
```

- `RosterCredentialAttachmentValue` は既存の `RosterFileValue` / `RosterBlobFileValue` と同じく COSE 封筒内で暗号化送信される。
- Wallet に該当する証明書が見つからない場合、同一のチャットカード内で「写真・PDF をアップロード（端末内暗号化）」へ自然にフォールバックする。

### 3.3 3 つの引き出し元を統一する `wallet-picker` 設計

現在 `/lab/` 専用となっている [`site/lab/wallet-ui.js`](../../site/lab/wallet-ui.js) と [`site/lab/wallet-codec.js`](../../site/lab/wallet-codec.js) の読出し・選択的開示ロジックを共通化し、新規 `site/spot/wallet-picker.js` から統一インターフェースで呼び出す。

| 引き出し元 | 仕組み | 主な用途 |
| --- | --- | --- |
| **Source 1: OS ウォレット / DC API** | W3C Digital Credentials API・署名付き `openid4vp-v1-signed` JAR（既存 [`spot-oid4vp.ts`](../../protocol/spot-oid4vp.ts) 流用） | マイナンバーカード / mDL からの本人確認・基本属性転記 |
| **Source 2: Send 端末内暗号化ウォレット** | 既存の `sorane_send_wallet_vault_v1`（Passkey PRF / パスフレーズ保護）を共通化し、交付済み証明書を収める `issued_credentials` バケットを追加 | 本人確認カード（評価・代替経路）、避難所パス / 罹災証明 VC 等の証明書添付 |
| **Source 3: 通常ファイル選択** | 既存の `RosterFileValue` / `RosterBlobFileValue`（PDF・画像・ダウンロード済み SD-JWT ファイル） | 被害写真・委任状・紙書類のスキャン、Wallet 未保有時のフォールバック |

**Passkey 非要求の事前ヒント表示**: 既存の `STORAGE_WALLET_INDEX`（非 PII インデックス）に証明書のメタデータ（`vct`, `doctype`, `title`, `issuer_name`, `expires_at`）のみを保持する。これにより、**初期表示や閲覧中は一切 Passkey を要求せず、該当する添付欄・本人確認欄に到達したときにだけ「この欄に使える証明書がウォレットにあります」とヒント表示**し、本人のタップ後に初めて Passkey PRF でオンデマンド解錠できる。

### 3.4 最小開示と法定根拠ガード

引き出しを実行する直前に、チャット内へ **「開示確認カード」** を表示し、以下を明示する。

- 送信先（主催者名＋主催者確認コード）
- 開示するクレーム一覧（`required_claims` は固定表示、`optional_claims` はトグル選択で最小化可能）
- 法定根拠・利用目的（`statutory_basis` / `applicant_guide.purpose`）

本人の明示タップなしに Passkey 解錠や Digital Credentials API を起動しない。個人番号（マイナンバー）を含む要求では、既存の `validateStatutoryBasis` および厳格ガードをそのまま適用する。

---

## 4. 初期 UI とチャット内申請書記入 UX（FAQ 寄せ設計）

### 4.1 画面レイアウト（DADS 配慮・最小クローム）

- **ヘッダー**: 窓口タイトル、文字サイズ切替（標準／大）、主催者確認コードバッジ、「はじめから」ボタンのみ。
- **メイン（単一チャットスレッド）**: `faq.sorane.dev` と同様の落ち着いた対話タイムライン。下部にテキスト入力欄、送信ボタン、端末内音声入力マイクボタン（対応ブラウザーのみ表示）を配置する。
- **ライブ申請書プレビュー**:
  - **デスクトップ**: 右ペインに「作成中の申請書シート」を常時表示。チャットで回答したり Wallet から引き出したりするたびにリアルタイムで欄が埋まり、項目タップで即座に再編集できる。
  - **モバイル**: 上部に折りたたみ式の進捗バー（「作成中の申請書 4/7 項目」）を配置し、タップで全項目シートを展開できる。
- **従来フォーム切替**: 既存の [`site/spot/form-view.js`](../../site/spot/form-view.js) による一覧フォーム表示へいつでも一時切替できる。

### 4.2 チャット内に登場する 6 種のインラインカード

| # | カード種別 | 主な表示内容・操作 |
| --- | --- | --- |
| 1 | **FAQ 回答カード** | スコープ内 FAQ 原文、出典・更新日、相談窓口（`tel:` / `https:` 検証済み）、紐づく手続きへの「申請を確認する」ボタン |
| 2 | **要件確認カード** | `triage_questions` から未回答の 1〜2 問をタップ選択（はい／いいえ、選択肢ボタン）で提示 |
| 3 | **手続き勧奨カード** | 該当理由（`match_reason`）、所要目安、必要書類／利用可能な Wallet 証明書バッジ、「この手続きを申請する」ボタン |
| 4 | **項目入力＋Wallet 引き出しカード** | 型別入力コントロール（既存 [`form-view.js`](../../site/spot/form-view.js) 再利用）、該当時は「🪪 ウォレットから引き出す」ボタン、入力中の疑問割り込み応答（[`answerProcedureQuestion`](../../protocol/procedure-guidance.ts) ＋スコープ内 FAQ） |
| 5 | **一括プリフィル確認カード** | Wallet 属性・相談中の回答・直前の申請から引き継げる共通項目を一覧表示し、採用／修正／スキップを確認 |
| 6 | **最終確認・承認・送信完了カード** | 全入力値、目的摘要、主催者確認コード照合、「内容を承認して暗号化送信」、受付控え番号、オフライン `SPOT1:` QR、「続けて次の勧奨手続きへ（共通項目を引き継ぐ）」ボタン |

### 4.3 自然文入力と構造化入力のハイブリッド

- **端末内 AI 利用可能時**: 自由記述（例: 「山田太郎です。台風で屋根が壊れたので自己判定で写真を出したい」）から下書き候補値を抽出し、確認カードで本人が承認した項目のみ申請書へ反映する（自動確定・自動送信は禁止）。
- **端末内 AI 非対応時 / オフライン時**: BM25F 検索＋型別入力コントロール＋選択肢チップだけで全工程が破綻なく完結する。

---

## 5. 防災デモセット仕様（最初のエンドツーエンド検証シナリオ）

既存の防災系実務テンプレートを活かし、**「架空モデル市 災害支援・手続き窓口（デモ）」**（合成データ・評価用鍵）を最初の縦貫デモセットとする。

### 5.1 スコープ内カスタム FAQ（6 件）

| ID | 質問 | 回答の要点 | 関連手続き |
| --- | --- | --- | --- |
| `faq-shelter-checkin` | 避難所に着いたら最初に何をすればいいですか？ | 避難所チェックイン（氏名・避難区分等）をオンラインまたはオフライン QR で登録します。受付後は物資配給等に使える避難所パス（VC）が発行されます。 | `shelter-evacuee-bcp-v1` |
| `faq-shelter-dv` | DV 等支援措置の対象ですが登録して大丈夫ですか？ | 安否照会への公開同意で「支援措置（厳格非公開）」を選ぶと、外部からの安否照会リストから自動的に除外されます。 | `shelter-evacuee-bcp-v1` |
| `faq-shelter-medical` | 持病や服薬の情報は一般の受付スタッフにも見えますか？ | いいえ。救護班専用の鍵（`medical_officer`）で個別に暗号化され、一般受付端末やマスク済み CSV には表示されません。 | `shelter-evacuee-bcp-v1` |
| `faq-risai-overview` | 罹災証明書は誰がどうやって申請できますか？ | 被災した住家の世帯主、同一世帯員、または委任を受けた代理人が申請できます。本人確認書類の提示で基本情報を自動入力できます。 | `risai-shomei-field-v2` |
| `faq-risai-photo` | 自己判定方式と被害写真の撮影ポイントを教えてください。 | 明らかに一部損壊（準半壊に至らない）で早期交付を希望する場合は「自己判定方式」を選び、建物全景と損壊箇所の写真を最大 6 枚添付します。 | `risai-shomei-field-v2` |
| `faq-vc-reuse` | 交付された証明書（避難所パス・罹災証明）はどう使えますか？ | 端末内ウォレットに保管でき、後の支援・減免手続きなどで必要な項目だけを選んで添付提示できます。 | `shelter-evacuee-bcp-v1`, `risai-shomei-field-v2` |

### 5.2 対象手続きセット

| 順序 | 手続き | テンプレート | 共通項目引き継ぎ・Wallet 活用 | 発行 VC |
| --- | --- | --- | --- | --- |
| **1（Phase 1）** | **避難所チェックイン** | [`shelter-evacuee-bcp.procedure.md`](../templates/shelter-evacuee-bcp.procedure.md)（簡易デモ用に [`shelter-registration.procedure.md`](../templates/shelter-registration.procedure.md) も選択可） | 任意で Wallet から氏名・生年月日・被災前住所を引き出し。持病メモは `medical_officer` 限定暗号化 | `evacuee-pass-v1` (`dev.sorane.evacuee.1`) |
| **2（Phase 1）** | **罹災証明書 交付申請** | [`risai-shomei-field.procedure.md`](../templates/risai-shomei-field.procedure.md) | ① や Wallet から `full_name`, `birth_date`, `pre_disaster_address`, `contact_phone` を確認付きプリフィル。本人確認（マイナンバーカード / mDL）＋被害写真（E2EE Blob） | `risai-certificate-v1` (`dev.sorane.disaster-certificate.1`) |
| **3（Phase 2・実装済み）** | **被災者支援・減免申請（`disaster-relief-benefit-v1`）** | [`disaster-relief-benefit.procedure.md`](../templates/disaster-relief-benefit.procedure.md) | ② で交付された `risai-certificate-v1` を `accept_credentials` 付き添付欄から Wallet 引き出しして提出する循環デモ | （支援受付控え） |

### 5.3 エンドツーエンド操作シーケンス

```mermaid
sequenceDiagram
  autonumber
  participant User as 被災住民 (ブラウザ)
  participant Guide as 対話窓口 (/app/guide/)
  participant Wallet as Wallet Picker (DC API / 端末内 Vault)
  participant Relay as Send Relay (ゼロ知識)
  participant Staff as 自治体窓口 (/app/)

  User->>Guide: 窓口 URL を開く (初期表示は FAQ チャット・認証不要)
  Guide->>Guide: portal_id の owner + sha256 署名を検証
  User->>Guide: "台風で自宅が浸水した。避難所に行きたいし証明書も欲しい"
  Guide-->>User: スコープ内 FAQ カード + 要件確認カード (1〜2 問)
  User->>Guide: 要件回答 ("避難所を利用する" / "自宅に被害あり")
  Guide-->>User: 勧奨カード 2 件 (避難所チェックイン / 罹災証明書)

  User->>Guide: "避難所チェックインを申請する"
  Guide-->>User: 同一スレッドで項目入力カード + ライブ申請書プレビュー
  User->>Guide: "ウォレットから基本情報を引き出す"
  Guide-->>User: 開示確認カード (宛先コード・対象項目・目的摘要)
  User->>Wallet: 明示タップでオンデマンド解錠・最小開示
  Wallet-->>Guide: 氏名・生年月日・住所を返却
  Guide-->>User: 一括プリフィル確認カード -> 残項目入力 -> 最終確認
  User->>Guide: "内容を承認して暗号化送信"
  Guide->>Relay: COSE 暗号化封筒送信 (オフライン時は SPOT1: QR)
  Guide-->>User: 受付控え + "続けて罹災証明書へ (共通項目を引き継ぐ)"

  User->>Guide: "罹災証明書を申請する"
  Guide-->>User: 共通項目プリフィル確認 (氏名・生年月日・住所・電話)
  User->>Guide: 被害方式選択 + 被害写真添付 (E2EE Blob) + 承認送信
  Guide->>Relay: 暗号化 Blob + COSE 暗号化封筒送信
  Relay-->>Staff: 台帳回収・審査・罹災証明 VC 発行

  opt 証明書再利用の循環デモ (実装済み)
    Staff-->>Wallet: 交付済み risai-certificate-v1 を保管
    User->>Guide: 支援・減免申請の添付欄で "ウォレットの罹災証明を添付"
    Wallet-->>Guide: 最小開示の提示トークンを暗号化添付
  end
```

### 5.4 第 2 デモセット: Sorane Project 参加オンボーディング（`#demo=sorane-onboarding`）

防災デモに加え、`soraneSend` 自身のドッグフーディング兼実運用候補として、**Sorane Project 参加・オンボーディング窓口（`#demo=sorane-onboarding`）** を併設する。

- **包括的な Sorane Project FAQ（12 件）**: プロジェクト全体像・4 層リポジトリ構成・ライセンス／Clean-room 境界（[ADR-0001](https://github.com/sorane-dev/sorane/blob/main/docs/adr/0001-ecosystem-boundaries-and-docs-separation.md)）・セキュアコーディング基準（`SORANE-SEC-STD`）・PQC／暗号アジリティー・SLSA Build L3／SBOM／CBOM／VEX・`soraneSend`・`soraneSites`／`faq.sorane.dev`・`moji`／`mikaki`・参加フロー・個人番号非収集方針・GitHub 連携・Contributor VC の再利用まで、プロジェクトの設計書・規約を根拠に即答する。
- **手続きセット（2 本で VC 循環まで完結）**:
  1. **Sorane Project 参加登録・本人確認（[`sorane-contributor-onboarding.procedure.md`](../templates/sorane-contributor-onboarding.procedure.md)）**: マイナンバーカード（Wallet）から氏名・生年月日のみを最小開示（**12 桁の個人番号は番号法準拠で一切収集しない**）。さらに Step B としてチャット内から GitHub App OAuth PKCE による所有証明（`sorane.github.ownership.v1` `COSE_Sign1`、リレーが `omit_access_token: true` でトークンを破棄しブラウザ・主催者へ一切露出しない）を添付できる。実名情報は `membership_officer` 鍵で役割分離暗号化し、承認後に実名を含まない `sorane-contributor-v1` VC（`github_login`, `role`, `admitted_at`, `target_repos`）を交付する。
  2. **Sorane コミッタ権限・リリース署名鍵の登録申請（[`sorane-committer-key.procedure.md`](../templates/sorane-committer-key.procedure.md)）**: 交付済み `sorane-contributor-v1` VC を `accept_credentials` 添付欄から Wallet 引き出しして提出し、実名を再提出せずに SSH / ML-DSA-87 / `did:jwk` 公開鍵を登録申請する（`github_handle` は①からプリフィル）。

---

## 6. セキュリティ・プライバシー・アクセシビリティ不変条件

| # | 不変条件 | 内容 | 将来の形式検証候補 |
| --- | --- | --- | --- |
| 1 | **Closed-Scope Grounding** | チャットの FAQ 回答・手続き勧奨・宛先 DID は検証済み `ProcedurePortalV1` に含まれる要素のみに限定する。 | `DeliverySpec/ProcedurePortal.lean` |
| 2 | **Organizer Binding & Digest Pinning** | `portal_id` の `owner`・`digest` 検証および全 `form_ref` の署名者 `owner` 一致検証を必須とし、不一致時は fail-closed 拒否する。 | `DeliverySpec/ProcedurePortal.lean` |
| 3 | **Zero-Server PII During Triage & Drafting** | 相談発話・要件判定回答・未承認の申請書ドラフトは端末内メモリに閉じ、送信承認前に外部サーバーへ送らない。 | データフロー監査・E2E 検証 |
| 4 | **On-Demand Minimal Wallet Disclosure** | 初期表示で Passkey 解錠を要求しない。開示前確認カードで宛先・項目・法定根拠を明示し、マイナンバー要求時は既存 `validateStatutoryBasis` ガードを維持する。 | `DeliverySpec/ProcedurePortal.lean` |
| 5 | **Strict-CSP & Safe DOM Rendering** | 動的表示は `textContent` と DOM API のみを使用し、`innerHTML` を禁止する。外部リンクと電話番号は `safeExternalHttpUrl` / `safeTelHref` で検証する。 | 静的検査・CSP テスト |
| 6 | **Accessibility & Offline Continuity** | WCAG 2.1 AA / JIS X 8341-3:2016 AA 準拠（`aria-live`、文字サイズ切替、44px 以上のタップ領域、明確なフォーカスリング）。PWA キャッシュと `SPOT1:` QR でオフライン継続性を確保する。 | Playwright + axe-core 検証 |

---

## 7. 実装ロードマップと検証計画

### Phase 1: コア仕様 ＋ 防災デモ MVP（実装済み）

- `protocol/procedure-portal.ts`: `ProcedurePortalV1` スキーマ検証、署名・検証、`portal_id` 生成/照合、スコープ内 BM25F 検索、決定的 `eligibility` 判定、共通項目プリフィル抽出。
- `protocol/roster.ts` / `protocol/procedure-template.ts`: `accept_credentials` および `RosterCredentialAttachmentValue` の後方互換追加。
- `site/spot/wallet-picker.js`: `/lab/` のウォレット読出し・選択的開示ロジック共通化、および評価版限定の合成テストカード投入ヘルパ。
- `site/guide/`（ビルド出力 `dist/app/guide/`）: FAQ 寄せ単一チャット UI、6 種のインラインカード、ライブ申請書プレビュー、防災デモセット（`#demo=disaster-bcp`）。
- テスト:
  - 単体テスト `test/procedure-portal.test.mjs`（署名・改ざん拒否、`owner` 不一致拒否、閉世界検索、`eligibility` 判定、共通項目プリフィル、`accept_credentials` バリデーション）
  - Playwright E2E `test/browser/procedure-concierge.mjs`（相談 → 要件確認 → 勧奨 → Wallet 属性引き出し → 避難所チェックイン送信 → 共通項目引き継ぎ → 罹災証明書申請・添付・暗号化送信）

### Phase 2: 主催者ポータル発行 UI ＋ `sites` / OKFC 連携 ＋ VC 循環デモ（実装済み）

- [ADR-0003](https://github.com/sorane-dev/sorane/blob/main/docs/adr/0003-okfc-procedure-portal-and-ai-faq-pipeline.md) に基づき、FAQ 正本の編集・承認・深夜／リリース時再ビルド・未署名 `.okfc` 生成は `sites` 側へ委譲し、`send` 側は `faq_pack_ref` / `okfc_pack_ref`（SHA-256 検証付き）と署名 CLI（`scripts/pack-procedure-portal.mjs`）で取り込む。
- `sorane-dev/sites` 側で `/.well-known/sorane-portal.json` 配信、`_headers` / Cloudflare Workers `public-worker` の CORS/CORP パリティ、および Webhook 連動更新ワークフロー例（`docs/examples/portal-pointer-sync.yml`）を整備済み。
- `/app/` に、複数の受付手続きとカスタム FAQ を束ねた署名付き窓口 URL / QR 発行 UI を実装済み。
- 交付済み `risai-certificate-v1` VC を端末内 Wallet へ格納し、3 本目手続き（[`disaster-relief-benefit.procedure.md`](../templates/disaster-relief-benefit.procedure.md)）の `accept_credentials` 添付欄から引き出して提出する循環デモを実装済み。

### Phase 3: 端末内 AI 強化・モバイル SDK・形式検証（主要機能実装済み）

- 端末内 AI（`LanguageModel` / ML Kit / Apple Foundation Models）による自由文からの下書き候補抽出（確認カード必須）およびルールベース補助を実装済み。
- Android / iOS ネイティブアプリからの窓口ポータル閲覧・`delegated_departments` 検証・dCBOR `application_payload_cbor` 埋め込み／検証・Deep Link（App Links / Universal Links）連携を実装済み（iOS ネイティブ Digital Credentials 提示 `DigitalCredentialPresenter.swift` は Apple `IdentityDocumentServices` 権限付与待ち）。
- Lean 4 `DeliverySpec/ProcedurePortal.lean` による閉世界・主催者バインディング・最小開示定理の検証を実装済み。

---

## 8. 実装着手前の確認事項（決定済み）

以下 4 点はいずれも確定・反映済み。

| # | 論点 | 選択肢 | 確定方針 |
| --- | --- | --- | --- |
| 1 | 申請者向け対話窓口の URL パス | `/app/guide/` vs `/guide/` | **採用済み: `/app/guide/`**（既存の `/app/form/` と対になり、CSP・配信設定・PWA スコープを揃えやすい） |
| 2 | ポータル定義の配信エンドポイント | 既存 `/api/delivery/v1/forms/:id` 再利用 vs 専用 `/api/delivery/v1/portals/:id` 新設 | **採用済み: 既存 `/forms/:id` 再利用**（新設エンドポイント・KVS 変更なし。TS / Rust リレーの検証のみ `sorane-portal:` 対応に拡張） |
| 3 | 複数手続き間の宛先 DID | 同一主催者 DID 統一 vs 担当課別 DID への委任 | **採用済み: `delegated_departments` による担当課別 DID 委任**（期限・許可手続きスコープを検証、未指定時は同一主催者 DID に統一） |
| 4 | デモ環境でのテスト用 Wallet カード投入導線 | 評価版 UI 内に投入ボタンを用意 vs 外部ツール/事前インポートのみ | **採用済み: 評価版（`#demo=`）限定で「テスト用マイナンバーカード・交付済み罹災証明 VC を追加」ボタンを用意**（本番ポータルでは非表示） |
