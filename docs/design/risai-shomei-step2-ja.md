# 罹災証明書モデル実装・検証 設計書（Step 2）

> 位置づけ: Step 1（避難所BCPエッジボックス・オフライン運用・安否/配給管理）で確立したオフライン耐性・E2EE基盤の上に、自治体電子申請の中でも実務要件が複雑な **「罹災証明書交付申請・被害認定・住基照合・再調査再発行」** をエンドツーエンドで実装・検証する。

---

## 1. Step 2 で解消した実務ギャップ

| 実務要件 | Step 1 時点の制約 | Step 2 の実装 |
|---|---|---|
| 条件分岐フォーム（代理申請時の委任状、自己判定方式時の写真必須） | 全項目フラット表示。条件付き必須が表現不可 | `visible_when`（`equals` / `in`）宣言＋DAG循環検知＋非表示項目の必須スキップ |
| 同居世帯員の可変長リスト | 自由記述テキストのみ | `repeatable_group`（1階層上限・最大32行・サブフィールド型検証・CSV整形） |
| 被害状況写真の複数枚・高解像度添付 | インライン256 KiB上限・単一ファイルのみ | `storage_mode: blob`＋`max_files`（最大10枚・1枚最大20 MiB）E2EE Claim Check Blob |
| LGWAN 閉域網での住基台帳名寄せ | 申請データと住基CSVの突合CLIなし | `lgwan-reconcile.ts`＋`risai-reconcile.mjs`（`send-identity-match`による完全オフライン照合＋HITL分類） |
| 二次調査（再調査）による判定変更・差し替え再発行 | 手動で更新・失効・再発行を個別操作 | `createReinspectionSupersedeEvents`（`entry.updated` → 旧VC `entry.credential_revoked` → 新VC `entry.credential_issued` を単調HLCで原子的生成） |

---

## 2. アーキテクチャ

```mermaid
flowchart LR
  subgraph Applicant["被災住民（アカウント不要・Web/スマホ）"]
    Form["Spot v2 フォーム\nvisible_when / repeatable_group"]
    EncBlob["AES-256-GCM 端末内暗号化\n(最大10MB×6枚)"]
    EncEnv["COSE_Encrypt0 + 役割限定内側封筒\n(Blob鍵・SHA-256参照を内包)"]
  end

  subgraph Relay["DMZ リレー / Object Storage (ゼロ知識)"]
    BlobStore["暗号化Blob保管\n(PUT/GET + 受信者ACL)"]
    Inbox["受信トレイ\n(暗号化封筒のみ)"]
  end

  subgraph LGWAN["自治体 LGWAN 閉域網（完全オフライン可）"]
    PWA["自治体審査PWA\n(封筒復号・Blob復号検証・現地調査入力)"]
    Bundle[".sroster.cose\n(COSE暗号化オフラインバンドル)"]
    Reconcile["risai-reconcile.mjs\n+ send-client match-identity (Rust)"]
    Juki["住基台帳 CSV\n(GJS異体字・和暦・旧姓・住所揺らぎ)"]
    VC["罹災証明 VC 発行 / 再調査差し替え\n(SD-JWT / mdoc + Status List 失効)"]
  end

  Form --> EncBlob --> BlobStore
  Form --> EncEnv --> Inbox
  BlobStore --> PWA
  Inbox --> PWA
  PWA --> Bundle --> Reconcile
  Juki --> Reconcile
  Reconcile -->|auto_matched / hitl_review_required / unmatched| PWA
  PWA --> VC
```

---

## 3. 設計詳細

### 3.1 宣言的 `.procedure.md` 拡張（`protocol/roster.ts`, `protocol/procedure-template.ts`, `protocol/spot-intake.ts`）

- **`visible_when`（DAG 検証・Fail-Closed）**:
  - `RosterFieldCondition`: `{ field: string; equals?: string | number | boolean; in?: Array<string | number | boolean> }`
  - `validateRosterFieldConditions()` が参照先の存在確認・自己参照禁止・DFSによる循環参照検知を実施。
  - `.procedure.md` コンパイル時に `intake_fields` 単独で検証することで、申請者フォームが内部 `review_fields` を誤参照することを構造的に防止。
  - `validateRosterValues()` および Web UI（`syncFieldVisibility`・チャットモード・確認画面）は非表示項目の `required` を自動スキップし、不要な値が封筒に混入しないよう除去する。
- **`repeatable_group`（1階層制限）**:
  - `subfields`（1〜8項目）と `max_items`（1〜32行）を定義可能。
  - ネストされた `repeatable_group` および `restricted` サブフィールドを禁止し、複雑化と暗号境界の曖昧化を防止。
- **E2EE Claim Check Blob（`storage_mode: 'blob'`, `max_files`）**:
  - 申請者端末が `uploadSpotAttachmentBlob()` で各写真にランダムな 256-bit DEK と 96-bit IV を生成し AES-256-GCM で暗号化。
  - 一時署名鍵（アカウント不要）でリレーの `/blobs/presign-upload`（未構成時は `/blobs/:blob_id` へ自動フォールバック）に暗号文のみをアップロードし、受信者 `keyHashFromDid(receiverDid)` のみアクセス許可する ACL を付与。
  - 復号鍵（`blob_key`, `blob_iv`）と平文ダイジェスト（`plain_sha256`）を含む `RosterBlobFileValue` を COSE 暗号化 Spot v2 封筒に格納して送信。
  - 自治体側は `downloadSpotAttachmentBlob()` で復号・暗号文/平文二重 SHA-256 検証・マジックバイト安全性検査（`assessAttachmentSafety`）を通過した場合のみ保存を許可。

### 3.2 オフライン LGWAN 住基台帳照合（`protocol/lgwan-reconcile.ts`, `scripts/risai-reconcile.mjs`）

- 外部ネットワーク遮断環境（LGWAN / 閉域PC）で `.sroster.cose`（COSE暗号化名簿バンドル）と住基台帳CSVを入力し、Rust製 `crates/send-identity-match`（`send-client match-identity`）で照合する。
- **厳格な Fail-Closed HITL 分類基準**:
  - `auto_matched`: 候補が**一意（1件）**、かつ `has_exact_core === true`、かつ全属性に `ReviewReason` が **0件**、かつ住所が `different` でない場合のみ。
  - `hitl_review_required`: GJS 異体字（`髙橋↔高橋`）・旧姓・和暦/部分日付・住所表記揺れ・複数候補ヒットのいずれかがある場合、**決して自動確定せず**、理由コード付きの職員確認ワークシート CSV（CSV数式インジェクション中和済み）を出力。
  - `unmatched`: 候補0件（転入直後・表記誤り等として窓口確認へ）。
- CLI 標準出力には PII を一切含まない集計サマリー JSON（`total_entries`, `auto_matched`, `hitl_review_required`, `unmatched`, `review_reason_counts`）のみを表示。

### 3.3 再調査（二次調査）差し替え再発行（`createReinspectionSupersedeEvents`）

- 一次判定（例: `半壊`）で発行済みの罹災証明 VC に対し、再調査で判定が変更（例: `大規模半壊`）された場合、単調増加 HLC で以下の 3 種の署名付き CRDT イベントを一貫生成する:
  1. `entry.updated`: `damage_level`, `inspection_round`, `reinspection_reason`, `inspection_date`, `certificate_no` 等を更新
  2. `entry.credential_revoked`: 既存アクティブ VC に `reason: 'superseded_by_reinspection'` を記録（Status List 更新対象として失効）
  3. `entry.credential_issued`: 新しい被害程度を反映した再発行 VC を登録

---

## 4. 検証項目（`test/risai-shomei-step2.test.mjs`）

1. `docs/templates/risai-shomei-field.procedure.md` のパース・コンパイル・SpotFormV2 ワイヤ往復整合性、`visible_when` 非表示必須スキップ＆DAG循環拒否、`repeatable_group` 検証＆CSV出力。
2. 大容量複数写真（400 KiB × 2 枚 > インライン 256 KiB 上限）の E2EE Blob アップロード → Spot v2 封筒送受信 → 自治体側復号＆SHA-256検証、リレー上の暗号文非露出確認、および改ざん検知（Fail-Closed）。
3. 実バイナリ `send-client match-identity` を用いたオフライン住基CSV照合（完全一致 `auto_matched`、GJS異体字 `髙橋↔高橋` / 旧姓 / 住所揺らぎ `hitl_review_required`、未登録 `unmatched`）と CLI スクリプト `scripts/risai-reconcile.mjs` の暗号化 `.sroster.cose` バンドル実行検証。
4. 罹災証明 SD-JWT VC の一次発行（`半壊`）→ 再調査差し替え（`大規模半壊`）→ 旧 VC `revoked`・新 VC `active` のマテリアライズ検証。
