# 名簿管理・QR 調製・VC 発行・AI 補助 設計書

[English](roster-management.md) · **日本語**

> **ステータス**: M1〜M4・案 E Stage 2（S3 Snapshot 同期）・Lean 4 形式仕様（[`DeliverySpec/Roster.lean`](../formal/delivery/DeliverySpec/Roster.lean) 15 定理）実装済み（`protocol/roster.ts`・`protocol/spot-intake.ts` v2・`site/spot/` v2・`site/app/roster-ui.js`・`protocol/mdoc-issuer.ts`・`mcp/roster-tools.ts`・Profile E スコープ拡張）
> **優先方針**: QR 起点の名簿調製（避難者名簿・参加者名簿等）を先行して厚く作り込みつつ、社員名簿・社員証 VC 発行等とも共有できる共通基盤（`RosterCore`）を整備する。VC 形式は **ISO mdoc 優先（SD-JWT VC 両対応）**、運用形態は **AI エージェント補助（MCP + Profile E 委任）** を並行整備する。
> **関連ドキュメント**: [DID 管理モデル・Social Graph 設計書](did-management-and-social-graph-ja.md) / [KVS バックエンド・Immutable コンテナ設計書](kvs-stateless-containers-ja.md) / [利用者別 S3 と大容量転送](custom-s3-storage-ja.md) / [OID4VP / ISO 18013-5 mdoc](oid4vp-mdoc-dc-api.md) / [エージェント委任・CLI・MCP 設計書](agent-delegation-and-mcp-ja.md) / [アプリ内ガイドと AI アシスタントの設計](ai-assistant-and-byoai-ja.md)

---

## 1. 背景と目的

soraneSend はすでに以下の個別要素を備えている。

- **Social Graph / `ContactVault`**（[`protocol/social-graph.ts`](../../protocol/social-graph.ts)）: 3 層 `did:jwk`、複数回招待（`max_uses > 1` → `channel.invite-upgrade`）、5 状態 Join-Semilattice 同期、`role_restricted` 鍵スコープ。
- **soraneSpot**（[`protocol/spot-intake.ts`](../../protocol/spot-intake.ts), [`site/spot/`](../../site/spot/index.html)）: 署名付き帳票、COSE 暗号化回答、オフライン Base45 QR（`SPOT1:`）、数式インジェクション対策付き CSV 出力。
- **OpenID4VC / mdoc**（[`protocol/oid4vp-mdoc.ts`](../../protocol/oid4vp-mdoc.ts), [`deploy/oid4vci-wallet/`](../../deploy/oid4vci-wallet/README.md), [`deploy/oid4vp-verifier/`](../../deploy/oid4vp-verifier/server.mjs)）: OIDF HAIP 1.0 適合確認済みの mdoc Wallet と mdoc Verifier（Status List / Identifier List 失効検証を含む）。
- **AI エージェント委任 / MCP**（[`mcp/server.ts`](../../mcp/server.ts), [`protocol/agent-delegation.ts`](../../protocol/agent-delegation.ts)）: Profile E 委任スコープ動的制御、秘密鍵分離、untrusted data 隔離、Draft → Passkey HITL 承認。

一方で、これらを「**名簿（Roster）を安全かつ効率的に調製し、資格証明（VC）を発行・失効・検証し、対象者へ連絡する**」という実務フローに束ねる上位概念と主催者 UI が不足している。本設計書では、避難者名簿・イベント参加者名簿の QR 調製を最初の重点ターゲットとしつつ、社員名簿・社員証 VC 発行へシームレスに拡張できる共通基盤を定義する。

### 設計原則
1. **Local-First / オフライン継続**: 災害時や電波不良の会場でも、受付・復号・仮登載・重複検知・QR による受渡しが端末ローカルで完結すること。
2. **ゼロ知識ストレージと列レベル権限分離**: リレーや外部ストレージは暗号文のみを扱い、さらに機微列（持病・アレルギー・マイナンバー等）は `role_restricted` 鍵で一般スタッフからも分離復号すること。
3. **Contact / Channel と Roster の疎結合**: アカウントレスの一時申請者（避難者・単発参加者）と継続チャネル保有者（社員・住民）を同一の名簿モデルで扱えること。
4. **mdoc 優先・SD-JWT 拡張可能な発行抽象**: 最初は ISO 18013-5 mdoc（`mso_mdoc`）を完全実装し、同一の `CredentialTemplate` 抽象で SD-JWT VC を後から追加できること。
5. **AI 補助の厳格な安全境界**: AI エージェントは設計補助・名寄せ・トリアージ・集計・発行バッチ下書きを担い、確定・署名・失効・機微列復号・一斉送信は Profile E + HITL 承認なしに実行できないこと。

---

## 2. 共通データモデル（`RosterCore`）

既存の `Contact`（個人・組織エンティティ）および `Channel`（Pairwise 通信路）を直接肥大化させず、上位に **`Roster`（名簿）** と **`RosterEntry`（名簿行）** を置く 3 層構造とする。

```mermaid
erDiagram
    Roster ||--o{ RosterField : defines
    Roster ||--o{ RosterEntry : contains
    Roster ||--o{ CredentialTemplate : configures
    Roster ||--o{ RosterEvent : records
    RosterEntry }o--o| Contact : "links (optional)"
    RosterEntry }o--o| Channel : "upgrades (optional)"
    RosterEntry ||--o{ IssuedCredentialRef : holds
```

### 2.1 `Roster`（名簿定義）
```text
Roster {
  schema: "sorane.roster.v1"
  roster_id: string                        // UUID / ULID
  template_kind: "evacuee" | "attendee" | "employee" | "custom"
  title: string
  owner_anchor_did: string                 // 主催者・組織の固定 Anchor DID
  intake_channel_did?: string              // QR 受付用ランデブー DID (Invite max_uses=N)
  fields: RosterField[]                    // 型付き項目定義 + sensitivity / allowed_roles
  status_machine: RosterStatusDef[]        // 例: pending -> admitted -> checked_out -> removed
  retention_policy: {
    expires_at?: number                    // 自動廃棄予定時刻 (unix sec)
    crypto_shred_key_id: string            // 名簿専用 DEK 識別子（廃棄時は鍵破棄）
  }
  credential_templates: CredentialTemplate[]
  staff_roles: Record<string, string[]>    // role -> 許可スタッフ DID / 公開鍵一覧
  created_at: number
  updated_at: number
}
```

### 2.2 `RosterField`（型付き項目＋列レベル保護）
```text
RosterField {
  id: string                               // ^[a-z][a-z0-9_]{0,31}$
  label: string
  type: "text" | "textarea" | "select" | "multiselect" | "boolean" | "number" | "date"
  options?: string[]                       // select / multiselect 用
  required: boolean
  sensitivity: "general" | "restricted"    // restricted は allowed_roles 鍵で分離暗号化
  allowed_roles?: string[]                 // 例: ["medical_officer"], ["pii_officer"]
  oid4vp_claim_hint?: {                    // OID4VP 自動入力マッピング
    doctype?: string
    namespace?: string
    element?: string
    sd_jwt_claim?: string
  }
  dedup_key?: boolean                      // 名寄せ用ブラインドハッシュ算出対象
  export_mask?: "none" | "partial" | "omit" // CSV 出力時の既定マスク方針
}
```

### 2.3 `RosterEntry`（名簿行）と状態遷移
```text
RosterEntry {
  entry_id: string                         // 名簿内一意 ID
  roster_id: string
  contact_id?: string                      // 既存 ContactVault との紐づけ（任意）
  channel_id?: string                      // Pairwise 昇格済みチャネル（任意）
  reply_target?: { did: string; manifest_seq?: number } // 双方向返信・VC 配布先
  trust_level: "self_asserted" | "staff_verified" | "vc_attested"
  status: "pending" | "active" | "temporarily_away" | "checked_out" | "removed"
  household_id?: string                    // 世帯・グループ単位の紐づけ
  proxy_by?: { entry_id?: string; staff_did?: string; relation?: string }
  general_values: Record<string, unknown>  // 一般列（名簿一般 DEK で保護）
  restricted_envelopes: Record<string, string> // role -> COSE 暗号文（機微列）
  dedup_digests: string[]                  // 名簿固有ソルト付き HMAC-SHA256（重複候補検知用）
  checkins: CheckinRecord[]                // 入場・配給・安否確認の打刻履歴
  issued_credentials: IssuedCredentialRef[] // 発行済み VC と Status List index
  source_envelope_id?: string              // 初回 soraneSpot 封筒 ID
  created_at: number
  updated_at: number
}
```

### 2.4 複数端末同期のための状態機械（CRDT）
複数スタッフ端末（避難所入口 A/B、人事担当者複数名）がオフライン併用で編集しても収束するよう、[`SocialGraph.lean`](../formal/delivery/DeliverySpec/SocialGraph.lean) の Join-Semilattice 設計を踏襲する。

- **変更はすべて署名付き追記イベント（`RosterEvent`）**として記録（`entry.created` / `entry.updated` / `entry.status_changed` / `entry.checkin` / `entry.credential_issued` / `entry.credential_revoked` / `entry.merged` / `entry.removed`）。
- **ライフサイクル状態の単調マージ（Removal Wins）**: `removed` は不可逆な終端状態とし、オフライン端末の古い `active` で復活しない。一方、`active ⇄ temporarily_away` のような現場の一時状態は直交 LWW フラグ（または Lamport 時刻付き LWW）で可逆切替する。
- **属性値の競合解決**: フィールド単位の LWW（`(hlc_timestamp, actor_did)` 辞書順タイブレーク）。`vc_attested` 由来フィールドを `self_asserted` が上書きする場合は確認フラグを立てる。

---

## 3. 名簿同期の保存先アーキテクチャ（Pros / Cons 比較）

名簿本体および `RosterEvent`（差分イベントログ）を複数端末・複数スタッフ間でどのように保存・同期するかは、運用コスト・オフライン耐性・データ主権・リレー改修範囲に直結する重要判断である。soraneSend の既存インフラを踏まえ、**5 つの選択肢**の Pros / Cons を整理する。

### 3.1 候補一覧と詳細評価

#### 案 A: 端末ローカル（IndexedDB / SQLite）＋ 手動オフライン同期（QR / 暗号化ファイル）
- **仕組み**: 各端末のローカル DB のみを正とし、同期は暗号化差分ファイル（`.sroster`）の受け渡し、USB/AirDrop、またはスタッフ間 QR スキャンで行う。
- **Pros**:
  - サーバー・クラウド依存ゼロ。完全オフライン（大規模停電・通信途絶）でも 100% 動作。
  - リレー改修不要、ランニングコストゼロ。
  - 外部へのメタデータ露出が一切ない。
- **Cons**:
  - スタッフ端末が 3 台以上になると手動マージが煩雑で、リアルタイムな人数・二重受給チェックができない。
  - 端末紛失・破損時のデータ消失リスクが高い（明示的バックアップ運用が必須）。
  - MCP / AI エージェント（リモート実行）との連携がしにくい。

#### 案 B: Send リレー既存の COSE 封筒（Inbox / Profile C Threads）経由のイベント配信
- **仕組み**: 名簿スタッフ全員を参加者とする名簿専用チャネル（`org_duty` マルチキャスト鍵、またはスタッフ間の Pairwise 配送）上で、`RosterEvent` を通常の COSE 封筒（`sdd1:`）として送受信する。各端末は Inbox を回収してローカル DB に CRDT 適用する。
- **Pros**:
  - **既存リレー（Cloudflare / 5 クラウド KVS / SQLite）を一切改修せずに即座に動く**。
  - 完全 E2EE・ゼロ知識（リレーは封筒の中身も名簿構造も見えない）。
  - リレーの Push 通知（Web Push / WebSocket）で準リアルタイム同期が可能。
  - 既存 Profile E（MCP・監査ログ）との親和性が高い。
- **Cons**:
  - **Inbox クォータ制約**: 現行リレーの Inbox 上限（256 件）および TTL 期限があり、数千人規模の名簿全件や長期イベント履歴を Inbox だけに置けない（定期的なスナップショット圧縮や外部保管が別途必要）。
  - **新規参加スタッフへのキャッチアップ**: 途中から着任した交代スタッフへ過去イベント全件を再送する仕組み（既存スタッフ端末からのスナップショット転送）が必要。
  - スタッフ数 $M$ に対して個別封筒を送る場合、送信コストが $O(M)$（`org_duty` 共通バケットなら $O(1)$ だがバケット肥大化に注意）。

#### 案 C: 利用者別 S3 / オブジェクトストレージ（[custom-s3-storage-ja.md](custom-s3-storage-ja.md)）への暗号化保存
- **仕組み**: 組織・主催者が登録した非公開 S3 互換バケット（AWS S3 / GCS / R2 / さくらオブジェクトストレージ等）に、名簿の暗号化スナップショット（`snapshot-<seq>.cose`）と追記イベントチャンク（`events/<actor>/<hlc>.cose`）を保存する。
- **Pros**:
  - **大規模・長期保管に強い**: 数万名規模の名簿・顔写真ハッシュ・監査履歴を低コストで保持でき、Inbox 上限（256 件）や TTL に縛られない。
  - **データ主権の確保**: 自治体・企業が自組織管理の S3 バケット（ガバメントクラウドや国内リージョン等）を指定でき、soraneSend 運営側へデータを預けずに済む。
  - **交代スタッフの途中参加が容易**: バケット上の最新スナップショット＋差分チャンクを Pull するだけで即座に同期完了。
  - 既存の S3 連携（Presigned URL + チャンク AEAD）とバケット Lifecycle（自動削除）を活用できる。
- **Cons**:
  - **導入ハードル**: 小規模イベントや突発的な災害現場で「まず S3 バケットを用意して登録する」のは初回 UX として重い（既定の共用ストレージ fallback が必要）。
  - **一覧・排他制御の弱さ**: S3 は強い条件付き CAS やリアルタイム Push に向かず、複数端末が同時書込する場合は「アクター別プレフィックスへ追記（衝突なし）＋定期コンパクション」の設計が必要。
  - ポーリング遅延が発生しやすい（リアルタイム通知は別途リレー Push と組み合わせる必要がある）。

#### 案 D: リレー KVS（[kvs-stateless-containers-ja.md](kvs-stateless-containers-ja.md) / DO SQLite）に名簿専用同期 API を新設
- **仕組み**: リレーに `/api/delivery/v1/rosters/:roster_id/events` のような暗号化追記ログ／CAS 同期 API を新設し、既存の `KvBackend`（Firestore / DynamoDB / Valkey / OCI NoSQL / Cosmos DB / DO SQLite）へ暗号化イベントを格納する。
- **Pros**:
  - **リアルタイム性・整合性が最も高い**: `KvBackend` の Partition Range 取得と条件付き更新（CAS）により、複数スタッフの同時編集・途中参加キャッチアップ・WebSocket/Push 通知が最もクリーンに動く。
  - ユーザー側で S3 を用意する手間がゼロ（アカウント作成だけで即座に複数端末同期）。
  - TTL による自動失効やレート制限をリレー側で統一制御できる。
- **Cons**:
  - **リレー実装・運用コスト増**: TS（Worker / Node）・Rust（Axum）・OpenAPI・Lean 4 モデル・5 クラウド KVS スキーマのすべてに新規エンドポイントと認可設計を追加する必要がある。
  - **リレー側の責務とコスト増大**: 「短命な配送リレー（DTN）」という soraneSend の軽量原則から外れ、長期的な名簿データ保持（バックアップ・容量課金・削除要請対応）の責務をリレー運用者が負うことになる。
  - KVS の 1 アイテムサイズ上限（Firestore 1 MiB / DynamoDB 400 KiB 等）を意識したチャンク分割が必要。

#### 案 E: ハイブリッド（Local-First ＋ 用途・フェーズ別バックエンド選択）
- **仕組み**: すべての名簿操作は **端末ローカル（IndexedDB / SQLite）の `RosterEvent` CRDT ストアを唯一の正（Single Source of Truth）** として設計し、同期トランスポートをプラガブルな `RosterSyncAdapter` として抽象化する。
  1. **Offline / Local Adapter（常時有効・ベースライン）**: 端末内 IndexedDB/SQLite ＋ 暗号化差分ファイル / QR エクスポート・インポート。
  2. **Relay Envelope Adapter（ゼロ設定の即時同期）**: 小〜中規模の避難所・イベント（数十〜数百名）やリアルタイム打刻通知は、既存リレーの COSE 封筒（案 B）で差分イベントを即時伝播。
  3. **Custom S3 Snapshot Adapter（大規模・長期・データ主権向け）**: 数千名超の名簿、社員名簿の長期運用、交代スタッフの途中参加、組織のデータ主権要件がある場合は、利用者別 S3（案 C）へ暗号化スナップショット＆追記チャンクを自動退避・同期。

### 3.2 比較マトリクス

| 評価軸 | 案 A: ローカルのみ | 案 B: リレー封筒 | 案 C: 利用者別 S3 | 案 D: リレー KVS 新設 | **案 E: ハイブリッド（推奨）** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **完全オフライン耐性** | ◎ | ○（ローカル併用時） | ○（ローカル併用時） | ○（ローカル併用時） | **◎（Local-First 前提）** |
| **初回導入の手軽さ（ゼロ設定）** | ◎ | ◎ | △（バケット設定要） | ◎ | **◎（B で即開始可）** |
| **リアルタイム同期・通知** | × | ○（Push/WS 活用） | △（ポーリング） | ◎ | **○（B で通知＋C で補完）** |
| **大規模（数千〜数万名）・長期保管** | ○ | ×（Inbox 256 件上限） | ◎ | ○（KVS 容量課金） | **◎（C に自動オフロード）** |
| **データ主権（自組織保管）** | ◎ | △（リレー一時通過） | ◎ | ×（リレー保持） | **◎（C 選択で完全自前）** |
| **ゼロ知識（PII 非露出）** | ◎ | ◎ | ◎ | ◎（メタデータのみ露出） | **◎** |
| **既存リレー改修コスト** | **なし** | **なし** | **極小**（既存 S3 API 活用） | **大**（TS/Rust/KVS/OpenAPI） | **極小（段階導入可）** |
| **途中参加スタッフの同期** | △（手動渡し） | △（既存端末から再送） | ◎ | ◎ | **◎（C 併用時）** |

### 3.3 推奨方針と段階導入

**案 E（Local-First ＋ `RosterSyncAdapter` 抽象）** を推奨する。

1. **M1〜M2（初期実装）**: **Local（IndexedDB/SQLite + ファイル/QR）＋ Relay Envelope Adapter（案 B）** で実装する。リレー改修ゼロのまま、オフライン連続 QR 受付と複数スタッフ端末間の準リアルタイム同期を最短で実現できる。
2. **M3 以降（社員名簿・大規模避難所対応）**: **Custom S3 Snapshot Adapter（案 C）** を追加する。Inbox 上限（256 件）を超える大規模名簿や長期運用の社員名簿は、スナップショットと追記チャンクを S3（または共用 Blob）へ逃がし、リレー封筒は「最新スナップショットのポインタ通知」だけを担う（既存の Claim Check パターンと同一構造）。
3. **案 D（リレー KVS 専用 API）の採否判断**: 案 B + 案 C で実用上のボトルネック（例：10 台以上の端末が秒間数十件のチェックインを同時打刻する大規模イベントでの競合・遅延）が顕在化した場合にのみ、オプションプロファイルとして検討する。これにより、soraneSend リレーの「軽量・ステートレス・DTN」という美点を損なわずに済む。

---

## 4. 先行機能：QR 起点の名簿調製（`soraneSpot v2`）

現行 [`protocol/spot-intake.ts`](../../protocol/spot-intake.ts)（`sorane.spot.form.v1`）を拡張し、`sorane.spot.form.v2` を定義する（`v1` フォームの復号互換は維持）。

### 4.1 現行 `v1` からの拡張点
| 項目 | `sorane.spot.form.v1`（現行） | `sorane.spot.form.v2`（強化案） |
| :--- | :--- | :--- |
| 通信方向 | 一方通行（申請者は毎回使い捨て鍵） | **任意双方向**（申請者の Pairwise DID / Manifest または受領鍵を添付し `invite-upgrade` 可能） |
| フィールド | 文字列のみ・最大 8 項目 | **型付き**（選択/複数選択/真偽/数値/日付/テキスト）・上限緩和（QR 収容範囲内で最大 24 項目、大容量フォームは Manifest/URL 参照併用） |
| 機微情報保護 | 全項目を単一の受信者鍵で暗号化 | **列レベル分離暗号化**（一般列は一般受付鍵、要配慮/機微列は `role_restricted` 鍵で別ラップ） |
| 本人確認 | 手入力のみ（`self_asserted`） | **OID4VP 自動入力オプション**（mdoc/mDL から選択的開示 → `vc_attested` 付与） |
| 世帯・代理 | なし | **`household_id` / `proxy_by` 対応**（家族まとめ登録・スタッフ代理入力） |
| 現場受付 UX | 申請者側ページのみ（主催者 UI なし） | **主催者側「名簿タブ」**（フォーム作成・招待 QR 生成・連続カメラ QR スキャン・重複警告・状態更新・マスキング CSV） |

### 4.2 受付〜名簿登載〜VC 配布シーケンス（避難者・参加者名簿）

```mermaid
sequenceDiagram
    autonumber
    participant Staff as 主催者・受付スタッフ (Web PWA / 端末)
    participant Relay as Send Relay (オンライン時のみ)
    participant User as 避難者・参加者 (ブラウザ / ウォレット)

    Staff->>Staff: 1. テンプレートから名簿 & Spot v2 招待 QR 生成 (Anchor 署名付き)
    Note over Staff,User: 掲示板・受付机に招待 QR を掲示
    User->>User: 2. QR 読取 → 署名検証 → 入力 (任意で OID4VP mdoc 自動入力)
    User->>User: 3. 一般列と機微列(role_restricted)を分離暗号化 + 任意で返信先 DID 添付
    alt オンライン
        User->>Relay: 4a. COSE 封筒を /submit
        Relay-->>Staff: 4a'. Inbox 回収 & ローカル復号
    else オフライン (災害時・圏外)
        User->>Staff: 4b. 暗号化回答 QR (SPOT1:) を提示 → スタッフ端末で連続スキャン復号
    end
    Staff->>Staff: 5. 重複チェック (dedup_digests) & 名簿仮登載 / 承認 (RosterEvent 記録)
    opt VC 発行有効時
        Staff->>User: 6. 避難者証 / 参加証 mdoc を OID4VCI Offer (Send 封筒 or 対面 QR) で交付
    end
```

### 4.3 プリセットテンプレート例
- **避難者名簿 (`evacuee`)**: 氏名・フリガナ・生年月日・世帯人数・連絡先（一般列）＋ 持病/服薬・アレルギー・要介護/妊産婦/乳幼児配慮事項（`restricted: ["medical_officer"]`）。状態：`pending → admitted → temporarily_away → checked_out → removed`。
- **イベント参加者名簿 (`attendee`)**: 氏名・所属・メール/Send DID・参加区分（一般列）＋ 配慮事項/緊急連絡先（`restricted: ["organizer_admin"]`）。状態：`pending → registered → checked_in → checked_out → cancelled`。
- **社員名簿 (`employee`)**: 社員番号・氏名・部署・役職・入社日・業務用 DID（一般列）＋ マイナンバー・緊急連絡先・健康情報（`restricted: ["pii_officer"]`）。状態：`onboarding → active → leave → retired`。

---

## 5. 名簿連動の VC 発行・失効・検証（ISO mdoc 優先・SD-JWT 両対応）

### 5.1 `CredentialTemplate` 抽象とフォーマット両対応
名簿スキーマから VC への変換をフォーマット非依存の `CredentialTemplate` で定義し、アダプタ層で出力形式を切り替える。

```text
CredentialTemplate {
  template_id: string
  formats: ("mso_mdoc" | "dc+sd-jwt")[]    // 初期実装は mso_mdoc 優先
  mdoc?: {
    doctype: string                        // 例: "dev.sorane.evacuee.1", "dev.sorane.employee.1"
    namespace: string                      // 例: "dev.sorane.evacuee.1"
    validity_days: number
    claim_map: Record<string, string>      // elementIdentifier -> roster field id
  }
  sd_jwt?: {                               // 後続拡張ポイント
    vct: string
    claim_map: Record<string, string>
  }
  status_list_url?: string                 // Token Status List / Identifier List URI
  auto_revoke_on_statuses: string[]        // 例: ["checked_out", "removed", "retired"]
}
```

### 5.2 発行鍵（IACA / DS）と交付経路
1. **署名鍵（IACA → Document Signer）**:
   - 既存の [`protocol/oid4vp-mdoc.ts`](../../protocol/oid4vp-mdoc.ts) が検証する ISO 18013-5 MSO + X.509 DS 証明書チェーンをそのまま生成する `protocol/mdoc-issuer.ts` を実装する。
   - 小規模・評価・現場完結モードでは主催者端末/ローカル CLI で DS 鍵を保持、本番組織運用では専用 Issuer サービス / KMS（HSM）へ委譲できる `MdocSigner` インターフェースとする。
2. **交付経路**:
   - **経路 1（オンライン標準・外部ウォレット互換）**: 名簿行から **OID4VCI 1.0 Pre-Authorized Code Credential Offer** を生成し、① 対象者の Pairwise チャネルへ E2EE 封筒で直送、または ② 受付画面に QR 表示。既存の [`deploy/oid4vci-wallet`](../../deploy/oid4vci-wallet/README.md) や外部 HAIP 1.0 準拠ウォレットで Holder 鍵バインド付きで受領する。
   - **経路 2（オフライン現場フォールバック）**: 通信途絶下の避難所等では、主催者端末が申請者の提示した公開鍵 QR に対してローカルで mdoc を署名生成し、QR / ローカルファイルで手交する。オンライン復帰後に Status List へ登録・同期する。
3. **自動失効とチェックイン閉ループ**:
   - 名簿行のステータスが `auto_revoke_on_statuses`（退所・退職・抹消等）へ遷移すると、紐づく `status_list_index` を失効状態に更新し Status List を再署名公開する（既存 [`deploy/oid4vp-verifier/server.mjs`](../../deploy/oid4vp-verifier/server.mjs) がそのまま検証・拒否できる）。
   - 発行済み mdoc を現場で OID4VP 提示すると、検証成功と同時に名簿行へ `entry.checkin`（入場・物資配給・安否確認）を打刻し、二重受給や未確認者の抽出を自動化する。

---

## 6. AI エージェント補助（MCP + Profile E 委任）

既存の [`mcp/server.ts`](../../mcp/server.ts) と Profile E 委任モデル（[`protocol/agent-delegation.ts`](../../protocol/agent-delegation.ts)）に名簿管理ツール群を統合し、現場・管理者の負荷を劇的に下げる。

### 6.1 Profile E 新規スコープと安全境界
| スコープ | 許可操作 | PII / 機微列アクセス | HITL 承認 |
| :--- | :--- | :--- | :---: |
| `roster:read_summary` | 名簿スキーマ・人数・属性別集計・チェックイン率の取得 | **なし（統計のみ）** | 不要 |
| `roster:read_general` | 一般列の閲覧・検索・重複候補検知・記入不備チェック | 一般列のみ（`restricted` 列は暗号文のまま不可視） | 不要 |
| `roster:draft` | フォーム設計案・名寄せ統合案・VC 一括発行バッチ案・一斉連絡文面の**下書き作成** | 一般列のみ | 不要 |
| `roster:commit` | フォーム公開・名簿確定・ステータス変更・**mdoc 署名発行・失効**・一斉送信 | 対象操作のみ | **必須（Passkey HITL）** |

- **間接プロンプトインジェクション対策**: QR フォームから外部申請者が入力した自由記述値は、既存の `send_open_envelope` と同様にすべて `untrusted_external_input` として明示的に境界マークする。さらに `roster:draft` で作られた下書きは必ず人間が確認・署名（`ApprovalAttestation`）してから `roster:commit` で実行されるため、悪意ある入力文言で勝手に VC 発行や一斉送信が起きない。
- **機微列の LLM 非露出**: `restricted` 列（持病・マイナンバー等）は MCP サーバー側で復号せず、AI には「要配慮フラグあり（件数）」のような非機微メタデータのみを渡す。

### 6.2 実装済み MCP ツール群（[`mcp/roster-tools.ts`](../../mcp/roster-tools.ts)）
1. `roster_draft_form`: 自然言語の要件（例：「小学校避難所向け・要配慮者対応・世帯登録あり」）から `Roster` / `SpotForm v2` / `CredentialTemplate` の JSON 下書きを生成。
2. `roster_summarize`: 避難者数・世帯数・要配慮フラグ件数・チェックイン進捗・引き継ぎレポートを生成（`roster:read_summary` のみで動作）。
3. `roster_triage_entries`: 新着申請の記入漏れ・表記揺れ・重複候補（ブラインド HMAC `dedup_digests` 一致に加え、`crates/send-identity-match` 経由で GJS 異体字・和暦/西暦・かな長音・住所の表記揺らぎを検出し `VariantCharacter` 等のレビュー理由を付与）を抽出し、修正・名寄せ提案リストを作成。
4. `roster_reconcile_subject`: OID4VP（mDL / マイナンバーカード等）で提示された属性レコードを `send-identity-match`（`send-client match-identity` ブリッジ）で名簿と突合し、PII を含まない `exact` / `hitl_review_required` 判定を返却（異体字や旧姓一致時は自動発行せず HITL レビューへ回す）。
5. `roster_draft_vc_batch`: 承認済み・未発行の名簿行を抽出し、mdoc / SD-JWT VC 発行対象とクレーム一覧のバッチ下書き（`draft_id`）を作成。
6. `roster_commit_draft`: Passkey HITL 承認済みの `draft_id` のみを実行（フォーム公開・名簿更新・VC 発行・失効等）。

> 注: 設計初期に検討していた `roster_draft_broadcast` は MCP ツールとしては未実装であり、一斉通知機能は Web PWA 名簿 UI（[`site/app/roster-ui.js`](../../site/app/roster-ui.js)）側で実装している。

---

## 7. 形式検証（Lean 4）で検証済みの不変条件

[`docs/formal/delivery/DeliverySpec/Roster.lean`](../formal/delivery/DeliverySpec/Roster.lean) に 16 定理（zero-`sorry` / zero-`axiom`）を実装済みである（[Lean 4 仕様一覧](../formal/delivery/README-ja.md)）：

1. **列レベル非干渉・マスク CSV 非漏えい**: `restricted_field_excludes_unauthorized_roles` / `restricted_field_empty_roles_fail_closed` / `masked_csv_excludes_restricted_without_decrypt`
2. **CRDT 収束と抹消優先**: `removed_entry_never_revives` / `rosterLifecycleJoin_idempotent` / `rosterLifecycleJoin_comm` / `rosterLifecycleJoin_assoc` / `rosterLifecycleJoin_removal_wins_left` / `rosterLifecycleJoin_removal_wins_right`
3. **VC 発行・自動失効整合**: `removed_entry_cannot_issue_credential` / `auto_revoke_status_blocks_issuance` / `auto_revoke_status_marks_status_list_revoked`
4. **ハイブリッド参照 QR ダイジェスト検証**: `hybrid_ref_qr_rejects_digest_mismatch`
5. **AI 委任境界・HITL コミット必須**: `roster_commit_requires_hitl_approval` / `roster_commit_requires_commit_scope` / `summary_only_agent_cannot_read_general_or_commit`

---

## 8. 実装状況・追加拡張・確定設計判断

### 実装状況（M1〜M4 完了＋現場運用・手続きテンプレート拡張）
- **M1（完了 — PR #84, #102）**: [`protocol/roster.ts`](../../protocol/roster.ts)（モデル・CRDT・列分離暗号・名寄せ）、[`protocol/spot-intake.ts`](../../protocol/spot-intake.ts) v2 拡張、および Spot `COSE_Encrypt0` 封筒の **X-Wing PQC KEM 対応**（[`protocol/cose-envelope.ts`](../../protocol/cose-envelope.ts)）。
- **M2（完了 — PR #84, #93）**: [`site/spot/`](../../site/spot/index.html) v2 対応および [`site/app/roster-ui.js`](../../site/app/roster-ui.js) 主催者側「名簿タブ」に、**避難所現場運用機能**（カメラ QR 連続スキャン、代理受付、DV 等支援措置対象者の閲覧制限同意、物資配給ラウンド記録、本部向け集計レポート出力）を統合。
- **M3（完了 — PR #84, #99）**: [`protocol/mdoc-issuer.ts`](../../protocol/mdoc-issuer.ts)（ISO 18013-5 mdoc 発行・Status List 自動失効）および [`protocol/sdjwt-issuer.ts`](../../protocol/sdjwt-issuer.ts)（SD-JWT VC 発行アダプタ）を実装し、PWA 名簿 UI から VC 発行・自動失効・一斉通知・S3 スナップショット同期を結線。
- **M4（完了 — PR #84, #87）**: [`mcp/roster-tools.ts`](../../mcp/roster-tools.ts) に `roster_*` 6 ツールと [`crates/send-identity-match`](../../crates/send-identity-match/README.md) 連携（[`mcp/identity-match-bridge.ts`](../../mcp/identity-match-bridge.ts)）を統合。
- **宣言的手続きテンプレートモデル＆コンパイラ（完了 — PR #106）**: [`protocol/procedure-template.ts`](../../protocol/procedure-template.ts) により、単一の Markdown + YAML Frontmatter 定義（参照テンプレート: [`docs/templates/risai-shomei.procedure.md`](../templates/risai-shomei.procedure.md)）から、① AI ガイド文書、② 法定根拠付き OID4VP DCQL 仕様、③ `RosterCore` 名簿定義（申請項目＋審査項目＋mdoc/SD-JWT 両対応 `CredentialTemplate`）、④ 申請者専用 `SpotFormV2`（内部審査項目を自動除外）、⑤ ISO mdoc / SD-JWT VC 型メタデータ・JSON Schema を機械生成できる。

### 確定した設計判断（Decided）
1. **同期保存先 → 案 E（ハイブリッド）を採用**: Local-First（IndexedDB / SQLite）を唯一の正とし、初期（M1〜M2）は案 B（リレー COSE 封筒）でゼロ設定同期、大規模・長期・データ主権要件（M3 以降）は案 C（利用者別 S3 スナップショット）へオフロードする。
2. **QR フォームの容量超過時 → ハイブリッド方式を採用**: 単一 QR（2,953 bytes）に収まる小規模フォームは自己完結 QR（`sorane-spot:`）、超過する大規模フォームは署名＋SHA-256 ハッシュ固定の参照 QR（`sorane-spot-ref:`）で取得・検証する。
3. **mdoc / SD-JWT VC の発行鍵 → ローカル先行＋Signer インターフェース分離を採用**: 初期は主催者ローカル鍵（WebCrypto / CLI）で発行可能とし、本番向けの外部 KMS / Issuer サーバーは Signer 抽象で後から差し込む。
