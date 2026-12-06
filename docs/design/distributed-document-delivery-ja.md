# 分散文書配信プロトコルの設計

[English reference](distributed-document-delivery.md) · 日本語

> **ステータス**：暗号アジリティーを検証する試作実装の仕様。Core と各 Profile の契約、クライアントとリレーの対応範囲を記載する。
> **関連ドキュメント**: [DID 名前解決＆表記揺らぎ正規化設計書](did-name-resolution.md) / [Spot Relay プロトコル設計（PoC）](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/docs/design/spot-relay-protocol.md) / [フォーム入力支援 × Vault × VC 統合設計書](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/docs/design/vault-form-vc-architecture.md) / [Phase 4 設計書（Web・モバイル・レシピ）](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/docs/design/phase4-web-mobile-vc.md)
> **機械可読仕様・形式検証**: [Protocol JSON Schema](../schemas/delivery-protocol-v2.schema.json) / [Relay OpenAPI 3.1](../schemas/delivery-relay-v1.openapi.json) / [Lean 4 形式検証スイート](../formal/delivery/README.md)

---

## 1. 背景と目的

soraneSend は、署名付き Manifest で宛先鍵とアルゴリズムを提示し、COSE 封筒の鍵選択と署名検証を複数の実装で試すための試作実装である。ハイブリッド KEM と古典暗号へのフォールバック、署名アルゴリズムの追加、実装間の相互運用を評価する。公開デモや評価環境では合成データとテスト鍵を使う。[検証範囲](../../README.md#validation-status)

### クライアントの操作とデータの境界

Web・Android・iOS のクライアントは、トークとウォレットを提供する。メッセージ、添付ファイル、証明書の提示要求と応答には暗号化配信を使う。Web ウォレットでは、入力したテスト用プロフィールをパスキーの PRF またはパスフレーズで暗号化して保存し、確認画面で選んだ項目をトークで共有する。ローカルプロフィールからの開示は利用者が入力した属性の伝達である。発行者署名付きの提示には、発行者の信頼設定と要求へのバインディングを照合する検証経路を用いる。

ネイティブアプリの書類読み取りとウォレットの対応は端末によって異なる。[Android SDK](../../sdk/android/README.md) と [OID4VP・Digital Credentials API の設計](oid4vp-mdoc-dc-api.md) を参照。クライアント別の案内機能と Web の推論先へのデータ送信は、[アプリ内ガイドと AI アシスタントの設計](ai-assistant-and-byoai-ja.md) に記載する。

Web 版の連絡先リンクは、既存の `send://` アドレスをアプリ URL のフラグメントに格納する。リンクを開いた人が明示的に進んだ時点で、宛先の署名付き Manifest を取得して検証する。連絡先が空の画面を開いている間は、鍵が解除済みなら 20 秒ごとに受信箱を確認する。リンクを持つ人は誰でもトークの開始を試みられるため、連絡したい相手に個別に共有する。

### 1.1 既存資産（Spot Relay PoC v1）の成果と限界
Sorane Docs には、避難者名簿などの回収向けに **Spot Relay**（[`worker/spot-relay.ts`](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/worker/spot-relay.ts)、[`worker/spot-entry.ts`](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/worker/spot-entry.ts)）および **COSE_Encrypt0 封筒**（[`protocol/cose-envelope.ts`](../../protocol/cose-envelope.ts)）が実装されている。

- **強み**: ゼロ知識リレー（サーバーは暗号文と `envelope_id` のみ保持し復号鍵を持たない）、Web Crypto API のみで完結する RFC 9052 `COSE_Encrypt0`、ストレージ抽象化（`SpotRelayStore`）。
- **汎用配信基盤に向けた制約**:
  1. **多対 1・匿名提出前提**: 送信者認証（署名）がなく、誰が送ったかを暗号学的に検証できない。
  2. **単一受信者（`COSE_Encrypt0`）**: 受信者の複数端末や複数宛先（CC）への同時暗号化に非対応。
  3. **固定・小容量ペイロード**: QR コード向けに `16 KiB` 上限となっており、XLSX / DOCX / PDF / JTD などの実務文書をそのまま送れない。
  4. **認証連携の未接続**: [`worker/github-vault.ts`](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/worker/github-vault.ts) の GitHub App OAuth や、将来の g-Biz ID・デジタル認証サービスと連携した宛先解決・Inbox 認可がない。

### 1.2 本設計のゴール
1. **汎用 Distributed Document Delivery**: 組織間・個人間・システム間で、任意形式の文書・構造化データを安全にやり取りできる基盤へ拡張する。
2. **認証基盤の段階的連携**: まずは **GitHub および GitLab アカウント（セルフホスト GitLab 含む）** で立ち上げ、将来的に **g-Biz ID（法人）** および **デジタル認証サービス（個人）** と接続する。
3. **Cloudflare 無料枠 ↔ ガバメントクラウド両立**: Cloudflare Workers と、コンテナまたはサーバーレスで動く他クラウドへの移植を設計目標とする。自治体・行政での利用には、対象環境での適合性、運用費用、可用性の確認が必要となる。
4. **COSE による完全 E2EE**: すべてのメッセージ・文書に対し、送信者認証付きの End-to-End Encryption（Sign-then-Encrypt）を適用する。
5. **取り違えの原理的防止と鍵ベース DID**: 文書内フィールドから宛先を指定して暗号学的にバインドし、特定ドメインやサーバーに依存しない **鍵ベース識別子（`did:jwk` / `did:key`）** を中核に据える。
6. **大規模災害・リージョン断絶耐性（Survivable Delivery）**: 識別子（鍵）と置き場所（リレー）を分離し、初期 Public Node を **Cloudflare・Google Cloud 等の複数クラウド** に分散配置することで、単一クラウドや特定リージョンが停止しても任意の生きている置き場所経由で通信を継続できる基盤とする。

### 1.3 仕様の階層分離（Core と Optional Profiles）
単一リレー実装の肥大化を防ぎ、外部・ガバメントクラウドでの最小準拠実装を容易にするため、仕様を **Core（必須）** と **5 つの Optional Profile（任意拡張）** に分離する。

| 層 | スコープ | 主な API / 仕様 | 実装状態 |
| :--- | :--- | :--- | :--- |
| **Core（最小準拠リレー）** | 鍵ベース DID・署名付き Manifest・COSE Sign-then-Encrypt（ワンショット `<= 512 KiB`）・Inbox・S3 Presign/Multipart Blob（Push / Pull） | `/challenge`, `/auth/session`, `/manifests/*`, `/submit`, `/inbox`, `/inbox/ack`, `/blobs/*` | 実装済み（`/submit` ハッシュ再検証・フォールバック GET 認可・Pull `downloadBlobFromRef` 検疫含む） |
| **Profile A: Directory** | 公開フェデレーション・テナント限定 Blind 解決・OIDC/VC バインディング・TOFU Vault | `/aliases/bind`, `/aliases/resolve`（旧 `/accounts/*` は互換・非推奨） | 実装済み |
| **Profile B: Realtime & Signaling** | WebSocket（DO Hibernation）生バイナリ COSE・SSE フォールバック・Web Push / Webhook・WebRTC エフェメラルシグナリング | `/inbox/stream`, `/inbox/ephemeral`, `/notifications/subscriptions`, `webrtc.*` | 実装済み（通知 SSRF 遮断・8 件上限・`x-ws-auth` 偽装防止含む） |
| **Profile C: eDelivery & Workflow** | 3 層送達証跡 VC（受付・引渡・受領）および審査ステータス遷移を伴う行政・業務スレッド専用 API | `/receipts/:id`, `/threads*` | 実装済み |
| **Profile D: Identity Authz** | OID4VCI（VC 交付）および OID4VP（本人確認済みユーザー限定の Pull アクセス・Push 窓口書込認可） | `oid4vci.*`, `oid4vp.*`, `submission_policy.require_oid4vp` | TypeScript は Push の提示を検証。Pull の認可判断と OID4VCI の発行は外部実装。Rust の保護付き Push は拒否 |
| **Profile E: Agent Delegation** | 代理権限、短命セッション、人間承認、監査チェーン | `/auth/session`, `AgentDelegationCredential`, `ApprovalAttestation` | [委任と MCP の設計](agent-delegation-and-mcp-ja.md) |

---

## 2. 全体アーキテクチャ（災害耐性・マルチクラウド・ポータブル構成）

リレーサーバーは「暗号化済み封筒の一時預かりと引き渡し」のみを担う **ゼロ知識リレー（Zero-Knowledge Relay）** として設計する。すべての封筒は COSE で保護されており、リレー間の複雑な同期（分散合意）を行わない **Shared-Nothing（ノード間非同期）** モデルを採ることで、リージョン分断やクラウド障害時にも残存ノードだけで自律稼働できる。

```mermaid
flowchart TB
    subgraph Client["1. クライアント層 (Browser PWA / ibis.sorane.dev / SoraneWorkspace)"]
        Doc["文書・帳票 (Markdown / XLSX / DOCX / PDF / JTD)"]
        Extract["宛先フィールド抽出 (recipient_did 等)"]
        Crypto["COSE エンジン (Sign-then-Encrypt + 大容量 Blob 暗号化)"]
        Fanout["マルチキャスト送信 & 冪等回収 (envelope_id 重複排除)"]
    end

    subgraph Identity["2. 鍵ベース識別子 & ランデブー層 (Identity ≠ Location)"]
        RootKey["鍵ベース DID (did:jwk / did:key) + 署名付き Manifest"]
        Bind["信頼バインディング: GitHub / GitLab / g-Biz ID / デジタル認証 (VC)"]
        Mirrors["置き場所リスト複製: GitHub / GitLab / send.sorane.dev / キャッシュ"]
    end

    subgraph Nodes["3. 独立 Public / Private Nodes (Shared-Nothing・同期不要)"]
        CF["Public Node A: Cloudflare (Workers + DO SQLite + R2)"]
        GCP["Public Node B: Google Cloud (Cloud Run + Firestore KVS + GCS)"]
        GH["Ad-hoc / Mirror: GitHub・GitLab (Repo / Gist / Snippet) / ローカル AP / QR"]
        Gov["ガバメントクラウド Node: Cloud Run / ECS / Container Apps + 5 クラウド KVS / S3"]
    end

    Doc --> Extract --> RootKey
    Bind --> RootKey
    RootKey --> Mirrors
    Mirrors --> Crypto --> Fanout
    Fanout --> CF
    Fanout --> GCP
    Fanout --> GH
    Fanout --> Gov
```

### 2.1 インフラ・ポータビリティとマルチクラウド冗長構成
| コンポーネント | 抽象インターフェース | Public Node A (Cloudflare 無料枠) | Public Node B (Google Cloud 無料枠) | ガバメントクラウド構成例（5 クラウド KVS） |
| :--- | :--- | :--- | :--- | :--- |
| **HTTP API** | Web Standard `fetch(Request) -> Response` / Rust Axum | Cloudflare Workers | Cloud Run（Rust / Node ステートレスコンテナ） | Node.js / Rust コンテナ（Cloud Run, ECS Fargate, OCI, Container Apps） |
| **Inbox DB** | `DeliveryRelayStore` / `KvBackend` | Durable Objects（SQLite） | Cloud Firestore（`sdd_kv` ステートレス KVS） | Firestore / DynamoDB / Valkey Lua / OCI NoSQL / Cosmos DB Serverless |
| **大容量 Blob（データプレーン）** | `BlobStore` / `ObjectStore`（S3 互換 Presigned URL / Multipart Upload） | Cloudflare R2（S3 互換 API + AWS SigV4 署名） | Google Cloud Storage（S3 互換 HMAC / SigV4） | Amazon S3 / GCS / さくら Object Storage / OCI Object Storage / Azure Blob |
| **アドホック避難経路** | 静的ファイル / REST 互換 | — | — | GitHub Repo/Gist、ローカル Wi-Fi AP、QR コード（`spot1:`） |

> **なぜノード間同期をしないのか**: リレー間で DB 同期を行うと、ネットワーク分断時の整合性維持が複雑化し、クラウド間の egress 通信費も発生する。本基盤では **`envelope_id = SHA-256(cose_bytes)` による完全冪等性** を活かし、送信側が複数の生きているノードへ同時送信（Fan-out）し、受信側が接続可能なノードから回収してローカルで重複排除する **DTN（Delay-Tolerant Networking）方式** を採用する。
>
> **なぜデータプレーンを S3 互換で分離するのか**: リレー Worker（コントロールプレーン）が Blob バイナリをメモリに載せると、Cloudflare Workers のメモリ上限（128 MB）・リクエストサイズ制限（100 MB）・API Gateway 上限（6〜10 MB）に阻まれる。Blob のアップロード・ダウンロードは **S3 互換 Presigned URL / Multipart Upload** によりクライアントとオブジェクトストレージ間で直接行い、リレーは認可・クォータ予約・ハッシュ制約付き URL 発行・参照カウント GC のみを担当する。

---

## 3. 鍵ベース識別子と「置き場所分離」モデル

### 3.1 なぜ「ドメイン依存（`did:web` 単独）」ではなく「鍵ベース識別子」を中核にするか
`did:web:id.sorane.dev:...` のようなドメイン依存の識別子は、平時は便利だが **大規模災害や DNS/オリジン障害でそのドメインが落ちると鍵の解決自体が不能になる（SPOF）** という弱点がある。
これに対し、**鍵ベースの自己証明型識別子（Self-Certifying Identifier：`did:jwk` / `did:key`）** は識別子そのものが公開鍵（またはそのハッシュ）であるため、**あらゆる外部サーバーが停止していてもオフラインで暗号化・署名検証が完結する**。

### 3.2 Identity（誰か）と Location（どこに置くか）の完全分離
本基盤では以下の 3 要素を分離して扱う。

1. **Identity（鍵ベース DID）**:
   - ユーザーや組織のルート識別子として **`did:jwk`（または `did:key`）** を用いる（例：`did:jwk:eyJrdHkiOiJFQyIs...`）。
   - ルート識別子は特定のサーバーやクラウドに縛られない。
2. **Trust Binding（本人・組織の裏付け）**:
   - GitHub、`send.sorane.dev`、g-Biz ID、デジタル認証サービスは「識別子の本体」ではなく、**「この鍵ベース DID は確かに `@masanork` / 〇〇市 / 法人番号 XXXXX のものである」という署名付き証明（VC / 署名付きプロファイル）を発行・掲示する場** として機能する。
   - これにより、`send.sorane.dev` が落ちていても GitHub 上の証明や相手と過去に交換済みの名刺 VC から信頼を検証でき、逆もまた然りとなる。
3. **Location（任意の置き場所＝Endpoint Manifest）**:
   - 受信者は、自身のルート署名鍵で署名した **Endpoint Manifest（有効な暗号化サブ鍵 `#enc` と、現在受信可能なリレー URL リスト）** を発行する。
   - この Manifest は特定の 1 箇所に置かず、**GitHub（Gist / Repo）・`send.sorane.dev`・Cloudflare Node・Cloud Run + Firestore KVS Node** などに複製配置（または相手へ直接共有）できる。

```json
{
  "schema": "sorane.delivery.manifest.v2",
  "subject_did": "did:jwk:eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2Ii...",
  "seq": 42,
  "updated_at": 1795900000,
  "expires_at": 1803676000,
  "encryption_keys": [
    {
      "id": "#enc-2026-11",
      "alg": "X-Wing",
      "publicKeyJwk": { "kty": "AKP", "alg": "X-Wing", "pub": "..." }
    },
    {
      "id": "#enc-qr-2026-11",
      "alg": "ECDH-ES+HKDF-256",
      "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." }
    }
  ],
  "relays": [
    { "priority": 1, "url": "https://send.sorane.dev/api/delivery/v1", "provider": "cloudflare" },
    { "priority": 2, "url": "https://sorane-send-relay.a.run.app/api/delivery/v1", "provider": "govcloud" },
    { "priority": 3, "url": "https://api.github.com/repos/masanork/inbox/contents", "provider": "github-drop" }
  ],
  "proof": "base64url(COSE_Sign1)"
}
```
> **災害時のフォールバック動作**: 平時は `priority: 1`（Cloudflare）に送信し、タイムアウトや 5xx エラー（あるいは災害モード設定時）には自動的に `priority: 2`（Google Cloud Run + Firestore KVS 等）や `priority: 3`（GitHub / 任意の合意済み置き場所）へ切り替え、または複数ノードへ並列送信する。双方が合意して Manifest を更新すれば、新設した臨時ノードやローカル AP へ即座に経路を切り替えられる。

### 3.3 `did:web` との併用（人間可読な入口）
日常の入力利便性のために、`did:web:city.example.lg.jp` や `did:web:id.sorane.dev:gh:<login>` を **人間が入力・検索するためのエイリアス（入口）** として併用することは可能。ただし、解決された後は内部的にルート鍵（`did:jwk`）と署名付き Endpoint Manifest をキャッシュ・固定（TOFU / ピン留め）し、災害時に `did:web` のオリジンが落ちてもキャッシュ済み鍵と代替リレー経由で通信を継続できるようにする。

### 3.4 個人認証（デジタル認証サービス）連携時のプライバシー原則
マイナンバーカード等に紐づく固定 ID をそのまま公開ディレクトリやリレー上の公開 Mailbox ID として使用すると、「誰が誰にいつ文書を送ったか」がリレーや第三者から相関追跡されるリスクがある。
そのため、個人宛て配信・個人からの提出では以下を原則とする。
- **外側（配送エンベロープ・Inbox）**: [`createPairwiseIdentityStore`](../../protocol/delivery-client.ts) により相手ごとに発行する非相関の **`did:jwk`（ペアワイズ鍵）** を用いる。回収時は [`collectPairwiseInboxes`](../../protocol/delivery-client.ts) で単一 HTTP リクエストに複数バケットをまとめず（相関防止）、アクティブな相手のみを制限付き並行度で独立ポーリングする。
- **内側（暗号化ペイロード）**: デジタル認証サービスから取得した **本人確認済み VC（SD-JWT / mDOC）** を COSE 暗号文の内部に格納し、復号した受信者だけが送信者の実名・属性を検証できるようにする。

### 3.5 分散ディレクトリーサービス（Directory Service / Profile A）設計

本基盤のディレクトリーサービスは中央集権的な単一ディレクトリを持たず、**公開フェデレーション層・テナント限定ブラインド層・ローカル TOFU キャッシュ／ミラー層**の 3 層で構成される（詳細および表記揺らぎ正規化は [DID 名前解決設計書](did-name-resolution.md) を参照）。

| 層 | エンドポイント / 実装 | 公開範囲 | 認証・信頼要件 | 災害時・BCP 耐性 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 公開フェデレーションディレクトリ** | `POST /api/delivery/v1/aliases/bind`<br>`GET /api/delivery/v1/aliases/resolve`<br>`PUT/GET /api/delivery/v1/manifests/:key_hash` | 公開（`github:*`, `gitlab:*`, `google:*`, `corp:jp:*`, ローカル接頭辞） | 予約接頭辞（`corp:jp:*`・IdP 系）は **`self_asserted` を `403` で拒否**し、Git OAuth / OIDC ID Token / 検証済み VC（SD-JWT + `kb+jwt` 等）を必須とする。`Manifest` は `seq` 単調増加（巻き戻しは `409 stale_manifest_seq`） | 複数クラウド（Cloudflare DO SQLite / Firestore / Container `node:sqlite`）に独立配置可能 |
| **2. ブラインドディレクトリ（個人情報保護）** | `person:blind:<hmac_hex>`<br>（`POST/GET /api/delivery/v1/aliases/*`） | **非公開**（`tenant_id` 必須） | 氏名・住所・生年月日・性別を正規化後、組織秘密 `tenant_pepper` で `HMAC-SHA256` 化。`GET /aliases/resolve` は **レコード存在確認の前に** 認証ヘッダの有無を検査し、未認証は一律 `401 blind_alias_requires_tenant_auth` を返して**存在オラクル（Existence Oracle）を防止** | 認証は `DELIVERY_BLIND_READ_TOKEN`・`DELIVERY_TENANT_AUTH_TOKENS`・テナント PoP JWT（`iat`/`exp`/`jti` 必須、5 分 TTL、使い捨て `jti`）・Google Workspace `hd` OIDC・本人ルート鍵チャレンジに対応 |
| **3. ローカル TOFU Vault & 静的ミラー** | [`AliasVaultStore`](../../protocol/alias-vault.ts)<br>[`git-mirror.ts`](../../protocol/git-mirror.ts) | クライアントローカル（`localStorage`）＋ GitHub/GitLab ミラー | 解決時に `verifySignedManifest` および `manifest.subject_did === did` をローカル再検証してからピン留め | ディレクトリーサーバーや IdP が完全停止しても、ピン留め済み `(AliasKey -> did:jwk, EndpointManifest, TrustLevel)` で暗号化送信を継続可能 |

#### ディレクトリー不変条件（乗っ取り・奪取防止）
1. **他 DID による上書き禁止**: `vc_attested` および `self_asserted` の登録において、既に別の `did:jwk` に紐づいている `alias_key` への上書きは `409 alias_already_bound` で拒否する（同一 DID による更新のみ許可）。
2. **所有者限定の紐づけ解除**: `DELETE /api/delivery/v1/aliases/bind` はルート鍵のチャレンジ署名に加え `existing.did === auth.did` を検証し、他者による解除を `403 alias_owner_mismatch` で拒否する。
3. **リプレイ防止**: `vc_attested` の SD-JWT Key Binding（`kb+jwt`）はリレーが `GET /challenge` で発行した使い捨て `nonce` を `consumeChallenge` で消費し、提示の再利用を防ぐ。

### 3.6 組織共有 Inbox（複数職員・交代制・開封監査ログ）
自治体・企業（`corp:jp:*`）の窓口では単一職員の端末に依存できないため、以下の仕組みで複数職員・交代制に対応する。
- **当番マルチキャスト（`COSE_Encrypt.recipients[]`）**: 組織の `EndpointManifest.encryption_keys[]` に `role: "primary" | "duty_officer" | "escrow"`・`holder_label` 付きで複数職員または KMS の公開鍵を並置し、送信側は `status !== "retiring"` の全アクティブ鍵へ CEK をラップする。
- **交代・離任時の縮退（`status: "retiring"`）**: 交代した旧当番鍵は Manifest 上で `status: "retiring"` に変更する。[`sealDeliveryEnvelope`](../../protocol/delivery-envelope.ts) は新規暗号化時に `retiring` 鍵を除外するため、旧鍵では新規封筒を復号できず、過去の滞留封筒のみ猶予期間（`decrypt_only_until`）内に復号できる。
- **署名付き開封監査ログ（`OrgOpenAuditEntry`）**: 職員が組織封筒を復号した際は [`createOrgOpenAuditEntry`](../../protocol/delivery-envelope.ts)（`sorane.delivery.audit.v1`）で「誰が・どの `kid` で・いつ開封したか」の `COSE_Sign1` 証跡を生成し、ゼロ知識リレーに内容を漏らさず組織内監査を実現する。

---

## 4. 「取り違えを原理的に防ぐ」宛先指定モデル

### 4.1 防げる範囲と残余リスクの整理
従来のメールや汎用ファイル転送では「文書内の記載（〇〇御中）」と「配送先の指定（To 欄）」が分離しているため、取り違えが構造的に発生する。本基盤では以下の設計により、**操作・中継レベルでの取り違えを原理的に不可能にする**。

1. **文書内フィールドを唯一の宛先ソース（Single Source of Truth）とする**:
   - Markdown（YAML Frontmatter の `recipient_did` / `recipient.id`）、XLSX（`claim_path: "recipient.did"` 等の定義済みセル）、JSON/OKF から宛先 DID を自動抽出する。
   - 送信 UI に「手動で別の宛先を選ぶ」機能を持たせない（あるいは文書内宛先と不一致なら送信をブロックする）。
2. **暗号学的バインディング（Envelope ↔ Document Binding）**:
   - 抽出した `recipient_did` の DID Document（`keyAgreement`）から公開鍵を取得し、その鍵でのみ暗号化する。
   - COSE の External AAD（認証付き追加データ）に **`recipient_did`・`sender_did`・`doc_id`・`doc_sha256`** をバインドする。
   - **結果**: リレーのバグや中間者の改ざんで別人の Inbox に届いても復号できず、宛先書き換えも AAD 検証で必ず失敗する。

### 4.2 残余リスク（「文書作成時の書き間違い」）への対策
文書を作成する人間が、文書内の宛先フィールド自体に誤った DID を書いてしまえば、その誤った相手の鍵で暗号化されて届いてしまう。この残余リスクを塞ぐため、以下の UI/プロトコルガードを設ける。
- **検証済みディレクトリ／提出要求からの入力**: 宛先 DID を手入力させず、提出先が発行した要求（`openid4vp://` / Form Manifest）や解決済みディレクトリから選択させる。
- **送信前確認での表示名検証**: 送信確認ダイアログには生の DID 文字列だけでなく、**DID Document / 連携 VC（g-Biz ID・GitHub・Domain Linkage）から検証された組織名・ドメイン・法人番号** を大きく表示し、人間の最終確認を確実にする。

---

## 5. COSE E2EE プロトコル仕様（v2）

### 5.1 後方互換性とバイナリ表現
既存の避難所フォーム向け `spot1:`（`COSE_Encrypt0` / 匿名提出）は維持しつつ、汎用文書配信向けに **`sdd1:`（テキスト表現）** および **生バイナリ COSE（`application/cose` / WebSocket バイナリフレーム）** を併用する。
- QR コード・GitHub/GitLab Dead Drop・JSON バッチ等のテキスト経路では `sdd1:<base64url>` を用いる。
- HTTP バイナリ経路（`Content-Type: application/cose`）および WebSocket（DO Hibernation）のバイナリフレームでは Base64URL 膨張（+33%）を省いた生の `COSE_Encrypt` バイト列を直接扱う。

### 5.2 Sign-then-Encrypt 構造
送信者のなりすまし防止と受信者限定の秘匿性を両立するため、**内側で署名（`COSE_Sign1`）し、外側を暗号化（`COSE_Encrypt` / `COSE_Encrypt0`）する**。

```text
[外側] COSE_Encrypt (Tag 96)  ※単一端末のみの場合は COSE_Encrypt0 (Tag 16) も可
  ├── protected:   { 1 (alg): A256GCM (3) }
  ├── unprotected: { 5 (iv): <12-byte IV> }
  ├── recipients:  [
  │     COSE_recipient (宛先 #enc-1: X-Wing (ML-KEM-768 + X25519, alg -65537) + HKDF-256 で CEK ラップ)
  │     … 同じアルゴリズムの端末鍵（#pc, #mobile など）ごとに 1 つずつ
  │   ]   ※送信側は対応済みで最優先のアルゴリズムの鍵にだけラップする。X-Wing が無い宛先に限り
  │       #enc-qr: ECDH-ES + HKDF-256 (P-256, alg -29) を使う。受信側は複数アルゴリズムの旧封筒も開ける
  ├── External AAD: CBOR([ "sorane.delivery.v2", sender_did, recipient_did, doc_id, content_type ])
  └── ciphertext: AES-256-GCM(CEK, IV, AAD, plaintext = deflate_raw(COSE_Sign1_Bytes))

[内側] COSE_Sign1 (Tag 18)
  ├── protected:   { 1 (alg): ES256 (-7), 4 (kid): <sender_did#sign-1> }
  ├── unprotected: { "iat": <unix_ts>, "doc_sha256": <32-byte> }
  └── payload:     DeliveryPayload (CBOR or JSON)
```

### 5.3 ペイロードサイズ階層と大容量文書（S3 互換ハイブリッド暗号化配信・Worker 非経由）
Cloudflare Workers 無料枠のメモリ（128 MB）・CPU 時間制限（10 ms）、Firestore の 1 MiB/ドキュメント上限、`GET /inbox` の一括回収性能、およびガバメントクラウドの API Gateway ペイロード制限を同時に満たしつつ、**短文・小容量のワンショット配信とギガバイト級のファイル E2EE 配信を両立** するため、圧縮後サイズに応じて 3 段階で切り替える。

- **COSE ワンショット／インラインモード（平文圧縮後 `<= 512 KiB`）**:
  - `DeliveryPayload` 内に文書本体（`body_bytes`）やチャット・WebRTC シグナリング・OID4VCI/OID4VP を直接埋め込み、単発の COSE 封筒（WebSocket バイナリフレームまたは HTTP `POST /submit`）で完結させる。
  - マルチクラウド互換（Firestore の `1 MiB` ドキュメント上限）と `GET /inbox` バッチ性能を保つため、**ワンショット COSE 封筒の上限は圧縮後 `512 KiB`（0.5 MiB）** とする（なお `sdd1:` テキスト経路は `<= 256 KiB`、QR コード・Ad-hoc Dead Drop 縮退時は `<= 64 KiB` を推奨上限とする）。
- **単発 Blob ハイブリッドモード（`> 512 KiB` かつ `< 10 MiB`）**:
  - S3 互換 `POST /api/delivery/v1/blobs/presign-upload` で取得した単発 Presigned PUT URL へ暗号化済みバイナリ（12-byte `blob_iv` の単一 `AES-256-GCM`）を直接アップロードし、`DeliveryPayload` には `BlobRef` のみを載せる（一般的な PDF / XLSX / DOCX の大半を Multipart の `initiate`/`complete` 往復なしで完結）。
- **Multipart + チャンク AEAD モード（`>= 10 MiB`、大容量 PDF / 動画 / データセット等）**:
  1. **チャンク AEAD 暗号化（定数メモリ処理）**: クライアントがランダムな `blob_key`（256-bit）と 8-byte の IV プレフィックス（`BlobRef.blob_iv` に格納）を生成し、ファイルを固定チャンク（既定 5 MiB。10,000 パートを超えないように入力サイズに応じて拡大）単位で `Blob` / `ReadableStream` などから読みながら順次 `AES-256-GCM` 暗号化する。
     - 各チャンクの IV は `blob_iv_prefix (8 bytes) || chunk_index (4 bytes BE)` とし、IV 重複を原理的に防ぐ。
     - 各チャンクの GCM AAD に **`CBOR([ "sorane.blob.chunk.v1", doc_id, chunk_index, is_last_chunk ])`** をバインドし、ストレージ側や中間者によるチャンクの並べ替え・重複・末尾切り詰め（Truncation）を暗号学的に検出する。
  2. **S3 互換 Multipart Upload による直接転送（Worker 非経由）**:
     - クライアントはリレーの `POST /api/delivery/v1/blobs/multipart/initiate` → `presign-part` → `complete` へ鍵所有権証明付きで要求する（複数パートの署名 URL をまとめて取得できる。各パートは `part_number = chunk_index + 1` を付与して並列・順不同に PUT 可能。`complete` 時に S3 側で論理順序へ結合）。
     - リレーはクォータ予約と排他的 `blob_id` 登録を行った上で、R2 / S3 / MinIO 互換エンドポイントに対する **AWS SigV4 Presigned PUT URL**（`content-length` と `x-amz-checksum-sha256` を署名に含め、短命 TTL 5〜15 分）を返却する。
     - クライアントは暗号化済みバイナリを **R2 / S3 へ直接 PUT** する（Worker のメモリ・CPU を一切経由しない）。ストレージ側が `x-amz-checksum-sha256` を検証し、ハッシュ不一致を自動拒否する。
  3. **封筒送信と認可付きダウンロード**:
     - `DeliveryPayload` には文書本体の代わりに統一型 **`BlobRef`**（`blob_id`, `plain_sha256`, `blob_key`, `blob_iv`, `filename`, `mime_type`, `size`, 任意で `chunk_size`, `chunk_count`, `cipher_sha256`, `hosting_mode`, `blob_url`）を格納し、COSE Sign-then-Encrypt でリレーへ送信する。
     - 受信者は `GET /api/delivery/v1/blobs/:blob_id/presign-download` に鍵所有権証明を提示し、リレーが `owner` または `recipients` に含まれることを確認した上で発行した **短命 Presigned GET URL** から S3/R2 より直接ダウンロード・ストリーミング復号する（バケット自体は完全非公開を維持）。一回読みの形式では `blob_id` をストレージ用のランダム ID として開始時に確保し、暗号文全体の SHA-256 を `cipher_sha256` として封筒に格納する。受信側は復号中に暗号文と平文の SHA-256 を更新し、照合後に出力を閉じる。
     - 既存の `PUT` / `GET` / `DELETE /api/delivery/v1/blobs/:blob_id` は小容量（`<= 25 MiB`）・ローカル開発・S3 互換エンドポイントを持たない環境向けのフォールバックとして位置づけ、**`GET` を含めすべて鍵所有権証明（`owner` または `recipients`）を必須**とする。

利用者別の保存先、容量上限と転送再試行の仕様は [利用者別の S3 保存先と大容量転送](custom-s3-storage.md) を参照。

### 5.4 暗号アジリティーと耐量子計算機暗号（PQC）移行方針
1. **アルゴリズム・レジストリと明示的 `alg`**:
   - `EndpointManifest` の `encryption_keys[]` は `alg` フィールドを必須とし、暗号スイートを明示する。
   - `COSE_Sign1` 検証および `COSE_Encrypt` 復号はアルゴリズム・レジストリ経由でディスパッチし、鍵種別（`kty`/`alg`）と COSE ヘッダ `alg` の不一致（Algorithm Confusion）を拒否する。
2. **HNDL 対策としてのハイブリッド KEM（`X-Wing` 標準採用）**:
   - 通常配信のデフォルト KEM には IETF `X-Wing`（`ML-KEM-768 + X25519`、`kty: "AKP"`）を採用し、リレー上の一時保管データに対する Harvest Now, Decrypt Later（HNDL）リスクを低減する設計とする。
   - QR コード等の超軽量オフライン経路（および既存 `spot1:` 互換）向けに、`ECDH-ES+HKDF-256`（`P-256`）もレジストリに併設する。
   - Manifest に X-Wing と P-256 が並んでいても、送信側は X-Wing にだけ CEK をラップする。両方にラップすると古典暗号の P-256 だけで開けてしまい、HNDL 対策が P-256 の強度まで落ちるため。一方、**X-Wing を持たない制約端末・QR 経路（`P-256` のみ）の受信は現時点で禁止せずフォールバックを許容**する。
   - 対称暗号・ハッシュ（`AES-256-GCM`・`SHA-256`）は量子耐性を満たすため維持する。
3. **Forward Compatibility（前方互換性）と運用サブ鍵検証**:
   - Manifest 署名検証は未知の `alg` エントリを改変せず保持し、送信側は対応済みアルゴリズムのうち最優先のもの（X-Wing が P-256 より上）を選び、そのアルゴリズムの鍵（端末ごと）にだけラップする。受信側も `COSE_Encrypt.recipients[]` 内の未知 `alg` エントリをスキップする。
   - 送信側が `COSE_Sign1` の `kid` にルート鍵（`<sender_did>#root`）以外の運用サブ鍵（`signing_keys[]`）を指定した場合、[`openDeliveryEnvelope`](../../protocol/delivery-envelope.ts) は `senderManifest` を検証した上で `signing_keys[]` 内の有効期限内（`expires_at > now`）・未失効の公開鍵で署名を検証する。
4. **PQC 署名（ML-DSA-65 / SLH-DSA / FN-DSA）の暗号アジリティー対応とワンクリック移行**:
   - オンライン認証（Manifest / リレーチャレンジ）の初期既定は署名サイズの小さい `ES256`（`did:jwk`）としつつ、**`ML-DSA-65`（FIPS 204、`ml-dsa.ts`）・`SLH-DSA-SHA2-128f` / `SLH-DSA-SHAKE-128f`（`-65538`）・`FN-DSA-512`（`-65539`）** を `COSE_Sign1`・`did:jwk` レジストリに実装済み。いずれも動的 `import()` により必要時のみ遅延ロードし、初期バンドル肥大化を防ぐ。
   - `ML-DSA-65` は配信エンベロープ・Manifest・Agent 委任（`agent-workflow` / `agent-delegation`）・配信レシート（`delivery-receipt`）に加え、**OID4VP JAR 署名／検証および SD-JWT ホルダー鍵バインディング（`kb+jwt`）**、さらに soraneSpot の `COSE_Encrypt0` における **X-Wing PQC KEM** まで一貫対応済み。
   - 既存古典鍵（`ES256` + `P-256`）から PQC ルート鍵（`ML-DSA-65` + `X-Wing`、`require_pqc_encryption: true`）への移行は、[`protocol/pqc-migration.ts`](../../protocol/pqc-migration.ts)（`assessManifestPqcReadiness` / `migrateIdentityToPqc`）を通じて Web PWA の設定画面・CLI（`pqc audit` / `pqc migrate`）から `KeySuccessionCert` 付きでワンクリック実行できる。

---

## 6. ポータブル Relay API 仕様（`/api/delivery/v1`）

既存の [`spot-relay.ts`](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/worker/spot-relay.ts) の設計を踏襲し、HTTP API の共通契約を定義する。アンビエントな認証状態はノード間で共有しない。S3 署名 URL や本人確認の利用可否はリレー実装と運用設定に依存する。以下のエンドポイントは TypeScript 実装を基準とする。

| 層 | エンドポイント | 認証 | 用途 |
| :--- | :--- | :--- | :--- |
| **Core** | `GET /api/delivery/v1/challenge`<br>`POST /api/delivery/v1/auth/session` | 公開 / ボディ署名検証 | 使い捨て `nonce` 発行、および大容量 PQC 署名（`SLH-DSA` 等）の短命（5 分）`Bearer sdd_sess_...` トークン交換 |
| **Core** | `PUT` / `GET /api/delivery/v1/manifests/:key_hash`<br>`POST /api/delivery/v1/manifests/:key_hash/succeed` | Manifest 署名検証 / 公開 / 双方向継承署名 | 署名付き **Endpoint Manifest** の登録・取得・ルート鍵継承（`seq` 単調増加で巻き戻し防止） |
| **Core** | `POST /api/delivery/v1/blobs/presign-upload`<br>`POST /api/delivery/v1/blobs/multipart/*` | **鍵所有権証明**（窓口ポリシー時は OID4VP 必須） | S3 互換 Presigned PUT / Multipart Upload URL を発行（クォータ予約＋`content-length`・`x-amz-checksum-sha256` 制約付き、Worker 非経由） |
| **Core** | `GET /api/delivery/v1/blobs/:blob_id/presign-download` | **鍵所有権証明**（`owner` または `recipients` 限定） | S3 互換の短命 Presigned GET URL を発行（認可済み受信者のみ直接 DL 可） |
| **Core** | `PUT` / `GET` / `DELETE /api/delivery/v1/blobs/:blob_id` | **鍵所有権証明**（`owner` または `recipients` 限定） | 小容量（`<= 25 MiB`）・ローカル開発向けフォールバック Blob API |
| **Core** | `POST /api/delivery/v1/submit` | 送信者署名チャレンジ（オープン受付時は不要・ポリシー強制可） | 暗号化済み COSE 封筒の冪等登録。リレーは **`SHA-256(cose_bytes) === envelope_id`** を検証後に受理し、Profile C 有効時は **送信受付証明 VC** を返却 |
| **Core** | `GET /api/delivery/v1/inbox` | **鍵所有権証明**（ヘッダ署名または `Bearer sdd_sess_...`） | 自分宛ての未読封筒をカーソルで取得（IdP 停止時も鍵のみで回収可能） |
| **Core** | `POST /api/delivery/v1/inbox/ack` | 同上 | 復号・保存完了した封筒の既読マーク・削除（および紐づく Blob 参照カウント削除）。Profile C 有効時は **実際に削除された各封筒** の引渡証明 VC を発行 |
| **Profile A** | `POST` / `DELETE /api/delivery/v1/aliases/bind`<br>`GET /api/delivery/v1/aliases/resolve` | IdP / OIDC / VC / 鍵所有権証明 | 公開・Blind エイリアス登録・解除・解決（旧 `/accounts/*` は互換用の非推奨エイリアス） |
| **Profile B** | `POST` / `GET` / `DELETE /api/delivery/v1/notifications/subscriptions` | **鍵所有権証明**（`recipient_bucket` 本人限定） | Web Push（VAPID） / Webhook（CloudEvents 1.0）の着信通知先を登録・解除（許可済み HTTPS ホスト限定・最大 8 件/バケット） |
| **Profile B** | `GET /api/delivery/v1/inbox/stream`<br>`POST /api/delivery/v1/inbox/ephemeral` | 鍵所有権証明（WS は初回フレーム認証必須・クエリ渡し禁止） | WebSocket（DO Hibernation・生バイナリ COSE / エフェメラル WebRTC）または SSE フォールバック、および非永続 COSE 中継 |
| **Profile C** | `GET /api/delivery/v1/receipt-issuer` | 公開 | TypeScript リレーが現在使う受領証の発行者 DID を返す |
| **Profile C** | `GET /api/delivery/v1/receipts/:envelope_id` | **鍵所有権証明**（送信者または受信者限定） | `envelope_id` に紐づく送信受付・引渡・受領証明 VC 一式を取得 |
| **Profile C** | `POST` / `GET /api/delivery/v1/threads*` | 同上 | 審査ステータス遷移（`submitted → accepted`）が必要な行政・業務手続き専用のゼロ知識双方向スレッド（一般チャットは Inbox / WS を使用） |

### 6.1 受信認可の独立性（IdP が落ちていても受信できる）と PQC セッション交換
Inbox の読み取り認可を「IdP セッションのみ」に依存させると、災害時に GitHub や OIDC プロバイダが停止した際に自分の Inbox を回収できなくなる。
そのため、受信認可の第一手段は **「自身のルート鍵（`did:jwk`）によるチャレンジ・レスポンス署名」** とし、IdP（GitHub 等）が停止していても手元の鍵さえあれば生存中の任意の Public Node（Cloudflare / Google Cloud 等）から未読文書を回収できるようにする。
また、`SLH-DSA-SHA2-128f` 等の PQC 署名は HTTP ヘッダー上限（8〜16 KB）を超えるため、クライアント（[`buildChallengeHeaders`](../../protocol/delivery-client.ts)）は署名が 6,000 文字を超える場合に自動的に `POST /api/delivery/v1/auth/session` へボディ署名を送って短命 `Bearer sdd_sess_...` トークンへ交換する。

#### 受信箱のページングと Worker の受付制限

`GET /inbox` は `received_at`、`envelope_id` の昇順で最大 8 件を返す。`since` は時刻の下限で、後続ページでは同じ `since` と直前の `next_cursor` を `cursor` に渡す。次のカーソルがなくなるまで各ページを認証して取得する。ACK のバッチ上限は TypeScript で 50 件。

Cloudflare Worker はチャレンジ発行と封筒投入に共通の受付予算を適用する。1 分あたり送信元 IP につき 60 件、16 分割した各受付領域につき 300 件で、超過時は `429 rate_limit_exceeded`（`Retry-After: 60`）を返す。受信箱に未読封筒が 256 件を超える追加は `429 inbox_quota_exceeded` で拒否する。チャレンジは 5 分、未読封筒は 30 日で期限切れとなり、アラームを持つ Durable Object が期限切れ行を削除する。既存の保存領域には次回書き込み時にアラームが設定される。

### 6.2 受信者が確実に気づけるゼロ知識着信通知モデル（Profile B）
リレーは封筒の中身（送信者・件名・ファイル名）を復号できないため、通知は **「新着トリガーのみを標準プロトコルで配送し、受信側クライアントが回収・復号して人間向け通知を表示する」** 2 段階構成とする。メール通知が必要な場合はリレー本体に SMTP 機能を持たせず、外部の CloudEvents Webhook コンシューマとして疎結合に実装する。

1. **Web Push（RFC 8030 / RFC 8291 VAPID）— ブラウザ / PWA / モバイル向け**
   - 受信者は `POST /notifications/subscriptions`（鍵所有権証明必須）で `PushSubscription`（`endpoint`, `p256dh`, `auth`）を自身の `recipient_bucket` に登録する。
   - `/submit` 受理時、TypeScript リレーは本文を持たない Web Push を送信する。
   - Service Worker が Push を受信して `GET /inbox` を実行・ローカル復号し、OS 通知（「〇〇株式会社から『請求書.pdf』が届きました」）を表示する。
2. **Webhook（CloudEvents v1.0）— 組織システム / 常駐エージェント / 外部メールゲートウェイ向け**
   - 業務サーバー等は Webhook URL と共有シークレット（HMAC-SHA256 署名検証用）を登録し、`dev.sorane.delivery.inbox.updated` / `dev.sorane.delivery.receipt.issued` イベントを即時受信する。
   - `web_push`、`webhook`、`email_gateway` の全チャネルで、運用者が `DELIVERY_NOTIFICATION_HOSTS` に指定した完全一致のホスト名と HTTPS の既定ポートを使用する。登録時と送信時に検査する。資格情報付き URL、ローカル・プライベート・リンクローカル宛先を拒否する。リダイレクトは追従せず、外部送信は 5 秒で打ち切る。購読上限は 1 バケットにつき 8 件。未設定時は外部通知を送らない。Rust リレーは Webhook の新着送信に対応する。
3. **WebSocket / SSE（`GET /inbox/stream`）— アプリ開覧中の即時反映・バイナリ COSE 配信**
   - Cloudflare Durable Object の WebSocket Hibernation（非対応ノードではコンテナ等の SSE へ自動フォールバック）により、低コストでポーリングなしのリアルタイム着信と双方向シグナリングを実現する。
   - WebSocket 接続では Base64URL 膨張のない **生バイナリ COSE フレーム（`<= 512 KiB`）** をそのまま送受信できる。
   - **認証トークン露出防止**: URL クエリ文字列（`?token=...`）での認証トークン送信はアクセスログ・プロキシ履歴への漏洩を防ぐため**禁止**とし、ブラウザ WebSocket では接続直後の初回フレームで `COSE_Sign1` チャレンジまたは事前取得した短命 `sdd_sess_...` トークンを提示する。

### 6.3 eDelivery 基盤としての証跡（Verifiable Credentials）モデル（Profile C）
OASIS AS4 / eIDAS ERDS（電子配達記録郵便）に相当する「送った・引き渡した・受け取った」の非否認（Non-repudiation）を実現するため、W3C VC Data Model v2（`CoseSign1Proof2024` または SD-JWT VC）で以下の 3 層の証跡を発行・流通させる。

- **受付時の完全性検証不変条件**: リレーは `POST /submit` で受理・`SubmissionReceiptCredential` を署名発行する前に、必ず **`SHA-256(cose_bytes) === envelope_id`** を検証し、不一致時は `400 envelope_hash_mismatch` で拒否する（攻撃者による `envelope_id` 先取り・Receipt 汚染を防止）。

- **受領の範囲**：引渡証明の対象は、認証済みの受信箱から今回の ACK で実際に削除された ID のみ。既存の受領証レコードでは受領者の変更を拒否し、受付証明に記載された受領者と保存された受領者が食い違うレコードは取得を拒否する。
- **発行者の確認**：Cloudflare Worker は署名鍵を専用の Durable Object に保存する。利用者は信頼する配備設定から発行者 DID をピン留めし、`verifyDeliveryReceiptCredential(vc, expectedIssuerDid)` で署名と発行者を検証する。`GET /receipt-issuer` は現在の DID の確認に使える。以前に発行した証明の DID は切り替わらない。

```mermaid
sequenceDiagram
    participant S as 送信者 (Sender)
    participant R as リレー (Relay DID)
    participant Rec as 受信者 (Recipient)

    S->>R: POST /submit (COSE 封筒: 内側に sender 署名 + doc_sha256)
    Note right of R: SHA-256(cose_bytes) === envelope_id を検証
    R-->>S: 1. 送信受付証明 VC (Relay 署名: envelope_id, bucket, submitted_at)
    R->>Rec: 着信通知 (Web Push / Webhook / WebSocket)
    Rec->>R: GET /inbox & S3 Presigned GET で直接 DL → 復号・検証
    Rec->>R: POST /inbox/ack (+ 任意で 3. 受信者署名付き受領証明 VC)
    R-->>Rec: 2. 引渡証明 VC (Relay 署名: envelope_id, acked_at)
    R-->>S: 受領イベント通知 + 2. 引渡証明 VC / 3. 受信者受領証明 VC
```

| 証跡 VC | 発行者 | 発行タイミング | 主なクレーム（ゼロ知識との両立） | 用途・証拠能力 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 送信受付証明 VC**<br>(`SubmissionReceiptCredential`) | リレー<br>(`relay_did`) | `POST /submit` 検証・受理時 | `envelope_id`, `recipient_bucket`, `submitted_at`, `relay_url`, `sender_commitment` | 送信者が手元の `cose_bytes`（内側に `sender_did` 署名と `doc_sha256` を含む）と組み合わせることで、第三者に「この時刻にこの文書を預けた」ことを証明 |
| **2. 引渡証明 VC**<br>(`RelayDeliveryReceiptCredential`) | リレー<br>(`relay_did`) | `POST /inbox/ack` 時 | `envelope_id`, `recipient_bucket`, `acked_at`, `relay_url` | 受信者の鍵所有者がリレーから封筒を回収・ACK した事実の証明（受信者が受領証を返さない場合の否認防止） |
| **3. 受領証明 VC**<br>(`RecipientReceiptCredential`) | 受信者<br>(`recipient_did`) | 復号・`doc_sha256` 検証完了後 | `envelope_id`, `doc_sha256`, `sender_did`, `recipient_did`, `verified_at` | 受信者自身が「改ざんなく平文を復号・受領した」ことを署名した最強の End-to-End 証跡。`/inbox/ack` 時の添付または返信用封筒として送信者へ返却 |

- **長期検証（タイムスタンプ連携）**: リレー鍵や当事者鍵が将来ローテーション・失効しても証跡を検証できるよう、VC の `evidence` フィールドに RFC 3161 TSA トークンまたは透明性ログ（Merkle Inclusion Proof）を付与できる拡張ポイントを備える。

### 6.4 アクセス制御と E2EE の安全境界（S3 互換構成）
ファイル本体を S3/R2 に直接転送する場合、リレーは認証、保存先の選択、署名 URL の発行を担当する。

1. **暗号文とメタデータの境界**: 添付の復号に使う `blob_key` と `blob_iv` は、署名して暗号化した封筒の中に置く。リレーとストレージはオブジェクト識別子、転送サイズや時刻などの運用メタデータを処理し、宛先の公開鍵で保護された文書鍵は受信者が復号する。受信側はチャンク AEAD と全体のハッシュを検証し、改ざん、並べ替え、切り詰めを検出した場合は保存を確定しない。利用者別 S3 のアクセス資格情報は URL を署名するリレーが管理する。[保存先の設計](custom-s3-storage.md)
2. **S3/R2 バケットの完全非公開化と Presigned URL の厳格なスコープ制限**:
   - オブジェクトストレージ自体は **Public Access Block 有効** とする。
   - **アップロード（Presigned PUT）**: 鍵所有権証明・クォータ予約後に、単一の `blob_id`・宣言サイズ（`content-length`）・`x-amz-checksum-sha256`・短命 TTL を AWS SigV4 署名に固定して発行する。別人の既存 `blob_id` 上書きはリレー側の排他予約（`409 blob_owned_by_another_key`）で阻止する。なお、無料鍵生成による Sybil ストレージ枯渇を防ぐため、公開窓口ではリレー全体上限・レート制限に加え、`submission_policy`（`min_trust_level` / `pow_difficulty` / `require_oid4vp`）を適用する。
   - **ダウンロード（Presigned GET & フォールバック GET）**: `GET /blobs/:blob_id/presign-download` およびフォールバック `GET /blobs/:blob_id` の双方で鍵所有権証明を検証し、要求者が `owner` または `recipients` に含まれる場合のみダウンロードを許可する（無関係な第三者による帯域消費・総当たり取得を防止）。
   - **削除（GC）**: クライアントには S3 の削除権限を直接渡さず、リレーが `POST /inbox/ack` 時に参照カウント（`ackRecipient`）を減算し、全受信者が ACK した時点でバックエンドから `DeleteObject` を実行する。
3. **2 つの S3 配置モデル（受信者ホスト型 Push ＋ 送信者ホスト型 Pull）の両立**:
   - **受信者ホスト型（Push / 窓口受付）**: 受信者の `EndpointManifest.relays[]` が指す S3/R2 へ送信者が `presign-upload` 経由で直接 PUT する（申請・提出など、決まった窓口へ送りつける用途）。
   - **送信者ホスト型（Pull / データセット配布・オンデマンド共有）**: 送信者が自前の S3/R2 や送信者側リレーに暗号化 Blob を配置し、`BlobRef.blob_url`（短命 Presigned GET URL または送信者リレーのダウンロードエンドポイント、`hosting_mode: "sender_hosted"`）を COSE 封筒で伝える。
     - **IP 露出・検疫・SSRF ガード**: `submission_policy.quarantine_unknown_senders` 等に基づき、未確認送信者からの `blob_url` 自動フェッチは禁止し、本人確認またはユーザー承認後にのみ取得する。また、`blob_url` は `https:` スキームかつプライベート IP / ループバック除外を必須とする。
     - **GC 責任**: 送信者側 S3 は受信者が直接削除できないため、受信者が `POST /inbox/ack` で返す **受領証明 VC（`RecipientReceiptCredential`）** を受け取った送信者が自身の S3 から削除（＋ S3 ライフサイクル TTL で失効）する。

### 6.5 WebRTC 通話・P2P シグナリング仕様（Profile B）
`DeliveryPayload.kind` に通話シグナリング種別（`webrtc.offer` / `webrtc.answer` / `webrtc.ice` / `webrtc.bye` 等）を格納し、**COSE Sign-then-Encrypt で完全 E2EE 保護された WebRTC シグナリング** として運用できる。

1. **DTLS-SRTP 中間者攻撃の原理的防止**:
   - SDP 内の鍵指紋（`a=fingerprint`）ごと内側の `COSE_Sign1` で署名し、External AAD に `sender_did`・`recipient_did`・`call_id` をバインドするため、ゼロ知識リレーが DTLS フィンガープリントを差し替えて盗聴（MITM）することは不可能。
2. **「端緒（Offer）」と「後続（Answer / Trickle ICE）」の 2 段階配送**:
   - **着信の端緒（`webrtc.offer`）**: 相手がアプリを閉じていても確実に呼び出せるよう `POST /submit`＋ Web Push（`inbox_update` トリガー）で配送する。
   - **後続交換（`webrtc.answer` / `webrtc.ice` / `webrtc.bye`）**: 陳腐化が早い一時メッセージは 30 日保存の Inbox / Thread へ溜めず、**WebSocket（DO Hibernation）上のエフェメラル（非永続）な生バイナリ COSE フレーム** で低遅延交換する（`expires_at` による短 TTL で古い着信・ICE リプレイを破棄）。
3. **IP 秘匿モード（ペアワイズ DID との整合）**:
   - P2P 接続確立時は相手に通信元 IP が露出するため、ペアワイズ匿名性や高秘匿性を優先する通話ではクライアント側で `iceTransportPolicy: 'relay'`（TURN 経由強制）を選択可能とする。

### 6.6 OID4VCI / OID4VP 連携と本人確認済みユーザーへの認可フロー（Profile D）
`send`（COSE + WebSocket + S3）をトランスポート層として **OID4VCI**（OpenID for Verifiable Credential Issuance）および **OID4VP**（OpenID for Verifiable Presentation）を上に載せ、本人確認済みの相手だけにデータアクセスやアップロードを認可する。

1. **OID4VCI（VC 発行・資格付与の統合）**:
   - 発行者（自治体・法人・データセット提供元等）は、標準 OID4VCI エンドポイントまたは COSE 封筒（`DeliveryPayload.kind`: `oid4vci.offer` / `oid4vci.credential`）を通じて、ユーザーの `did:jwk`（`cnf.jwk` バインド）に紐づいた **SD-JWT VC / mDOC** を交付する。
2. **OID4VP による 2 つの認可フロー**:
   - **データアクセス認可（Pull 型：送信者ホスト S3 へのアクセス権付与）**:
     1. 要求者がデータセットを要求、または送信者が `oid4vp.request`（`presentation_definition` / DCQL ＋使い捨て `nonce`＋`expires_at`）を COSE 封筒 / WebSocket で送信する。
     2. 要求者はウォレットから本人確認 VC（デジタル認証アプリ・g-Biz ID・属性 VC 等）の `vp_token`（`kb+jwt` で `nonce`・`aud == verifier_did`・`cnf.jwk == requester_did` を証明）を `oid4vp.response` として返送する。
     3. 送信者（または認可ゲートウェイ）が VP の `nonce` 未使用性・`aud` 一致・`expires_at` 期限内を検証し、適格者に対してのみ `BlobRef.blob_url`（短命 Presigned GET URL）と復号鍵 `blob_key` を COSE 封筒で返却する（別検証者への VP 使い回し／Cross-Verifier Replay を防止）。
   - **窓口アップロード認可（Push 型：受信者 S3 への書込制限）**:
     - TypeScript リレーでは `require_oid4vp: true` の宛先への `POST /submit`、`POST /blobs/presign-upload`、`POST /blobs/multipart/initiate`、フォールバックの `PUT /blobs/:blob_id` に `x-delivery-oid4vp` が必要。Blob の宛先は `recipients` または `x-delivery-recipients` で指定する。
     - 標準の検証経路は信頼済み発行者の SD-JWT、保持者鍵、オーディエンス、リレー発行の使い捨て nonce を検証し、`accepted_vc_types` が空でなければ検証済みの `vct` を照合する。鍵所有権を示すセッショントークンと VP は別に提示する。nonce は操作ごとに取得する。multipart の後続操作は認可済みの予約と所有者に従う。
     - 未提示は `403 oid4vp_required`、提示の検証失敗は `401 oid4vp_verification_failed`。Rust リレーには発行者付き VC 検証経路がないため、OID4VP 必須の要求を `403 oid4vp_verifier_unavailable` で拒否する。予約済み・検証済みエイリアスも登録・解決を制限する。

`verifyOid4vpPullResponse` は外部の検証器が発行者と署名を暗号学的に確認した結果を受け取り、nonce、オーディエンス、鍵、有効期限、種別を照合する補助関数である。OID4VCI の発行と Pull の提示の暗号検証は発行者・認可ゲートウェイが担う。


---

## 7. BCP（事業継続計画）＆災害・リージョン断絶耐性仕様

本基盤は「特定クラウド・特定 IdP・特定リージョンの停止」を前提とした **Survivable Delivery（生残性のある文書配送）** を要件とし、[`protocol/delivery-client.ts`](../../protocol/delivery-client.ts)・[`protocol/drop-transport.ts`](../../protocol/drop-transport.ts)・[`test/bcp-multi-relay.test.mjs`](../../test/bcp-multi-relay.test.mjs) で以下の BCP 動作を規定・検証している。

### 7.1 障害シナリオ別の縮退・継続マトリクス

| 障害シナリオ | 影響範囲 | 自動縮退・継続メカニズム | 復旧・同期挙動 |
| :--- | :--- | :--- | :--- |
| **Primary HTTP Relay 障害**<br>（Cloudflare Workers / DO 停止等） | 優先度 1 リレーへの送信・取得不可 | `EndpointManifest.relays[]` の `priority` 順フォールバック（`mode: 'fallback'`）または並列マルチキャスト（`mode: 'fanout'`）で `priority: 2`（Google Cloud / GovCloud 等）へ自動切替 | `envelope_id = SHA-256(cose_bytes)` の冪等性により、復旧後に生存ノードと重複なく合流 |
| **全 HTTP Relay 障害**<br>（主要クラウド全滅・広域通信制限） | HTTP `/api/delivery/v1` 全滅 | **Ad-hoc Dead Drop**（`github-drop`, `gitlab-drop`, `googledrive-drop`）へ自動縮退し、`<bucket64>-<envelope_id>.sdd`（旧 `<bucket12>-` も互換読取）を `createOnly` で非上書き配置 | `ackInboxEnvelopes` で `dropAuth` 指定時は Drop 先も GC 削除。制約: スレッド・大容量 Blob 非対応のためインラインモード（`<= 64 KiB`）へ縮退 |
| **インターネット完全断絶**<br>（避難所・孤立拠点） | 全クラウド・Git API 到達不可 | `spot1:` / `sdd1:` による静止 QR コード輸送、ローカル Wi-Fi AP HTTP リレー、ブラウザ IndexedDB 送信キューで一時保持 | 回線回復後、キュー内封筒を生存リレーへ自動再送（冪等重複排除） |
| **IdP / ディレクトリー障害**<br>（GitHub / Google / OIDC / 法人番号 DB 停止） | 新規エイリアス解決・OAuth ログイン不可 | **送信側**: `AliasVaultStore` の TOFU ピン留め済み `(did:jwk, EndpointManifest)` で暗号化継続<br>**受信側**: `GET /inbox`・`POST /inbox/ack`・`/threads*`・`DELETE /blobs/:id` は **ルート鍵（`did:jwk`）チャレンジ署名のみ**で認可・回収 | IdP 復旧後に `forceRefresh` で最新 `Manifest.seq` を再取得 |

### 7.2 マルチリレー回収・状態マージ・ゾンビ封筒防止の不変条件

1. **封筒回収の完全性と重複排除（`collectInboxFromRelays`）**:
   - 受信クライアントは設定された全リレー（HTTP リレーおよび Ad-hoc Drop）を巡回し、一部リレーがタイムアウト・5xx・ネットワーク断を起こしても中断せず、生存リレーから回収した封筒と `errors[]` を返却する。
   - 回収した封筒は `envelope_id` をキーとして重複排除し、どのリレーから取得したかを `sources[]` に記録した上で `received_at` 昇順に整列する。
2. **ゾンビ封筒防止（`ProcessedEnvelopeStore` + Opportunistic Re-Ack）**:
   - リレー B の停止中に `ackInboxEnvelopes` を実行するとリレー A からのみ削除されるが、クライアントが [`createProcessedEnvelopeStore`](../../protocol/delivery-client.ts) に処理済み `envelope_id` と未 ACK リレー一覧（`pendingRelays`）を永続化する。
   - リレー B 復旧後の `collectInboxFromRelays` は、既知の `envelope_id` を UI へ再出現させず即除外した上で、復旧リレーへバックグラウンドで `POST /inbox/ack`（または Drop GC）を自動再送する（At-Most-Once Delivery）。
3. **双方向スレッド状態のマージ（`getDeliveryThreadFromRelays` / `listDeliveryThreadsFromRelays`）**:
   - リレー間でスレッド状態の同期を行わないため、クライアントは全 HTTP リレーからスレッドを取得して結合する。
   - `DeliveryThreadRecord` は **`updated_at` が最大（最新）のレコード**を採用し、メッセージ一覧は `message_id` で重複排除した上で `created_at` 昇順にマージする。
   - これにより、Primary 停止中に Backup へ投稿されたメッセージ（例: `msg-2`）と、Primary 復旧後に Primary へ投稿されたメッセージ（例: `msg-3`）が欠落なく統合される。
4. **大容量 Blob の冗長化と認可削除（`uploadEncryptedBlobToRelays` / `downloadEncryptedBlobFromRelays` / `ackInboxEnvelopes`）**:
   - 従来の Blob は `blob_id = SHA-256(encrypted_bytes)` の Content-Addressed 形式であり、`fanout` で複数リレーへ複製可能。一回読みの形式は `blob_id` で保存先を参照し、`cipher_sha256` で暗号文を検証する。受信側は生存中の任意のリレーからダウンロードし、`plain_sha256` と `blob_key` / `blob_iv` で完全性検証・復号を行う。
   - `PUT /blobs/:id` 時に `x-delivery-recipients` ヘッダで受信者バケットを認可しておくことで、受信側が `POST /inbox/ack` 時に生存リレー上の紐づく Blob も安全に削除できる。

### 7.3 鍵階層分離・TOFU 保護・今後の拡張課題
1. **クライアント側 TOFU ロールバック／DID 変更防御（実装済み）**:
   - [`resolveAliasWithVaultCache`](../../protocol/alias-vault.ts) は `forceRefresh: true` の再解決時でも、ピン留め済み `did` からの無断変更（`allowDidChange` 明示時以外）および `manifest.seq` の巻き戻し・同一 `seq` での別署名（Equivocation）を拒否する。
   - サーバー側でも `/accounts/bind`・`/accounts/bind-oidc`・`/aliases/bind` の全経路で既存 Manifest に対する `seq` 巻き戻し・equivocation を `409 stale_manifest_seq` で拒否する。
2. **3 層鍵階層とルート鍵移行（実装済み）**:
   - `EndpointManifest`（[`delivery-protocol-v2.schema.json`](../schemas/delivery-protocol-v2.schema.json)）の `signing_keys[]`（端末別・代理運用署名サブ鍵）、`encryption_keys[].status` / `decrypt_only_until`（復号猶予期間）、および双方向署名付き `successor`（`KeySuccessionCert`、`POST /manifests/:key_hash/succeed`）を TS / Rust リレーおよびクライアントで実装済み。運用サブ鍵を失効しても `subject_did` と `recipient_bucket` が維持される。
3. **クライアント側検疫と `submission_policy`（実装済み）**:
   - `EndpointManifest.submission_policy`（`min_trust_level`, `pow_difficulty`, `quarantine_unknown_senders`, `require_oid4vp`, `accepted_vc_types`, `allow_delegated_agents`, `require_human_countersign_for_agents`）による未確認送信者からの `blob_ref` 自動取得保留・隔離および TS / Rust リレー双方での OID4VP 窓口書込制限を実装済み。
   - Rust クライアントは署名検証の前に必要な DEFLATE 展開の出力を `min(64 MiB, max(1 MiB, 圧縮バイト数 × 200))` に制限する。
4. **端末喪失時のルート鍵リカバリ・Anti-Entropy・長期タイムスタンプ（次期拡張）**:
   - パスキー PRF による鍵バックアップ／紙 QR 分散、復旧後のスレッド差分書き戻し、および §6.3 の送達証跡 VC に対する RFC 3161 TSA・透明性ログ連携を整備する。

---

## 8. 段階的実装状況

### Phase 1: 鍵ベース DID ＋ GitHub・GitLab 連携 ＋ Sign-then-Encrypt（Cloudflare 無料枠）— 実装済み
- **鍵・Manifest**: ブラウザ（Web Crypto）でルート鍵（`did:jwk`）と暗号化サブ鍵を生成し、署名付き Endpoint Manifest を GitHub（Gist/Repo）・GitLab（Repo/Snippet）・`send.sorane.dev`・Cloudflare Node へ配置可能。
- **暗号**: [`protocol/cose-envelope.ts`](../../protocol/cose-envelope.ts) / [`protocol/delivery-envelope.ts`](../../protocol/delivery-envelope.ts) / [`crates/send-crypto/src/cose.rs`](../../crates/send-crypto/src/cose.rs) で `COSE_Sign1` + `COSE_Encrypt`（X-Wing / P-256）と External AAD バインディングを実装済み。
- **文書連動**: Markdown（Frontmatter）および構造化ペイロードからの `recipient_did` 抽出・宛先不一致ブロックを実装済み。

### Phase 2: マルチクラウド Public Node（Cloudflare + Cloud Run / 5 クラウド KVS）＋ 大容量 Blob 配信 — 実装済み
- **Google Cloud Node（ステートレス KVS 一本化）**: 旧 Firebase Functions アダプタ（`deploy/firebase/`）は廃止され、トランザクション保証と Read-time TTL を備えたステートレス KVS ドライバ（[`worker/firestore-kv.ts`](../../worker/firestore-kv.ts) / [`crates/send-relay-bin/src/firestore_kv.rs`](../../crates/send-relay-bin/src/firestore_kv.rs)）＋ GCS + Cloud Run（[`deploy/gcp/deploy-cloud-run.sh`](../../deploy/gcp/deploy-cloud-run.sh)）へ一本化済み。
- **クライアント Fan-out / 冪等回収**: 送信時の自動フォールバック／並列送信と、受信時のマルチノード巡回・`envelope_id` 重複排除を実装済み。
- **Blob ハイブリッド**: R2 / GCS / S3 互換 / Azure Blob の `BlobStore` / `ObjectStore` とチャンク AEAD ストリーミング Multipart（TS / Rust / Go / Android / iOS）を実装済み。

### Phase 3A: 汎用 OIDC RP ＋ Google Account / Workspace（`hd`）先行連携 — 実装済み
- **汎用 OIDC ID Token 検証**: [`worker/oidc-provider.ts`](../../worker/oidc-provider.ts) で JWKS RS256/ES256 検証およびサーバー設定固定の `acceptedIssuers` / `expected_audience` 検証を実装済み。
- **組織ドメイン検証（`hd`）**: Google Workspace の `hd` クレームと `email_verified` を検証し、`google:hd:` / `google:email:` エイリアスへ厳格バインドする。

### Phase 3B: ガバメントクラウド移植（5 クラウド KVS・Rust フルパリティ）＋ g-Biz ID・デジタル認証サービス連携 — 実装済み
- **コンテナ移植**: Node（[`deploy/container/server.mjs`](../../deploy/container/server.mjs)）および Rust（[`crates/send-relay-bin/`](../../crates/send-relay-bin/src/main.rs) — サーバー側 S3 Multipart・`/storage/buckets` CRUD・SD-JWT OID4VP 検証・`/accounts/*`・CORS・フォールバック Blob SHA-256 検証を含む TS/OpenAPI フルパリティ）の双方で SQLite ローカルモードと 5 クラウドステートレス KVS モード（Firestore / DynamoDB / Valkey / OCI NoSQL / Cosmos DB）を提供済み。詳細は [KVS バックエンド・Immutable コンテナ設計書](kvs-stateless-containers-ja.md) を参照。
- **法人・個人連携**: g-Biz ID（OIDC）による法人鍵バインディング、および OpenID4VP / ISO 18013-5 mDOC（[oid4vp-mdoc-dc-api.md](oid4vp-mdoc-dc-api.md)）による本人確認 VC/VP の暗号化ペイロード内包を統合済み。

---

## 9. 評価環境の配備・環境変数・セキュリティ不変条件

評価用の公開リレーには合成データとテスト鍵を使う。サービスの可用性、負荷、障害復旧、鍵や資格情報のローテーションは、配備先ごとに検証する。[検証範囲](../../README.md#validation-status)

### 9.1 Cloudflare Worker とコンテナの環境設定
- **Cloudflare Durable Object SQLite**: [`wrangler.jsonc`](../../wrangler.jsonc) に `DELIVERY_RELAY`（`DeliveryRelay`）をバインドし、[`worker/index.ts`](../../worker/index.ts) から `/api/delivery/v1/*` を SQLite 永続化で処理する。
- **大容量 Blob 永続化（R2 / S3 互換）**: ワンショット上限（生バイナリ `512 KiB`、`sdd1:` JSON 文字列上限 `700 KiB`）超の暗号化添付（`BlobRef`）を永続化する場合は Cloudflare R2 バケット（`DELIVERY_BLOBS`）または S3 互換 Presign 設定をバインドする。
- **環境変数 / シークレット**（[`deliveryRelayOptionsFromEnv`](../../worker/delivery-relay.ts) 経由で Cloudflare Worker と Node コンテナが共通で読み込む）:
  - `VC_TRUSTED_ISSUER_JWKS`: `vc_attested` 登録時に検証する信頼済み Issuer（JPKI ブリッジ・商業登記 VC 等）の JWKS JSON マップ。未設定時はフェイルクローズ（`401`）。
  - `DELIVERY_TENANT_AUTH_TOKENS`: `person:blind:*` 解決用の `{ "<tenant_id>": "<bearer_token>" }` JSON マップ。
  - `DELIVERY_BLIND_READ_TOKEN`: 管理者/運用者向けの `person:blind:*` 読み取り用 Bearer トークン。
  - `TRUSTED_VC_ISSUERS`: 動的発見（did:web / OpenID 構成 → JWKS）を許す Issuer の許可リスト。ホスト名だけの項目（`issuer.example.jp`）はそのホスト自身の Issuer（`https://issuer.example.jp`・`did:web:issuer.example.jp`）だけに一致し、パス付きテナント（`https://host/tenant`・`did:web:host:tenant`）は完全一致で個別に列挙する。did 文書は `id` が `iss` と一致し、鍵は `assertionMethod` が指すもののみ。OpenID 構成は `issuer` が `iss` と一致すること。発見文書は 64 KiB まで、失敗は 60 秒キャッシュ。

### 9.2 セキュリティ不変条件と回帰テスト
1. **呼び出し元指定 OIDC 鍵の信頼禁止（#304）**: `POST /api/delivery/v1/accounts/bind-oidc` および `/aliases/bind` では、リクエストボディ由来の任意 `jwks_uri`・`accepted_issuers` 等で検証鍵を差し替えられないようサーバー設定プリセットを優先し、未検証 VC も拒否する。
2. **Blob ID パスインジェクション防止（#317）**: `blob_id` は Relay URL 組み立て前に必ず 64 桁の小文字 SHA-256 hex（`/^[a-f0-9]{64}$/`）であることを検証する。
3. **ダウンロード Blob URL の遅延解放（#319）**: ブラウザ側での復号ファイル保存時は `URL.revokeObjectURL` を即時実行せず、ダウンロード開始後に遅延解放する。
   - **テナント PoP JWT の再利用禁止**: `person:blind:*` 解決に使う did:web / https テナント JWT は `iat`・`exp`・`jti` 必須。寿命（`exp - iat`）は 5 分以内（Relay のチャレンジ TTL と同じ）、`iat` の未来ずれは 60 秒まで。使用済み `jti` は失効まで Isolate 内キャッシュで拒否する（別 Isolate への 5 分以内の再送は検出できない）。
   - **Blob の所有者と容量上限・CC 保護・GC サイクル**: `PUT /blobs/{id}` は他の書き込みと同じ鍵チャレンジ署名が必須で、アップロードした鍵（バケット）を所有者として記録する（R2 は customMetadata と `owners/<bucket>/<id>` マーカー、コンテナはサイドカー `<id>.owner`）。`DELETE` およびフォールバック `GET` は所有者または認可済み受信者の署名のみ（他鍵は 403）。1 鍵あたりの保存量は 200 MiB まで（`507 blob_quota_exceeded`）、Isolate 内メモリストアは全体 256 MiB、コンテナは全体 `BLOB_MAX_TOTAL_BYTES`（既定 10 GiB）まで（`507 blob_store_full`）。所有権は排他的作成で決まる（R2 は `If-None-Match: *`、コンテナはサイドカーの `wx`）ため、同じ id への同時 PUT でも最初の 1 鍵だけが所有者になり、既存 id への他鍵の PUT は `409 blob_owned_by_another_key`、所有者自身の再 PUT は容量を増やさない `200`。複数受信者（CC）へ同一 `blob_id` を共有した場合、`POST /inbox/ack` は `ackRecipient` により当該受信者を `recipients` から外し、全受信者が ACK した時点または 30 日 TTL（`DEFAULT_DELIVERY_TTL_MS`）の GC サイクル（`pruneExpired`）で削除する。
   - **Atomicity（原子的保証）と Eventual Consistency（結果整合）の境界**: 単一の Durable Object / SQLite トランザクション内では `putManifest` の `seq` 単調性・`consumeChallenge` の使い捨て消費・`putBlob` 容量予約・`ThreadStore` 参加者上限（`<= 16`）が厳密に原子的に成立する。一方、R2 バケット全体容量・複数 Isolate 間の `jti` リプレイキャッシュ・複数リレー間の非同期配送/スレッド統合は結果整合（Eventual Consistency）として扱う。
4. **自動検証スイート**:
   - `npm run check:worker && npm test`（単体・API・SQLite/Firestore ストア・OpenAPI 契約テスト）
   - [Sorane Docs のブラウザ E2E](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/scripts/test-delivery-browser.mjs) では、Docs UI と組み合わせた DID 生成・エイリアス解決・TOFU Vault・暗号化添付送受信を確認する。

### 9.3 機械可読仕様と Lean 4 による形式検証
- **機械可読仕様**:
  - データモデル（JSON Schema Draft 2020-12）: [`docs/schemas/delivery-protocol-v2.schema.json`](../schemas/delivery-protocol-v2.schema.json)
  - Relay HTTP API（OpenAPI 3.1.0）: [`docs/schemas/delivery-relay-v1.openapi.json`](../schemas/delivery-relay-v1.openapi.json)
  - 実装定数・全エンドポイント入出力との契約整合性は [`test/delivery-schema.test.mjs`](../../test/delivery-schema.test.mjs) で自動検証する。
- **Lean 4 形式検証スイート（[`docs/formal/delivery/`](../formal/delivery/README.md) / [CI ワークフロー](../../.github/workflows/delivery-formal.yml)）**:
  - `DeliverySpec.Crypto`: `X-Wing` 優先時の古典鍵非混在（HNDL 保持）、Algorithm Confusion 拒否、External AAD による宛先バインディングを証明。
  - `DeliverySpec.Directory`: 予約接頭辞への `self_asserted` 拒否、`person:blind:*` 未認証解決の存在オラクル非干渉（Non-Interference）、他 DID からの奪取・解除拒否、`Manifest.seq` 狭義単調増加を証明。
  - `DeliverySpec.Bcp`: 部分障害下での配信可能性・回収完全性、マルチリレースレッド統合（`updated_at` 最新優先）の結合律・冪等性、参加者上限（`<= 16`）、Blob 排他的所有権・容量上限定理を証明。
  - `DeliverySpec.Trace`: TOFU Vault の無断 DID 変更・`seq` ロールバック・equivocation 拒否、および `seal -> fanout -> partial_outage -> collect -> open -> ack` の End-to-End 配送トレースにおける生残性・機密性・ACK 削除、Tombstone によるゾンビ封筒抑止、Drop `createOnly` 非上書き、サブ鍵失効時のバケット不変性を証明。
  - `DeliverySpec.Concurrency`: `putBlob` と `pruneBlob`・`addThreadParticipant`・`pinVault` の任意インターリーブ（Small-step 遷移）において Blob 容量上限・スレッド参加者上限（`<= 16`）・TOFU DID 不変性が保たれることを証明。
  - `DeliverySpec.Adversary`: ネットワーク上の Dolev-Yao 能動的攻撃者（傍受・リプレイ・外側再ラップ・侵害鍵偽造）に対し、非侵害送信者のなりすまし不可能（`dolev_yao_no_impersonation`）および意図しない受信者への誤配送不可能（`dolev_yao_no_misdelivery`）を証明。
  - `DeliverySpec.Refinement`: スレッド状態の単調 Lattice 収束（`statusJoin_assoc`）、運用サブ鍵の失効/期限切れ拒否と `KeySuccessionCert` 双方向署名強制、PoP JWT 時刻窓/リプレイ境界、および CC 共有 Blob の未読受信者保護（`cc_unread_recipient_blob_preserved`）を証明。
  - `DeliverySpec.DataPlaneAndAuthz`: チャンク AEAD の並べ替え・末尾切り詰め拒否、Pull 型 `blob_url` の未確認送信者検疫、OID4VP リプレイ／Cross-Verifier 転用／鍵バインド不一致拒否、WebRTC 期限切れ・異 `call_id` 拒否、さらに `POST /submit` の `envelope_id` ハッシュ一致検証・通知エンドポイント SSRF 防止・フォールバック `GET /blobs/:id` 認可・WebSocket クエリトークン禁止を証明（`lake build` で `sorry` なし検証済み）。

---

## 10. スタンドアロン発見性・Matrix 相互補完・Web PWA / Passkey クライアント

コンテナを常駐させずに `send` 単体でも導入・発見・送受信を完結でき、かつ Matrix とも疎結合に連携できるよう、以下の二層モデルとクライアント基盤を規定する（詳細は [DID 名前解決設計書 §8–§9](did-name-resolution.md) を参照）。

1. **Trust Anchor と Discovery Hint の直交分離**:
   - 不変の正規 ID は常に `KeyHash`（`= sha256(did:jwk)`）とし、ホスト名・ドメイン・ホームサーバーに依存しない BCP を維持する。
   - 発見ヒントとして `web:<domain>`（`WellKnownSendDescriptor`）、`acct:<user@domain>`（RFC 7033 WebFinger）、DNS TXT（`_sorane-send.<domain>`）、`matrix:@user:server`（`MatrixEndpointBinding`）、およびオフライン交換用の `send://v1/<key_hash>` URI・`SignedContactCard` を提供する。
   - すべての記述子は `did:jwk` による `COSE_Sign1` 自己署名を必須とし、解決後はローカルの `TofuVault`（`crates/send-client` / `AliasVaultStore`）へピン留めする。正当な鍵交代は `KeySuccessionCert` のみで許可する。
2. **サーバーレス共有リレーと静的 Web クライアント（PWA）**:
   - 既定の公開リレー（`https://send.sorane.dev`：Cloudflare Workers + Durable Objects SQLite）と静的ホスティング完結型 PWA（[`site/app/`](../../site/app/index.html) → `/app/`）により、自前コンテナなしで鍵生成・Manifest 公開・TOFU 連絡先管理・E2EE 送受信を行える。
3. **Passkey（WebAuthn PRF）によるクロスデバイス鍵保護**:
   - [`protocol/findability.ts`](../../protocol/findability.ts) において、同期型 Passkey の `prf` 拡張から導出した HKDF-SHA256 鍵で `did:jwk` 秘密鍵群と TOFU 連絡先を暗号化（`WrappedVaultEnvelope`: `sorane.send.wrapped-vault.v1`）する方式（および PBKDF2-SHA256 フォールバック）を規定する。同一 RP ID と Associated Domains / Digital Asset Links を構成することで、Web PWA と将来のネイティブスマホアプリ間で同一の鍵を共有できる。
