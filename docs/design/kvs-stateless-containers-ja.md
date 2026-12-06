# KVS バックエンド・Immutable コンテナ・Confidential Computing 設計書

[English reference](kvs-stateless-containers.md) · 日本語

> **ステータス**: 実装済み（PR #23 / #25 / #26 および Rust Valkey TLS・OCI RSA 署名拡張）。Cloudflare Workers + Durable Objects SQLite の構成は維持しつつ、Cloudflare 以外の 5 クラウド（Google Cloud / AWS / さくらのクラウド / OCI / Azure）で RDB を使わず低コストかつ安全に Node / Rust ステートレスコンテナを運用する設計および実装仕様を定める。
> **関連ドキュメント**: [汎用分散文書配信基盤 設計書](distributed-document-delivery-ja.md) / [利用者別の S3 保存先と大容量転送](custom-s3-storage-ja.md) / [DID 名前解決設計書](did-name-resolution-ja.md) / [エージェント委任と MCP の設計](agent-delegation-and-mcp-ja.md) / [SLSA・SBOM・CBOM ガイド](../security/slsa-sbom-cbom-ja.md) / [Google Cloud ゼロコスト試験ノード配備ガイド](../../deploy/gcp/README.md)

---

## 1. 背景と目的

### 1.1 なぜ RDB から KVS へ移行するのか
Cloudflare では Durable Objects（SQLite 組み込み）により常時課金の RDB なしでサーバーレス永続化が成立する。一方、Cloudflare 以外のクラウド（ガバメントクラウド対象 5 社を含む）でコンテナ（Cloud Run / ECS Fargate / Container Apps 等）を動かす場合、以下の課題がある。

1. **RDB の固定費**: マネージド RDB（Cloud SQL / RDS / Aurora Serverless 等）はアイドル時でも最小インスタンス・最小 ACU の常時課金が発生し、小〜中規模や BCP 待機系ノードの運用コストを押し上げる。
2. **現行コンテナ実装の単一ノード制約**: 現行の Node コンテナ（[`deploy/container/server.mjs`](../../deploy/container/server.mjs)）および Rust コンテナ（[`crates/send-relay-bin/`](../../crates/send-relay-bin/src/main.rs)）はローカル SQLite とローカルファイルシステムを前提としており、水平スケールやスケールトゥゼロができない。
3. **ドメイン特性との適合**: soraneSend リレーの全データモデルには JOIN もアドホック検索もなく、すべて「キー指定の読み書き」「パーティション内レンジ取得」「条件付き更新（CAS）」「TTL 自動失効」で表現できる。

### 1.2 設計原則
1. **最初から Immutable / 完全ステートレスに設計する**: インメモリ状態を残して「単一レプリカ制約」等の制限事項を後追いするのではなく、5 クラウド × 2 ランタイム（Node / Rust）展開の前提として最初から完全ステートレス・Read-Only Root Filesystem で動作する契約に統一する。
2. **5 クラウドの最小公倍数（Single-Table Ordered Conditional KVS）**: 最初に **Google Cloud（Cloud Run + Firestore + GCS）** でリファレンス実装を完成させるが、Firestore 固有クエリ（`array-contains` や任意フィールド集計）には依存せず、後続の AWS / さくら / OCI / Azure へ薄いドライバ追加のみで展開できる共通 `KvBackend` 抽象を採る。
3. **Node / Rust 間の KVS スキーマ完全互換**: 同一 KVS スキーマを Node 版と Rust 版で共有し、同一バックエンド上での混在稼働・無停止切替を可能にする。
4. **Rust 版の Confidential Computing（TEE）親和性**: Immutable な単一静的バイナリを標準形とし、通常コンテナとしても TEE（AMD SEV-SNP / Intel TDX）コンテナとしても同じ基盤で動作させ、TEE 有効時に鍵保護・Remote Attestation を上乗せできるようにする。
5. **非目標**: リレーノード間の DB 同期は引き続き行わない（Shared-Nothing / DTN モデルを維持する）。

---

## 2. 現行コンテナ実装の課題棚卸し

KVS・Immutable 化とあわせて解消すべき現行実装の課題を整理する。

### 2.1 ステートレス化を阻むインメモリ状態（TS / Rust 共通）

| 状態 | 現行箇所 | 現行の問題 | Immutable 設計での移行先 |
| :--- | :--- | :--- | :--- |
| **受領証署名鍵 (`relaySigningKey`)** | [`deploy/container/server.mjs`](../../deploy/container/server.mjs#L654-L672)（未注入→起動毎ランダム生成）<br>[`crates/send-relay-bin/src/main.rs`](../../crates/send-relay-bin/src/main.rs#L44) | 再起動・複数台起動のたびに `GET /receipt-issuer` の DID が変わりピン留め検証が破綻 | Secret Manager / KMS / 環境変数（または KVS へ `put_if_absent`） |
| **短命セッション (`sdd_sess_*`)** | TS: [`storeAuthSessions`](../../worker/delivery-relay.ts#L483-L492) (`WeakMap`)<br>Rust: [`DelegatedSessionStore`](../../crates/send-relay-bin/src/router.rs#L70-L98)（委任分のみインメモリ） | 発行と利用が別コンテナに飛ぶと `401` | KVS（通常＋Profile E 委任を統合、TTL 5 分） |
| **PoP JWT `jti` / OID4VP Nonce** | TS: [`worker/vc-verifier.ts`](../../worker/vc-verifier.ts#L738-L750)（インメモリ `Map`）<br>Rust: `oid4vp_nonces` テーブル（TTL なし・無限増殖） | 別コンテナ間のリプレイ見逃し／DB 無限肥大 | KVS `put_if_absent`（TTL 5 分） |
| **レートリミッター** | Node: 未実装<br>Rust: [`RateLimiter`](../../crates/send-relay-bin/src/router.rs#L276-L309)（インメモリ） | Node 無防備、Rust は台数倍に緩和 | KVS 原子的カウンタ + TTL、またはクラウドエッジ（Cloud Armor / WAF 等） |
| **Blob 本体（フォールバック PUT）** | Node: ローカル FS (`createFileBlobStore`)<br>Rust: SQLite `blob_data` テーブル | コンテナ間で共有不可・WAL 肥大化・KVS 上限超過 | オブジェクトストレージ（GCS / S3 等）へ一本化 |

### 2.2 個別実装のバグ・運用ギャップ
- **Node コンテナ（[`deploy/container/server.mjs`](../../deploy/container/server.mjs) / [`Dockerfile`](../../deploy/container/Dockerfile)）**:
  - 同一 SQLite への 5 重 `DatabaseSync` オープンと `createSqliteDeliveryRelayStore` の `busy_timeout` 漏れ。
  - 期限切れ `challenges` / `envelopes` / ローカル Blob の GC 未実行。
  - `putEnvelopes` の Inbox 上限（256 件）および `createSqliteDeliveryThreadStore` のメッセージ上限（200 件）の欠落。
  - `listThreadsForParticipant` の全スレッド走査と、`createFileBlobStore.sums()` の全 `.owner` ファイル $O(N)$ 走査・`ackRecipient` のレースコンディション。
  - `delivery_envelopes` の主キーが `envelope_id` 単独で、CC 封筒を同一リレー上の複数バケットへ投入した場合に衝突する潜在問題（DO 版はバケット別シャードのため衝突しない）。
  - リクエスト URL が `http://` 固定でリバースプロキシ配下の `X-Forwarded-Proto: https` を無視し、SD-JWT `aud` 既定値が不一致になる。
  - `SIGTERM` / `SIGINT` による Graceful Shutdown の欠如。
- **Rust コンテナ（[`crates/send-relay-bin/`](../../crates/send-relay-bin/src/main.rs) / [`Dockerfile`](../../deploy/rust/Dockerfile)）**:
  - `ack_blob_recipient` / `delete_blob` が `blob_meta` のみ削除し `blob_data` を消し忘れている。
  - `oid4vp_nonces` が `purge_expired` で削除されず無限増加する。
  - `Mutex<Connection>` で Tokio ワーカー上で同期ロックしている。`axum::serve` に Graceful Shutdown がない。
  - TS 版との機能差：Threads API 未実装、`/storage/buckets` が `501` スタブ、`DELETE /blobs/{blob_id}` 未実装、発行者付き OID4VP 検証未実装。
- **旧 Firebase Functions アダプタ（廃止済み）**:
  - 旧 `deploy/firebase/firestore-delivery-store.ts` / `firebase.json` は `runTransaction` を使わず非原子的（TOCTOU 競合）であり、フォールバック Blob をプロセス内 `Map` に保持していたため廃止され、Cloud Run 向けステートレス KVS ドライバ（[`worker/firestore-kv.ts`](../../worker/firestore-kv.ts) / [`crates/send-relay-bin/src/firestore_kv.rs`](../../crates/send-relay-bin/src/firestore_kv.rs)）へ一本化された。

---

## 3. Immutable コンテナ契約

すべてのクラウドコンテナ配備（Node / Rust）は以下の契約を満たす。ローカル開発・単体テスト用の SQLite / メモリストアは明示的オプトイン（例: `STORAGE_BACKEND=sqlite|memory`）として残すが、クラウド配備の既定は `kvs` とする。

1. **Read-Only Root Filesystem**: コンテナ内に永続データを一切書かない（`--read-only`、永続ボリューム不要）。
2. **プロキシ・オリジン整合**: 本番配備ではHTTPSの `RELAY_PUBLIC_URL` を必須とする。署名付きreceipt、OID4VP audience、storage grant、通知payloadのoriginを `Host`、`X-Forwarded-Host`、`X-Forwarded-Proto` から導出せず、未設定のローカルprocessではloopback listenerだけを使う。rate limit の識別子は、`TRUST_PROXY=true` の場合に限り `X-Forwarded-For` の検証済み最右IPを使い、それ以外ではTCP接続元を使う。他のクライアント指定IPヘッダーは無視する。`TRUST_PROXY` は、`X-Forwarded-For` を追記または置換するproxy経由でしかrelayへ到達できない構成に限って有効化する。
3. **Graceful Shutdown**: `SIGTERM` / `SIGINT` 受信時に新規接続受付を止め、進行中リクエスト（最大シャットダウン猶予内）を完了させてから外部クライアントを閉じる。
4. **常駐タイマーの廃止と保護付きメンテナンスエンドポイント**:
   - `challenges`・`sessions`・`nonces`・`envelopes`・`rate_limits` の失効は **KVS ネイティブ TTL** に完全委譲し、プロセス内 `setInterval` / `tokio::spawn` GC ループを廃止する。
   - 外部 S3 への `AbortMultipartUpload` / `DeleteObject` リトライが必要な `maintainCustomUpload`（利用者別 S3）および期限切れ Blob の S3 側削除のみ、**`POST /internal/maintenance/storage`**（`MAINTENANCE_AUTH_TOKEN` またはクラウド IAM OIDC 認証で保護、外部公開ルートからは遮断）として切り出し、Cloud Scheduler / EventBridge から定期起動する。加えて、S3 / GCS バケット側の Lifecycle ルール（未完了 Multipart の 7 日中止、オブジェクトの 30 日期限削除）を最終安全網とする。
5. **リアルタイム通信（Profile B）の明確な境界**:
   - マルチインスタンス環境での正規の着信通知は **Web Push / CloudEvents Webhook + `GET /inbox` ポーリング** とする。
   - `GET /inbox/stream`（SSE / WebSocket）および `POST /inbox/ephemeral` は、Pub/Sub バックエンド未設定時は「同一インスタンス接続中クライアントへのベストエフォート配信」と明示し、クラスタ横断のリアルタイム／WebRTC シグナリングが必要な配備のみオプションの Pub/Sub（Valkey / Redis 等）を有効化する。
6. **ダイジェスト固定された最小コンテナイメージ**:
   - Node コンテナ（[`deploy/container/Dockerfile`](../../deploy/container/Dockerfile)）: `@sha256:` ダイジェスト固定の `node:26-alpine`（`USER node`、ランタイム npm 依存ゼロ、`package.json` の Node 26 LTS 基準に準拠）。
   - Rust コンテナ（[`deploy/rust/Dockerfile`](../../deploy/rust/Dockerfile)）: `@sha256:` ダイジェスト固定の `debian:bookworm-slim`（`USER send`・`rustls`・`ca-certificates`）。distroless / scratch 静的ビルドは TEE 配備時の任意強化プロファイルとして位置づける。

---

## 4. 共通 KVS 抽象層（`KvBackend`）と Object Storage 抽象

5 クラウド × 2 ランタイムの保守爆発を避けるため、データアクセス層を **「薄いクラウド別 `KvBackend` / `ObjectStore` ドライバ」** と **「クラウド非依存の共通 `KvRelayStore`（TS 版 1 つ・Rust 版 1 つ）」** に 2 層分離する。

```mermaid
flowchart TB
    Core["Relay HTTP Core (worker/delivery-relay.ts | crates/send-relay-bin)"]
    Store["共通 KvRelayStore (TS / Rust 各 1 実装・同一スキーマ・Claim Check・上限検査)"]
    KvIf["KvBackend 抽象 (Point CAS / GetAndDelete / Partition Range / Bounded Counter)"]
    ObjIf["ObjectStore 抽象 (Put / Get / Delete / Presign PUT・GET・Multipart)"]

    Core --> Store
    Store --> KvIf
    Store --> ObjIf

    KvIf --> FS["1. Google: Firestore (Single Collection)"]
    KvIf --> DDB["2. AWS: DynamoDB On-Demand (SigV4 ゼロ依存)"]
    KvIf --> VK["3. さくら/汎用: Valkey / Redis (Lua CAS)"]
    KvIf --> OCI["4. OCI: OCI NoSQL On-Demand"]
    KvIf --> AZ["5. Azure: Cosmos DB Serverless"]

    ObjIf --> S3["GCS (HMAC) / S3 / さくら / OCI (共通 SigV4)"]
    ObjIf --> AZB["Azure Blob Storage (SAS アダプタ)"]
```

### 4.1 `KvBackend` 最小プリミティブ仕様

すべての KVS ドライバが実装する最小操作セットを以下に限定する。

| 操作 | シグネチャ（概念） | 用途と要件 |
| :--- | :--- | :--- |
| **Get** | `get(pk, sk) -> Option<KvItem { rev, value, expires_at_ms? }>` | 期限切れ（`expires_at_ms <= now`）はバックエンドの TTL 削除遅延に関わらず未存在として扱う（**Read-time TTL フィルタ必須**） |
| **PutIfAbsent** | `put_if_absent(pk, sk, value, expires_at_ms?) -> bool` | `rev = 1` で排他作成。期限切れの既存アイテムがある場合は上書き可として扱う |
| **CompareAndSwap** | `compare_and_swap(pk, sk, expected_rev, value, expires_at_ms?) -> bool` | `rev == expected_rev` の時のみ `rev = expected_rev + 1` で更新。`expected_rev == 0` は `put_if_absent` と同義 |
| **GetAndDelete** | `get_and_delete(pk, sk) -> Option<KvItem>` | **原子的取得＋削除**。`consumeChallenge` の厳密な使い捨て保証に必須（並行呼出しで最大 1 回のみ成功） |
| **Delete** | `delete(pk, sk) -> bool` / `delete_if_rev(pk, sk, expected_rev) -> bool` | ACK 削除、Alias 解除、CC Blob 最終削除 |
| **QueryRange** | `query_range(pk, { gte_sk?, gt_sk?, lte_sk?, ascending, limit }) -> Vec<KvItem>` | 単一 `pk` 内の `sk` UTF-8 バイト辞書順レンジ取得（期限切れ行は除外） |
| **AtomicAddBounded** | `atomic_add_bounded(pk, sk, delta, min, max, expires_at_ms?) -> Result<i64, OutOfBounds>` | `owner_bytes`（上限 `maxOwnerBytes`）、`inbox_count`（上限 256 / 1000）、`rate_limit` の $O(1)$ 原子的更新（CAS ループまたはトランザクションで実装可） |

> **Read-time TTL フィルタの不変条件**: DynamoDB・Firestore・OCI NoSQL・Cosmos DB のネイティブ TTL 削除はバックグラウンド実行であり、期限到達から物理削除まで数分〜最大 48 時間の遅延があり得る。したがって、**すべての読み取り・条件付き書き込みで `expires_at_ms <= now_ms` を期限切れ（論理的に未存在）として扱うこと**を全ドライバ共通の不変条件とする。

### 4.2 原子的保証と結果整合の境界（Lean 4 モデルとの整合）

| 不変条件 | 保証レベル | 実現手段 |
| :--- | :--- | :--- |
| `Manifest.seq` 狭義単調増加 | **厳密に原子的** | `compare_and_swap`（`manifest#<key_hash>`） |
| `Challenge` 使い捨て消費 | **厳密に原子的** | `get_and_delete`（`chal#<nonce>`） |
| `Alias` 他 DID 上書き禁止・所有者限定解除 | **厳密に原子的** | `compare_and_swap` / `delete_if_rev`（`alias#<key>`） |
| `Receipt` 受領者不変・`submission_receipt` 一回限り | **厳密に原子的** | `compare_and_swap`（`rcpt#<envelope_id>`） |
| `Blob` 排他所有権・CC 参照カウント減算 | **厳密に原子的** | `put_if_absent` / `compare_and_swap` / `delete_if_rev`（`blob#<blob_id>`） |
| `StorageRecordStore` 状態遷移 | **厳密に原子的** | `compare_and_swap`（`srec#<scope>`） |
| `PoP JWT jti` / `OID4VP nonce` リプレイ防止 | **厳密に原子的** | `put_if_absent` + TTL（`nonce#<scope>#<hash>`） |
| `Thread` 作成重複排除・参加者 ≤ 16・メッセージ ≤ 200 | **厳密に原子的** | `compare_and_swap`（`thr#<thread_id>`）+ `put_if_absent`（`tmsgid#<tid>#<mid>`） |
| `Blob` オーナー容量予約 (`owner_bytes`) | **原子的予約＋冪等解放** | `atomic_add_bounded` で事前予約し、`put_if_absent(blob#...)` 失敗時は即座に減算ロールバック。解放は `blob#...` 削除成功時のみ 1 回減算 |
| `participant_threads` 逆引き一覧 | **結果整合（補償あり）** | `thr#<thread_id>` 更新確定後に各参加者 `pthr#<bucket>` へ反映。反映漏れ時は `GET /threads` 時に最新 `thr` で修復可能 |

---

## 5. Node / Rust 共通 KVS キー・スキーマ仕様

Node 版と Rust 版で 1 バイトの差異もなく同一 KVS を読み書きするため、キー形式・時刻パディング・JSON 表現を統一する。

- **時刻パディング**: 64-bit ミリ秒タイムスタンプは **16 桁小文字ゼロ埋め 16 進数**（例: `0000019b8a12c340`）とし、UTF-8 辞書順と数値昇順を完全一致させる。
- **エンコード規約**: 可変長で `#` を含み得る識別子（`subject`, `alias_key`, `scope` 等）は RFC 4648 base64url（パディングなし）または SHA-256 hex を用いる。固定 64 桁 hex（`key_hash`, `recipient_bucket`, `envelope_id`, `blob_id`）はそのまま使用する。

| エンティティ | `pk` | `sk` | `value`（JSON、UTF-8） | `expires_at_ms` (TTL) |
| :--- | :--- | :--- | :--- | :--- |
| **Manifest** | `manifest#<key_hash>` | `_` | `{ "seq": number, "manifest": EndpointManifest }` | なし |
| **Account（互換）** | `account#<b64u(subject)>` | `_` | `AccountBindingRecord` | なし |
| **Alias** | `alias#<b64u(alias_key)>` | `_` | `AliasBindingRecord` | なし |
| **Challenge** | `chal#<nonce>` | `_` | `{ "bucket": "<hex64>", "expires_at": number }` | `expires_at`（5 分） |
| **Session（通常＋委任）** | `sess#<token>` | `_` | `{ "did", "bucket", "expires_at", "delegated"?, "actor_did"?, "actor_bucket"?, "signing_key_id"?, "delegation_digest"?, "scopes"?: string[] }` | `expires_at`（≤ 5 分） |
| **Replay Nonce / `jti`** | `nonce#<scope>#<sha256_hex>` | `_` | `{ "used": true }` | 発行 + 5 分（`exp + skew`） |
| **Inbox 重複排除** | `envid#<bucket>#<envelope_id>` | `_` | `{ "received_at": number, "sk": "<ts16>#<envelope_id>" }` | `received_at + 30d` |
| **Inbox 時系列** | `inbox#<bucket>` | `<ts16>#<envelope_id>` | `{ "envelope_id", "recipient_bucket", "received_at", "format": "sdd1"\|"cose_b64u", "inline"?: string, "storage_key"?: string, "byte_length": number }` | `received_at + 30d` |
| **Inbox 件数** | `inbox_cnt#<bucket>` | `_` | `{ "count": number }`（上限 256 / 1000；未検証送信者の 64/256 スロット制限を Memory / KVS / SQLite / DO 全ストアで強制、PR #97） | 最終更新 + 30d |
| **Receipt** | `rcpt#<envelope_id>` | `_` | `DeliveryReceiptRecord` | 任意（既定なし or 運用ポリシー） |
| **Notification 購読** | `notif#<bucket>` | `<subscription_id>` | `NotificationSubscriptionRecord`（最大 8 件） | なし |
| **Blob メタデータ** | `blob#<blob_id>` | `_` | `{ "owner", "recipients": string[], "size_bytes", "storage_id"?, "multipart_part_bytes"?, "expires_at"?, "object_key" }` | `expires_at`（実体削除はメンテ/Lifecycle 併用） |
| **Blob オーナー容量** | `quota#<owner_bucket>` | `_` | `{ "used_bytes": number }` | なし |
| **Custom Storage Record** | `srec#<scope>` | `_` | `ProfileSet`（`profile:<owner>`）または `CustomUpload`（`blob:<blob_id>`） | なし（`released` 後 TTL 設定可） |
| **Storage メンテキュー** | `smaint#<shard_0_15>` | `<due_ts16>#<blob_id>` | `{ "scope": "blob:<blob_id>", "expected_rev": number }` | なし（完了時削除） |
| **Thread 本体** | `thr#<thread_id>` | `_` | `DeliveryThreadRecord & { "message_count": number }` | なし |
| **Thread メッセージ** | `tmsg#<thread_id>` | `<ts16>#<message_id>` | `DeliveryThreadMessage` | なし |
| **Thread Msg 重複排除** | `tmsgid#<thread_id>#<message_id>` | `_` | `{ "created_at": number }` | なし |
| **Thread 参加者逆引き** | `pthr#<bucket>` | `<thread_id>` | `DeliveryThreadRecord`（取得後 `updated_at DESC` 整列） | なし |
| **Rate Limit** | `rl#<client_hash>#<window_min>` | `_` | `{ "count": number }` | ウィンドウ終了 + 60 秒 |
| **Compliance Store（PR #92）** | `comp_susp#all`, `comp_strike#<key_hash>`, `comp_hold#all`, `comp_pres#<kind>#<id>`, `comp_audit_t#<target>`, `comp_audit_a#<actor>`, `comp_admin#head`/`chain`, `comp_abuse#all` | `<kind>#<id>` / `<ts16>#...` / `<seq>` | 凍結・テイクダウン・Legal Hold・保全証拠・暗号化アクセス証跡・CAS 連鎖管理者監査ログ・検証済み E2EE 通報 | 項目別 TTL（アクセス証跡は既定 90 日） |
| **Relay 署名鍵（任意）** | `sys#receipt_signing_key` | `_` | 暗号化または平文 `RelaySigningKeyPair`（Secret Manager 優先） | なし |

> **CC 封筒のバケット独立性**: Inbox 重複排除キーを `envid#<bucket>#<envelope_id>` とバケット単位に分離することで、同一 `COSE_Encrypt` 封筒を同一リレー上の複数受信者（CC）へ投入するケースでも衝突しない。

### 5.1 Claim Check パターン（大容量インライン封筒の自動退避）

DynamoDB（1 アイテム 400 KB 上限）や OCI NoSQL（512 KB 上限）でも、プロトコルのワンショット封筒上限（生バイナリ `512 KiB`、`sdd1:` 文字列 `700 KiB`）を妥協せずに維持するため、共通 `KvRelayStore` に Claim Check を組み込む。

- 閾値 `KVS_INLINE_ENVELOPE_MAX_BYTES`（既定 **200 KiB**、全クラウドで安全マージン確保）。
- **投入（`POST /submit`）**:
  - エンコード後サイズが `<= 200 KiB`: `inbox#<bucket>` の `inline` フィールドへ直接保存。
  - エンコード後サイズが `> 200 KiB`: 先に `ObjectStore.put("envelopes/<bucket>/<envelope_id>", bytes)` を書き込み、成功後に KVS へ `storage_key` のみ保存する。
- **取得（`GET /inbox`）**: `storage_key` を持つ行のみ `ObjectStore.get` で並列取得して応答を組み立てる（1 ページ最大 8 件のためレイテンシ影響は限定的）。
- **ACK（`POST /inbox/ack`）**: KVS の `inbox#<bucket>` と `envid#<bucket>#<envelope_id>` を削除し、`storage_key` があれば `ObjectStore.delete` も実行する（失敗してもオブジェクトストレージの 30 日 Lifecycle で回収される）。
- **フォールバック Blob（`PUT / GET / DELETE /blobs/:id`）**: ローカル FS や KVS には一切格納せず、常に `ObjectStore` の `blobs/<blob_id>` へ直接保存・配信・削除する。

---

## 6. クラウド別展開設計（優先順位順）

### 6.1 Phase 1（リファレンス実装）: Google Cloud
- **Compute**: Cloud Run（`min-instances=0`、`--read-only`、Node `node:26-alpine` + Rust `debian:bookworm-slim` 双方で検証・`@sha256:` ダイジェスト配備）。
- **KVS**: **Cloud Firestore（Native Mode）** — 単一コレクション `sdd_kv` を使用。
  - ドキュメント ID: `${encodeKey(pk)}__${encodeKey(sk)}`（Firestore のドキュメント ID 制約 `/` 禁止・1500 byte 制限を満たすよう base64url 化、長大キーはハッシュ接尾辞）。
  - フィールド: `{ pk: string, sk: string, rev: int64, val: string, expireAt?: Timestamp }`。
  - **複合インデックスは 2 本**（[`deploy/gcp/firestore.indexes.json`](../../deploy/gcp/firestore.indexes.json)：`(pk ASC, sk ASC)` および `(pk ASC, sk DESC)`）。
  - **TTL ポリシー**: `sdd_kv` コレクションの `expireAt` フィールドに 1 つだけ設定。
  - **原子的操作**: `put_if_absent` / `compare_and_swap` / `get_and_delete` / `atomic_add_bounded` をすべて Firestore `runTransaction`（REST API の場合は `beginTransaction` → `lookup`/`commit`）で厳密に実行。
  - **Rust からの接続**: 重い gRPC クレートを避ける場合、Firestore REST API v1 + GCP メタデータサーバー（`http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`）で軽量実装できる（ローカル検証は Firestore Emulator で共通テスト）。
- **Object Storage**: **Google Cloud Storage（GCS）** — S3 互換 XML API + HMAC キーにより既存の SigV4 Presign / Multipart 実装をそのまま利用。バケット Lifecycle で未完了 Multipart 7 日中止・`envelopes/` 30 日削除を設定。
- **Secrets / Maintenance**: Secret Manager（`S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `MAINTENANCE_AUTH_TOKEN`, 任意で `RELAY_SIGNING_KEY_JWK`）＋ Cloud Scheduler → `POST /internal/maintenance/storage`（OIDC IAM 認証 `--oidc-service-account-email`）。

### 6.2 Phase 2: AWS
- **Compute**: ECS Fargate / App Runner / Lambda Web Adapter。
- **KVS**: **Amazon DynamoDB（On-Demand）** — 単一テーブル `sdd_kv`（Partition Key `pk (S)`, Sort Key `sk (S)`, 属性 `rev (N)`, `val (S)`, `ttl (N)` 秒単位 Epoch）。
  - **ゼロ依存ドライバ**: 既存の AWS SigV4 実装（[`worker/s3-presign.ts`](../../worker/s3-presign.ts) / [`crates/send-crypto/src/sigv4.rs`](../../crates/send-crypto/src/sigv4.rs)）を流用し、DynamoDB JSON 1.0 HTTP API（`GetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, `Query`）を外部 SDK なしで直接呼び出す（SBOM/SLSA 最小化と一致）。
  - `get_and_delete` は `DeleteItem` + `ReturnValues: ALL_OLD` の 1 リクエストで完全原子的。
  - `compare_and_swap` は `ConditionExpression: "rev = :expected AND (attribute_not_exists(expires_at_ms) OR expires_at_ms > :now)"`。
  - `atomic_add_bounded` は `UpdateItem` + `ConditionExpression` の 1 リクエストで完結。
- **Object Storage**: **Amazon S3**（ネイティブ SigV4）。
- **Secrets / Maintenance**: AWS Secrets Manager + EventBridge Scheduler。

### 6.3 Phase 3: さくらのクラウド（＋汎用オンプレ / VPS）
- **KVS**: **Valkey（Redis 互換）** — 汎用ドライバとして実装し、オンプレや他社クラウドでも共通利用できる。
  - データ構造: Point KV は String/Hash（`k:{pk}:{sk}`）+ `PXAT` TTL、Partition Range は Sorted Set（`idx:{pk}`、スコア 0 で辞書順 `ZRANGEBYLEX`）+ ハッシュ値の組み合わせ。
  - **厳密な原子的保証**: `put_if_absent` / `compare_and_swap` / `get_and_delete` / `atomic_add_bounded` はすべて **Lua スクリプト（`EVALSHA`）** で単一アトミック実行。
  - **運用要件**: 永続データ（Manifest / Alias / Receipt / Custom Storage）を失わないよう **`maxmemory-policy noeviction` + AOF 永続化** を必須とする。
  - **付加価値**: Valkey の `PUBLISH` / `SUBSCRIBE` を任意有効化すれば、複数コンテナ間の SSE / WebSocket / WebRTC シグナリング中継も追加コンポーネントなしで実現可能。
- **Object Storage**: **さくらのオブジェクトストレージ**（S3 互換 SigV4）。

### 6.4 Phase 4: OCI（Oracle Cloud Infrastructure）
- **Compute**: OCI Container Instances / OKE。
- **KVS**: **OCI NoSQL Database Cloud Service（On-Demand）** — 単一テーブル `(pk STRING, sk STRING, rev LONG, val STRING, expires_at_ms LONG)`、ネイティブ TTL・条件付き Put/Delete（`match_version` / IfAbsent）・PK 内レンジクエリ対応。512 KB 上限も Claim Check（200 KiB 閾値）で吸収。
- **Object Storage**: **OCI Object Storage**（S3 互換 API + Customer Secret Keys で既存 SigV4 をそのまま利用）。

### 6.5 Phase 5: Azure
- **Compute**: Azure Container Apps（スケールトゥゼロ、Read-Only FS）または AKS。
- **KVS**: **Azure Cosmos DB for NoSQL（Serverless）** — コンテナ `sdd_kv`（パーティションキー `/pk`、`id = sk`、`_etag` または `rev` による楽観ロック、`ttl` 秒単位ネイティブ失効）。
  - ※ Azure Table Storage はさらに安価だがネイティブ TTL がなくプロパティ 64 KB 制限もあるため、運用安全性と CAS/TTL 適合性から Cosmos DB Serverless を標準推奨とする。
- **Object Storage**: **Azure Blob Storage** — S3 互換 API をネイティブに持たないため、`ObjectStore` 抽象の Azure 実装として **User Delegation SAS / Account SAS 署名＋ Block Blob（`Put Block` / `Put Block List`）** アダプタを追加する。

---

## 7. Rust 版 × Confidential Computing（TEE）設計

### 7.1 脅威モデルと適用価値
COSE E2EE により文書内容と Blob 暗号文はクラウド事業者からすでに秘匿されているが、ゼロ知識リレーであっても実行時メモリ上に現れる以下の **3 つの信頼境界** が残る。

| メモリ上の重要資産 | TEE なしの脅威 | TEE（AMD SEV-SNP / Intel TDX）での防御効果 |
| :--- | :--- | :--- |
| **1. 利用者別 S3 資格情報**<br>（`S3_CUSTOM_STORAGE_KEY` と復号後キー） | ホスト管理者・ハイパーバイザによるメモリダンプで全利用者のプライベート S3 鍵が漏洩 | アテステーション連動 KMS 鍵解放により、正規ビルドの TEE 内でのみ復号可能。ホスト OS からメモリ閲覧不可 |
| **2. 受領証署名鍵 (`relaySigningKey`)** | 運用者が鍵を複製して任意の時刻で偽の受付・引渡証明 VC を発行可能 | 鍵を TEE 内に閉じ込め、Remote Attestation Quote を公開することで「改ざんされていない正規リレーが発行した証跡」を暗号学的に裏付け（Verifiable Relay） |
| **3. Blind Directory / OID4VP 検証器** | ホスト側での検証バイパス、または `vp_token` 内属性クレームのメモリ・ログ抜き取り | 検証コードの完全性をハードウェア測定値で保証し、クラウド事業者（主権クラウド要件含む）からのメモリ隔離を実現 |

### 7.2 なぜ Rust 版（`send-relay-bin`）を対象とするか
- **極小 TCB**: Node.js（V8 + libuv + OpenSSL）に比べ、Rust バイナリ + `rustls` + 最小非 root イメージ（標準 `debian:bookworm-slim`、TEE 向け任意 distroless/scratch）は攻撃面と測定対象（イメージダイジェスト）を最小化できる。
- **決定論的メモリゼロ化**: `zeroize` クレートにより、`S3_CUSTOM_STORAGE_KEY`・復号後 S3 シークレット・`relaySigningKey`・OID4VP 検証中クレームをスコープ終了時に確実にゼロクリアできる（GC 言語では残留を制御できない）。
- **既存保証スタックとの統合**: 本リポジトリの **Lean 4 形式検証 → SLSA Build Level 3 → CycloneDX SBOM/CBOM → PQC (X-Wing) COSE** に **TEE Remote Attestation** を繋ぐことで、仕様・ビルド・実行環境・通信を一貫検証できる。

### 7.3 アーキテクチャ統合（通常コンテナと同一バイナリで両立）
TEE 専用に別コードベースを分岐させず、Immutable な Rust コンテナにオプトイン拡張として組み込む。

1. **ベースライン強化（通常・TEE 共通）**:
   - 秘密鍵・S3 資格情報・トークン型に `Zeroize` / `ZeroizeOnDrop` を適用。
   - 非 root・Read-Only Root FS・ダイジェスト固定イメージの再現可能ビルド（SLSA L3 でダイジェスト署名）。
   - リクエストログ・エラー応答への秘密・PII・`vp_token` 非出力を強制。
2. **TEE 鍵解放フック（`TEE_KEY_PROVIDER`）**:
   - Google 先行対象として **Confidential Space / Confidential GKE（AMD SEV-SNP / Intel TDX）** を想定。
   - 起動時に TEE アテステーショントークン（OIDC）を Workload Identity Pool へ提示し、コンテナイメージダイジェスト・非デバッグモード条件を満たす場合のみ Cloud KMS から `S3_CUSTOM_STORAGE_KEY` および暗号化済み `relaySigningKey` をアンラップする。
   - 環境変数へ生秘密を置かず、TEE メモリ内にのみ復号鍵を保持する。
3. **Remote Attestation 公開エンドポイント（拡張提案）**:
   - `GET /api/delivery/v1/attestation?nonce=<hex>`（TEE 有効時のみ提供）で、ハードウェア Quote（SEV-SNP / TDX）と `report_data = SHA-256("sorane.relay.attestation.v1:" || relay_issuer_did || ":" || nonce)`（`nonce` は `:` を含まない base64url/hex。[`crates/send-relay-core/src/tee.rs`](../../crates/send-relay-core/src/tee.rs) および [`DeliverySpec/KvsStateless.lean`](../formal/delivery/DeliverySpec/KvsStateless.lean) と完全一致）を返却する。
   - クライアントは Quote の署名チェーン（AMD/Intel ルート証明書）・イメージダイジェスト（SLSA 来歴と照合）・`relay_issuer_did` の一致を検証した上で、そのリレーの受領証 VC とカスタム S3 登録を信頼できる。
4. **TLS 終端の留意点**:
   - Cloud Run 等のマネージド LB 配下では LB で TLS が終端されるため、TEE が守るのは「鍵・検証ロジック・メモリ内クレーム」であり、HTTP ヘッダ／メタデータは LB を通過する。通信メタデータまで TEE 内に閉じ込めたい高要件テナント向けには、Confidential VM / Confidential GKE（または AWS Nitro Enclaves）上で `rustls` が直接 TLS 終端する配備プロファイルを別途用意する。

---

## 8. 実装状況と検証結果

全フェーズ（Phase 0〜3・Rust ↔ TS リレーフルパリティ・Lean 4 形式検証・Google Cloud 無料枠デプロイキット）を実装済み。

### Phase 0: コアのステートレス化と Rust / TS パリティ完了
- TS コア（[`worker/delivery-relay.ts`](../../worker/delivery-relay.ts), [`worker/vc-verifier.ts`](../../worker/vc-verifier.ts)）のセッション・`jti`・レート制限をストア注入可能に拡張。
- Rust コア（[`crates/send-relay-core/`](../../crates/send-relay-core/src/store.rs), [`crates/send-relay-bin/`](../../crates/send-relay-bin/src/router.rs)）へ Threads・サーバー側 S3 Multipart・利用者別 `/storage/buckets` CRUD・実 SD-JWT OID4VP 検証・`/accounts/*`・CORS・フォールバック Blob SHA-256 検証・`DELETE /blobs/{blob_id}`・委任セッション永続化・`zeroize`・Graceful Shutdown を実装し、TS リレーおよび OpenAPI と完全パリティを達成。SQLite 版の `blob_data` 消し忘れ・`oid4vp_nonces` TTL 漏れも修正済み。
- Node コンテナの `X-Forwarded-Proto`・Graceful Shutdown・Inbox 256 件 / Thread 200 件上限を実装。

### Phase 1: Google Cloud リファレンス実装（Node + Rust + Firestore + GCS）— 完了（PR #23, #26）
- TS / Rust それぞれに共通 `KvBackend` と `KvRelayStore`（[`worker/kvs-store.ts`](../../worker/kvs-store.ts), [`crates/send-relay-core/src/kvs.rs`](../../crates/send-relay-core/src/kvs.rs)）を実装。
- Firestore ドライバ（[`worker/firestore-kv.ts`](../../worker/firestore-kv.ts), [`crates/send-relay-bin/src/firestore_kv.rs`](../../crates/send-relay-bin/src/firestore_kv.rs)）と `ObjectStore`（[`crates/send-relay-bin/src/s3_object_store.rs`](../../crates/send-relay-bin/src/s3_object_store.rs)）を実装し、旧 `deploy/firebase/` アダプタを廃止。
- `POST /internal/maintenance/storage` エンドポイント、[`deploy/gcp/firestore.indexes.json`](../../deploy/gcp/firestore.indexes.json)（ASC / DESC 2 インデックス）、無料枠 Cloud Run 一括配備スクリプト（[`deploy/gcp/deploy-cloud-run.sh`](../../deploy/gcp/deploy-cloud-run.sh) — OIDC Scheduler 認証・ダイジェスト固定配備・`RATE_LIMIT_PER_MIN=120` 既定値、[`deploy/gcp/README.md`](../../deploy/gcp/README.md)）を追加。
- **Node ↔ Rust 相互運用テスト**: [`test/kvs-stateless-containers.test.mjs`](../../test/kvs-stateless-containers.test.mjs) で Firestore REST + 模擬 S3 上の双方向読み書きを自動検証。

### Phase 2: Rust Confidential Computing 拡張（Google 先行）— 完了（PR #23, #25）
- [`crates/send-relay-core/src/tee.rs`](../../crates/send-relay-core/src/tee.rs) および [`crates/send-relay-bin/src/tee_gcp.rs`](../../crates/send-relay-bin/src/tee_gcp.rs) に Google Confidential Space OIDC 取得（Unix ドメインソケット `/run/container_launcher/teeserver.sock`）・Cloud KMS + STS WIF 鍵アンラップ（`ZeroizedSecret`）・`GET /api/delivery/v1/attestation` を実装。

### Phase 3: 他 4 クラウドへのドライバ展開（Node + Rust）— 完了（PR #25 + ネイティブ TLS/RSA 拡張）
1. **AWS**: 汎用 SigV4 署名器（[`worker/s3-presign.ts`](../../worker/s3-presign.ts), [`crates/send-crypto/src/sigv4.rs`](../../crates/send-crypto/src/sigv4.rs)）流用の DynamoDB ドライバ（[`worker/dynamodb-kv.ts`](../../worker/dynamodb-kv.ts), [`crates/send-relay-bin/src/dynamodb_kv.rs`](../../crates/send-relay-bin/src/dynamodb_kv.rs)）＋ [`deploy/aws/dynamodb-table.json`](../../deploy/aws/dynamodb-table.json)。
2. **さくら / 汎用**: Valkey / Redis Lua ドライバ（[`worker/valkey-kv.ts`](../../worker/valkey-kv.ts), [`crates/send-relay-bin/src/valkey_kv.rs`](../../crates/send-relay-bin/src/valkey_kv.rs) — Node / Rust ともに平文 TCP および `valkeys://` TLS 直結対応）＋ [`deploy/sakura/valkey.conf`](../../deploy/sakura/valkey.conf)。
3. **OCI**: OCI NoSQL ドライバ（[`worker/oci-nosql-kv.ts`](../../worker/oci-nosql-kv.ts), [`crates/send-relay-bin/src/oci_nosql_kv.rs`](../../crates/send-relay-bin/src/oci_nosql_kv.rs) — Node / Rust ともにネイティブ RSA-SHA256 HTTP 署名および Bearer サイドカー対応）＋ [`deploy/oci/nosql-table.ddl`](../../deploy/oci/nosql-table.ddl)。
4. **Azure**: Cosmos DB Serverless ドライバ（[`worker/cosmos-kv.ts`](../../worker/cosmos-kv.ts), [`crates/send-relay-bin/src/cosmos_kv.rs`](../../crates/send-relay-bin/src/cosmos_kv.rs)）＋ Azure Blob Storage アダプタ（[`worker/azure-blob-store.ts`](../../worker/azure-blob-store.ts), [`crates/send-relay-bin/src/azure_blob_store.rs`](../../crates/send-relay-bin/src/azure_blob_store.rs)）＋ [`deploy/azure/cosmos-container.json`](../../deploy/azure/cosmos-container.json)。

### 検証結果（自動テスト・Lean 4 形式検証）— 完了
- **適合・相互運用テスト**: [`test/kvs-stateless-containers.test.mjs`](../../test/kvs-stateless-containers.test.mjs), [`test/kvs-aws-dynamodb-and-tee.test.mjs`](../../test/kvs-aws-dynamodb-and-tee.test.mjs), [`test/kvs-multicloud-sakura-oci-azure.test.mjs`](../../test/kvs-multicloud-sakura-oci-azure.test.mjs) および Rust 各ドライバのインプロセスモックサーバテストで、全 5 クラウドの契約適合と Node ↔ Rust 双方向相互運用を検証済み。
- **形式検証（Lean 4）**: [`DeliverySpec/KvsStateless.lean`](../formal/delivery/DeliverySpec/KvsStateless.lean) にて Read-time TTL / ネイティブ TTL GC 等価性・CAS 単調性および並行ロストアップデート防止・`get_and_delete` 一回消費・境界カウンタ・Claim Check 参照整合性と復元・バケット別 CC 重複排除・区切り文字認識 `Digest32` / オブジェクトキー単射性 / TEE `report_data` 結合の **12 定理を `sorry`/`axiom` ゼロで機械証明**し、GitHub Actions（`delivery-formal.yml`）へ組み込み済み。

