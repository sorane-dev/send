# soraneSend 法令対応・安全性設計（情報流通プラットフォーム対処法・電気通信事業法・APPI・E2EE マルウェア対策）

[English](legal-compliance-and-safety.md) · **日本語**

## 1. 目的と適用法令の整理

soraneSend はエンドツーエンド暗号化（E2EE）と自己認証 `did:jwk` を採用しているため、リレー運営者は本文・添付ファイルを復号できない。一方で、公開ディレクトリや通信媒介には日本の関連法令が適用されるため、**E2EE の非復号原則および電気通信事業法第4条（通信の秘密）と両立する法令対応アーキテクチャ**をコードレベルで実装している。

| 法令 | 主な対象範囲 | 実装した技術的対策 |
| :--- | :--- | :--- |
| **情報流通プラットフォーム対処法**<br>（旧プロ責法・2025年4月施行） | 公開 Manifest (`/manifests/*`)、公開エイリアス (`/aliases/*`)、アカウント紐付け、準公開受付（`soraneSpot` / 多人数 `Invite`） | ・**目的限定・暗号化アクセス証跡**（IP アドレス＋**TCP 送信元ポート番号**＋UTC ミリ秒時刻を AES-256-GCM で暗号化保存）<br>・**Legal Hold（消去禁止保全）**：ACK・期限切れ自動削除から隔離保全<br>・**送信防止措置（テイクダウン）**：対象削除＋`451 Unavailable For Legal Reasons`（異議申立 URL 付記）<br>・**改ざん検知管理者監査チェーン**（SHA-256 ハッシュ連鎖） |
| **電気通信事業法** | リレー媒介全体・Web PWA | ・**通信の秘密（第4条）**：平文ログへの IP 出力禁止、暗号化鍵未設定時は非可逆ハッシュ化、デフォルト 90 日自動パージ<br>・**閉域・テナント限定モード**：`RELAY_ALLOW_PUBLIC_SUBMIT=false` / `ALLOWED_RECIPIENT_BUCKETS`<br>・**外部送信規律（第27条の12）**：プライバシーページでの外部送信先明示 |
| **個人情報保護法（APPI）・番号法** | 本人データ管理・高機密書類配信 | ・ルート鍵認証限定の本人データ一括エクスポート（`GET /api/delivery/v1/self/export`）および完全削除（`DELETE /api/delivery/v1/self`、Legal Hold 時は `423 Locked`）<br>・`MAX_ENVELOPE_TTL_MS` による短命 TTL 強制 |
| **E2EE マルウェア・不正利用対策** | 添付ファイル受信・悪質送信者対処 | ・**クライアント側多層防御**（BiDi RLO 除去・危険拡張子／二重拡張子警告・Magic Bytes MIME 不一致検知・`onBeforeSaveScan` AV フック・Windows MOTW `Zone.Identifier` 付与）<br>・**暗号学的証拠付き通報（Message Franking）**：`sorane.delivery.abuse_report.v1` |

---

## 2. リレー側コンプライアンス API（TypeScript / Rust 共通）

### 2.1 管理 API（`/internal/admin/*`、`Authorization: Bearer <ADMIN_AUTH_TOKEN>` 必須）

すべての管理操作はハッシュアジリティー対応の監査チェーン（既定 `sha-256`、`hash_alg` により `sha-384` / `sha-512` / `sha3-256` へのエポック遷移に対応、`GET /internal/admin/audit-log` で `chain_valid` を検証可能）に自動記録される。

| エンドポイント | 用途 | 主な挙動 |
| :--- | :--- | :--- |
| `POST /internal/admin/takedown` | 送信防止措置（削除・公開停止） | `alias_key` / `key_hash` / `blob_id` / `envelope_id` を削除し、以降のアクセスに `451 Unavailable For Legal Reasons` と `reason_code`・`appeal_url` を返却 |
| `POST / DELETE /internal/admin/suspend` | 悪質キー・エイリアスの凍結／解除 | `403 target_suspended`（または `takedown: true` で `451`）を返却 |
| `POST / DELETE /internal/admin/legal-hold` | 消去禁止命令（情プラ法第16条）への保全設定 | `POST /inbox/ack`・自動パージ・`DELETE /self` による消去を抑止し、証拠を隔離保存 |
| `POST /internal/admin/disclosure-export` | 発信者情報開示請求（情プラ法第5条・第8条〜）用エクスポート | 事件番号（`case_ref`）必須で暗号化アクセス証跡と保全済み証拠を出力 |
| `GET /internal/admin/audit-log` | 管理者操作監査ログの取得・改ざん検証 | ハッシュチェーンの全件検証結果（`chain_valid`）を返却 |
| `GET /internal/admin/abuse-reports` | 検証済み E2EE 通報一覧の取得 | 受信者から提出された `sorane.delivery.abuse_report.v1` を参照 |

### 2.2 暗号化アクセス証跡（CGNAT / MAP-E / DS-Lite 対応・Write-Only 公開鍵封緘）

- **記録対象**: `manifest_put`, `alias_bind`, `account_bind`, `auth_session`, `submit`, `blob_upload`, `abuse_report`
- **取得項目**: クライアント IP アドレスに加え、**TCP 送信元ポート番号**（`ConnectInfo<SocketAddr>` の `port()`、`X-Forwarded-Port`、`CF-Connecting-Port`、RFC 7239 `Forwarded` ヘッダ）および UTC ミリ秒時刻を取得。
- **保護方式**:
  - **Write-Only 公開鍵封緘（推奨・PR #88、PQC 対応 PR #124）**: リレー側には法務・監査用の **公開鍵**（`DELIVERY_AUDIT_PUBLIC_KEY_JWK`）のみを配置し、`P-256` ECIES（`p256v1:...`）、`X-Wing` ハイブリッド PQC（`xwing1:...`）、または `ML-KEM-1024` CNSA 2.0 Cat. 5（`mlkem1024v1:...`）＋ AES-256-GCM で追記専用に暗号化保存する。リレー本番環境には復号秘密鍵を持たず、開示請求時のみオフライン環境で [`scripts/compliance-ops.mjs`](../../scripts/compliance-ops.mjs) により復号する。
  - **対称鍵暗号化 / ハッシュフォールバック**: `ACCESS_LOG_ENC_KEY` 設定時は AES-256-GCM (`aesgcm1:<iv>.<ct>`) で保存。暗号化鍵未設定時は非可逆ハッシュ（`unsealed_hash:<sha256>`）のみ保存し、平文 IP を残さない。

### 2.3 E2EE 暗号学的証拠付き通報（`POST /api/delivery/v1/abuse/report`）

- 仕様モジュール: [`protocol/abuse-report.ts`](../../protocol/abuse-report.ts)（`sorane.delivery.abuse_report.v1`）
- 受信者が任意で **① 自身の署名（`reporter_signature_b64u`）**、**② リレー署名の `SubmissionReceiptCredential`**、**③ 送信者署名の内部 `COSE_Sign1`** を束ねて提出する。
- リレーは通常通信を復号せず、通報された個別封筒について「このリレーがいつ受け付けたか」「本当にその送信者鍵が署名した内容か（受信者による捏造でないこと）」を暗号学的に検証できる。
- Web PWA（[`site/app/app.js`](../../site/app/app.js)）から直接 E2EE 通報および APPI/GDPR 本人データ出力・削除（`/self/export`, `DELETE /self`）を実行可能（PR #88, #92）。

### 2.4 国際法対応（US / EU）・5 クラウド KVS 永続化・OpenAPI

- **米国・EU 法令対応（PR #88, #92）**:
  - **DMCA（米国著作権法）/ EU DSA（デジタルサービス法）**: 理由コード・異議申立 URL 付き `451 Unavailable For Legal Reasons`、透明性レポート集計用メトリクス、CSAM / NCMEC 通報フロー向けの保全・記録区分を TypeScript / Rust 両リレーでパリティ実装。
  - **EU CRA（Cyber Resilience Act）VEX**: [`scripts/generate-bom.mjs`](../../scripts/generate-bom.mjs) が CycloneDX 1.6 VEX（`vex.cdx.json`）を生成・検証（[`docs/security/slsa-sbom-cbom-ja.md`](../security/slsa-sbom-cbom-ja.md)）。
- **5 クラウド KVS `ComplianceStore`（PR #92）**: [`worker/kvs-store.ts`](../../worker/kvs-store.ts)（および Rust [`crates/send-relay-core/src/compliance.rs`](../../crates/send-relay-core/src/compliance.rs)）により、SQLite / Durable Objects に加え 5 クラウドステートレス KVS（Firestore・DynamoDB・Valkey・OCI NoSQL・Cosmos DB）でもテイクダウン・凍結・Legal Hold・監査チェーン・アクセス証跡・通報を永続化。
- **OpenAPI 仕様**: コンプライアンスおよび管理エンドポイントを [`docs/schemas/delivery-relay-v1.openapi.json`](../schemas/delivery-relay-v1.openapi.json) に定義済み。

### 2.5 運用ランブック・オフライン CLI・法務ドラフトページ（PR #101, #105）

- **運用手順**: [`docs/operations/compliance-runbook-ja.md`](../operations/compliance-runbook-ja.md) に、通報受付・送信防止措置・Legal Hold・発信者情報開示の標準手順を整備。
- **オフライン運用 CLI**: [`scripts/compliance-ops.mjs`](../../scripts/compliance-ops.mjs) により、Write-Only ECIES 鍵ペア生成・アクセス証跡のオフライン復号・監査チェーン検証・管理 API 操作を実行可能。
- **公開法務ドラフトページ**: [`site/build.mjs`](../../site/build.mjs) が日英の利用規約・プライバシー（外部送信規律含む）・不正利用通報案内（`/legal/*`, `/ja/legal/*`）を静的生成。

---

## 3. クライアント側マルウェア・危険ファイル多層防御

- 実装モジュール: [`protocol/file-safety.ts`](../../protocol/file-safety.ts)（TypeScript / Web PWA [`site/app/app.js`](../../site/app/app.js)）、[`crates/send-client/src/file_safety.rs`](../../crates/send-client/src/file_safety.rs)（Rust CLI / SDK）
- **多層防御の内容**:
  1. **ファイル名サニタイズ**: Unicode BiDi 制御文字（`U+202E` RLO 等の拡張子偽装）および制御文字・パストラバーサルを除去。
  2. **危険拡張子・二重拡張子検知**: `.exe`, `.ps1`, `.bat`, `.lnk`, `.hta`, `.apk`, `.dmg`, `.sh`, `.html`, `.svg`, `.docm` 等および `.pdf.exe` 形式を検知して警告。
  3. **Magic Bytes（実ファイル種別）検証**: 復号先頭バイト（PE `MZ` / ELF / Mach-O / PDF / PNG / JPEG / ZIP / HTML / SVG）と宣言 MIME・拡張子の不一致を検知。
  4. **Push 型添付ファイルへの検疫拡張**: `quarantinePushAttachments: true` により未検証送信者からのリレー経由添付も自動取得を抑止。
  5. **Client-Side Scanning（CSS）フック**: `onBeforeSaveScan` によりローカル ClamAV / ICAP / OS AV API と連携可能。
  6. **OS 隔離属性（MOTW）**: Rust クライアントの `apply_os_quarantine_mark` で Windows `:Zone.Identifier`（`ZoneId=3`）を付与。
