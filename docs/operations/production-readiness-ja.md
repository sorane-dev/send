# soraneSend 本番準備・運用ランブック

[English](production-readiness.md) · **日本語**

> **現在の位置づけ**: soraneSend は現在 `0.1.0` の working prototype です。本ランブックは、リポジトリに組み込まれた自動検証ゲートと、本番運用へ移行する前に外部環境・実機で完了すべき残りの検証項目および障害・鍵ローテーション手順をまとめたものです。

## 1. リリース前 自動検証ゲート

リリースタグ作成やステージング／本番昇格の前に、以下の検証ゲートをローカルまたは CI で確認します。

| ゲート | コマンド | 検証内容 |
| :--- | :--- | :--- |
| クロススタック版数・成果物ゲート | `npm run release:check` | `package.json`・`Cargo.toml`（`workspace.package` および内部クレート依存）・`mcp/catalog.ts`・`mcp/server.json`・Android `versionName` の SemVer 整合、`CHANGELOG.md`、CBOM、メトリクス、運用ランブックの存在を検証 |
| 運用準備ドリル＆ベンチマーク | `npm run ops:drill` | 4 種の運用演習を実行: (1) 32 並列 PQC 配送・Inbox ページング回収・復号・ACK 負荷、(2) `KeySuccessionCert` 鍵継承＋`seq` ロールバック拒否＋HNDL `X-Wing` 排他性＋Profile E `seq++` 即時失効 Fire Drill、(3) SQLite WAL クラッシュ／再起動復旧＋冪等 ACK 再送、(4) 定数メモリ・ストリーミングチャンク AEAD マルチパート転送（既定 32 MiB・ファイルバック S3 シミュレーター） |
| Web PWA 静的型チェック | `npm run check:site` | `site/app/`・`site/lab/`・`site/spot/`・`site/legal-intake.js` を `protocol/*.d.ts` に対して TypeScript `checkJs` で検査し、Service Worker の構文を検証 |
| Cloudflare Worker 型チェック | `npm run check:worker` | `worker/` を Cloudflare Workers ランタイム型に対して検査 |
| Node.js 単体・プロトコル試験 | `npm test` | プロトコル、暗号アジリティー、OID4VP/OID4VCI、Social Graph、Profile E 委任、MCP、A2A、法令対応、名簿マージ、リリース／運用ドリルの自動テスト |
| 実ブラウザー PWA・WCAG 2.1 AA E2E | `npm run test:e2e` | Chromium による `/app/`・`/spot/` 送受信、複数端末ロスレス名簿マージ、オフライン／オンライン復帰、WCAG 2.1 AA 自動監査 |
| サプライチェーン SBOM / CBOM ゲート | `npm run bom:check && npm run cbom:accept` | 決定論的 CycloneDX 1.6 SBOM/CBOM の整合性と暗号プリミティブ棚卸しチェック |
| Rust / Go クロススタック検証 | `cargo test --workspace` / `cd interop/go && go test ./...` | 言語間 COSE・X-Wing・ML-DSA・リレー API パリティ・マルチパート相互運用試験 |

リリース証跡として JSON レポートを保存する場合は以下を実行します。

```sh
npm run ops:drill -- --json > ops-drill-evidence.json
npm run release:check -- --json > release-check-evidence.json
```

---

## 2. 実 S3 / R2 での 5 GB・10 GB 大容量転送検証

CI ではファイルバック S3 シミュレーターを用いた定数メモリ・ストリーミングマルチパート転送（既定 32 MiB）を毎回検証しています。本番で利用する実オブジェクトストレージの認定には、対象プロバイダーごとに **5 GB（`5120` MiB）** および **10 GB（`10240` MiB）** の実転送検証を実施します。

### 実行コマンド

```sh
npm run build

# 5 GiB 実環境検証（16 MiB チャンク、O(chunkSize) 定数ヒープ）
AWS_ACCESS_KEY_ID="<key>" \
AWS_SECRET_ACCESS_KEY="<secret>" \
node scripts/ops-readiness-drill.mjs \
  --blob-mb 5120 \
  --chunk-mb 16 \
  --s3-endpoint "https://<account-id>.r2.cloudflarestorage.com" \
  --s3-bucket "<staging-bucket>" \
  --s3-region "auto" \
  --json

# 10 GiB 実環境検証
AWS_ACCESS_KEY_ID="<key>" \
AWS_SECRET_ACCESS_KEY="<secret>" \
node scripts/ops-readiness-drill.mjs \
  --blob-mb 10240 \
  --chunk-mb 16 \
  --s3-endpoint "https://<account-id>.r2.cloudflarestorage.com" \
  --s3-bucket "<staging-bucket>" \
  --s3-region "auto" \
  --json
```

### 合格基準と対象プロバイダー確認表

| 評価項目 | 合格基準 |
| :--- | :--- |
| 平文整合性 | `sha256Verified: true`（全チャンク復号後の SHA-256 が元データと完全一致） |
| メモリ上限 | `heapDeltaMiB` が総容量に依存せず一定範囲内（`< 128 MiB`）に収まること |
| チャンク上限・順序検証 | `chunkSize + 16 <= 64 MiB` の相互運用上限を守り、欠損・並び替えチャンクが拒否されること |
| 未完了パート回収 | バケットのライフサイクル規則で 24 時間以内に未完了マルチパートが自動削除されること |

プロバイダー別チェックリスト（検証チケットへ JSON 証跡を添付）:

- [ ] Cloudflare R2（Presigned Multipart PUT + Range GET）
- [ ] AWS S3（エンドポイント形式・SSE-S3 / KMS 併用時の互換性）
- [ ] オンプレミス MinIO / S3 互換ストレージ
- [ ] Google Cloud Storage S3 互換エンドポイント（利用時）

---

## 3. 運用手順（ランブック）

### 3.1 ルート鍵ローテーション（`KeySuccessionCert`）

1. 新ルート署名鍵（`K2`）および耐量子暗号化鍵（`X-Wing` または `ML-KEM-1024`）を生成します。
2. `createKeySuccessionCert()` により、`K1`・`K2` 双方の署名を含む双方向 `KeySuccessionCert` を発行します。
3. `K2` で署名し、`seq = previous_seq + 1`・`successor: cert`・PQC 暗号化鍵を含む新しい `EndpointManifest` をリレーへ登録します。
4. リレーが新 Manifest を受理（`HTTP 200`）し、`seq <= current_seq` の古い Manifest やロールバック試行を拒否（`HTTP 409`）することを確認します。
5. HNDL 排他性（`X-Wing` / `ML-KEM-1024` と古典 `P-256` が併記されていても PQC 鍵のみへ CEK をラップすること）を確認します。
6. 既存の未回収封筒を開封できるよう Inbox TTL の間だけ旧復号鍵を復号専用で保持し、期間終了後に安全に消去します。

### 3.2 Profile E エージェント鍵の緊急失効（Fire Drill）

AI エージェントや委任端末の鍵漏えいが疑われる場合の即時遮断手順です。

1. `revokeAgentDelegationInManifest()` で対象 `signing_key_id`（および紐づくエージェント暗号化鍵）を主体の `EndpointManifest` から削除します。
2. `seq` をインクリメント（`seq++`）し、Manifest に記載された **すべてのリレー** へ更新版を公開します。
3. 失効済み `signing_key_id` と発行済み `delegation_vc` による `POST /auth/session` が即座に拒否（`HTTP 401`/`403`）されることを確認します。
4. Profile E 改ざん検知監査チェーン（v2）を保全・確認し、当該エージェントが触れた周辺シークレットも併せてローテーションします。

### 3.3 リレー障害・再起動・フェイルオーバー復旧

- **SQLite 単一ノードリレー（`deploy/container/server.mjs` / `send-relay-bin`）**:
  - SQLite は WAL モード（`journal_mode = WAL`）で動作します。稼働中のバックアップは必ず SQLite Backup API または `sqlite3 .backup` を使用してください（チェックポイント前の生ファイル `cp` は不可）。
  - 再起動後、`GET /api/delivery/v1/manifests/:key_hash` で登録済み Manifest が応答すること、および `GET /api/delivery/v1/inbox` で未 ACK 封筒が欠損なく回収できることを確認します。
  - 通信断後の `POST /api/delivery/v1/inbox/ack` 再送は冪等であり、重複 ACK による不整合は発生しません。
- **マルチリレー / 5 クラウドステートレス KVS 運用**:
  - クライアントは優先度付き `fallback` または並列 `fanout` で配送し、受信時に `envelope_id` で重複排除します。
  - 障害から復帰したリレーに古い封筒が残っていた場合でも、クライアントの `ProcessedEnvelopeStore`（墓石ストア）が日和見的な再 ACK で自動清掃します。
  - 法令対応（Legal Hold・Write-Only 監査封緘・不正通報保全）の手順は [コンプライアンス運用ランブック](compliance-runbook-ja.md) を参照してください。

---

## 4. 本番移行前チェックリスト

プロトタイプ／パイロット段階から本番運用へ移行する前に、以下の全ゲート完了を確認します。

### 自動検証済み（リポジトリ CI で継続検証）
- [x] クロススタック版数・成果物整合チェック（`npm run release:check`）
- [x] 自動運用準備ドリル: 32 並列 PQC 負荷、鍵ローテーション／即時失効 Fire Drill、SQLite 再起動復旧、32 MiB ストリーミングマルチパート転送（`npm run ops:drill`）
- [x] `protocol/`・`worker/`・`mcp/`・`site/` の静的型チェック（`npm run check:site`・`npm run check:worker`・`npm run build`）
- [x] `/app/`・`/spot/` の実ブラウザー E2E および WCAG 2.1 AA 監査（`npm run test:e2e`）
- [x] 決定論的 CycloneDX 1.6 SBOM / CBOM および SLSA 来歴証明パイプライン（`npm run bom:check`・`npm run cbom:accept`）
- [x] Lean 4 による 17 プロトコルモジュールの形式検証（zero-`sorry` / zero-`axiom`）

### 外部・実環境ゲート（本番稼働前に必須）
- [ ] **独立した第三者セキュリティー・暗号監査**: COSE / X-Wing / ML-DSA 実装、チャンク AEAD フレーミング、OID4VP 検証境界、Profile E 委任、リレー認可実装の外部監査。
- [ ] **実 S3 / R2 での 5 GB・10 GB 転送承認**: 対象となる全ストレージプロバイダーで `scripts/ops-readiness-drill.mjs`（`--blob-mb 5120` / `--blob-mb 10240`）を実行し、JSON 証跡を保管。
- [ ] **モバイル実機検証**: Android / iOS 実機での NFC IC 書類・旅券読取、Passkey WebAuthn PRF Vault 同期、バックグラウンド大容量送受信、Spot QR 読取の確認。
- [ ] **本番相当の継続負荷・障害注入試験**: デプロイ済みの Workers/DO/R2 または Rust/KVS ステージングクラスターに対する長時間負荷試験、リージョン切替・レート制限飽和試験。
- [ ] **リリースタグ署名と来歴検証**: `CHANGELOG.md` のリリース日を確定し、`npm run release:check` 通過後に署名付き Git タグを作成、SLSA Level 3 来歴証明および PQC リリース署名を検証（[SLSA / SBOM / CBOM ガイド](../security/slsa-sbom-cbom-ja.md)）。
