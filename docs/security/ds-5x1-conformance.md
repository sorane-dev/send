# DS-5x1 適合表（暗号アジリティ及び耐量子計算機暗号への移行に関するガイドライン準拠評価）

> **ステータス**: 実装の自己評価（2026-12-21 更新）
> **対象規範**: デジタル社会推進標準ガイドライン案「DS-5x1 暗号アジリティ及び耐量子計算機暗号への移行に関するガイドライン」（第 4.1 節 / 第 4.2 節） / DS-5x2「暗号アジリティ実践ガイドブック」（第 7.5 節・第 11.4.4 節）
> **関連ドキュメント**: [PQC 対応 組織間ファイル交換ロードマップ & 実証ステータス](../design/pqc-inter-org-roadmap.md) / [チェックイン済み CBOM](cbom.cdx.json) / [SLSA / SBOM / CBOM ガイド](slsa-sbom-cbom-ja.md) / [ガバクラ PQC TLS 配備・診断ガイド](../operations/govcloud-pqc-tls-deployment.md)

---

## 1. 本書の目的と位置づけ

本書は、Sorane Send 自身を DS-5x1（暗号アジリティ及び耐量子計算機暗号への移行に関するガイドライン）の全要件に照らして自己評価した **適合表（第 4.1 節様式）** および **例外資産登録簿（第 4.2 節様式）** の参照見本である（特定製品や調達の推奨を示すものではない）。

---

## 2. 主要要件の適合評価サマリ

| 要件 ID | 区分 | 要件の要旨 | 判定 | 根拠・実装箇所 |
| :--- | :---: | :--- | :---: | :--- |
| `CA-GOV-04` | 推奨 | 指標を用いた四半期ごとの進捗報告 | 一部適合 | ゼロ知識暗号監査（[`worker/crypto-audit.ts`](../../worker/crypto-audit.ts), [`crates/send-relay-core/src/audit.rs`](../../crates/send-relay-core/src/audit.rs)）、`GET /api/delivery/v1/admin/crypto-posture`（JSON / JSONL）、および既存の `/internal/admin/crypto-readiness` により稼働時 PQC/古典比率を機械出力可能。 |
| `CA-INV-01`〜`05` | 必須/推奨 | CycloneDX 1.6 CBOM・必須 7 項目・ライブ照合・CI 検査 | 適合 | [`scripts/generate-bom.mjs`](../../scripts/generate-bom.mjs) と [`cbom.cdx.json`](cbom.cdx.json) にて `CA-INV-02 (1)〜(7)` 全項目を付与し、[`scripts/check-cbom-acceptance.mjs`](../../scripts/check-cbom-acceptance.mjs)（`npm run cbom:accept`）および [`scripts/check-live-crypto-audit.mjs`](../../scripts/check-live-crypto-audit.mjs)（`npm run audit:reconcile`）でオフライン検証・監査ログ突合・`npm run bom:check` によるゼロドリフト強制を実装。 |
| `CA-ALG-01`〜`05` | 必須 | PQC 選定・384bit 移行対応・4 状態管理・例外分離・ハイブリッド排他 | 適合 | `ML-KEM-1024`, `X-Wing`, `ML-DSA-65/87`, `SHA-384/512`, `AES-256-GCM` 等を TS/Rust で実装し、`experimental` 既定禁止を [`protocol/ds5x1-profile.ts`](../../protocol/ds5x1-profile.ts) / [`crates/send-crypto/src/ds5x1_profile.rs`](../../crates/send-crypto/src/ds5x1_profile.rs) / [`protocol/crypto-agility.ts`](../../protocol/crypto-agility.ts) に実装。TS・Rust 同一出力の NIST ACVP ベクトル検証（[`test/acvp-pqc-vectors.test.mjs`](../../test/acvp-pqc-vectors.test.mjs), [`crates/send-crypto/tests/acvp_pqc_vectors.rs`](../../crates/send-crypto/tests/acvp_pqc_vectors.rs)）を整備。 |
| `CA-DES-01`〜`05` | 必須/推奨 | 外部プロファイル無改修切替・フォールバック禁止・PQC ヘッダー/セッション対策 | 適合 | [`crypto-profile-gov-pqc-2027.json`](../schemas/crypto-profile-gov-pqc-2027.json) + `AgilityPolicy` 接続により再ビルドなしで厳格化可能。`POST /api/delivery/v1/auth/session` および `MAX_CHALLENGE_DID_CHARS = 8192`（TS/Rust）により `ML-DSA-87` 認証を通過。 |
| `CA-DES-06` | 推奨 | 経路機器・サイズ上限の検証と失敗監視 | 一部適合 | 庁内ネットワーク向け経路診断 CLI `send-client doctor`（[`crates/send-client/src/lib.rs`](../../crates/send-client/src/lib.rs)）および Nginx PQC TLS 配備ガイド（[`docs/operations/govcloud-pqc-tls-deployment.md`](../operations/govcloud-pqc-tls-deployment.md)）を実装。実庁内プロキシ配下での実機検証は PoC フェーズ対象。 |
| `CA-PRC-01`〜`06` | 必須/推奨 | 調達仕様適合検証（DS-5x2 11.4.4）・CBOM 納品・SLSA 来歴 | 適合（基準提供） | DS-5x2 §11.4.4 の蓄積型 E2EE 要件 `BB-01`〜`BB-08` を HTTP 黒箱検証する [`scripts/check-conformance-blackbox.mjs`](../../scripts/check-conformance-blackbox.mjs)（`npm run conformance:blackbox`）を実装。 |
| `CA-COM-01`〜`06` | 必須/推奨 | TLS 1.3 + `X25519MLKEM768`・排他ラップ・版巻き戻し防止 | 適合 | 署名付き Manifest + `409 stale_manifest_seq` + PQC 排他ラップに加え、配備テンプレート [`deploy/govcloud/nginx-pqc-tls.conf`](../../deploy/govcloud/nginx-pqc-tls.conf) で TLS 1.3 限定・`X25519MLKEM768` を規定。 |
| `CA-KEY-02`, `04`, `05`, `07` | 必須/推奨 | 新旧両署名世代交代・PRF ラップ・PQC VC 受領証 | 適合 | `KeySuccessionCert`（`ES256 -> ML-DSA-65/87`）、WebAuthn PRF ラップ、および `ML-DSA-65/87` 送達受領証 VC を TS/Rust 双方で実装・相互検証済み。 |
| `CA-KEY-08` | 任意 | 長期保存文書への PQC タイムスタンプ重畳 | 試作 | [`protocol/delivery-receipt.ts`](../../protocol/delivery-receipt.ts) および [`crates/send-crypto/src/receipt.rs`](../../crates/send-crypto/src/receipt.rs) にて ASN.1 DER RFC 3161 `TimeStampReq` 生成と `ML-DSA` COSE タイムスタンプ証跡（`evidence.pqc_timestamp`）の発行・検証を実装。[分離証跡 CLI](relay-parity-rollout.md) で RFC 3161 応答検証をローカル試験済み。外部 TSA での運用と PQC 署名対応は未確認。 |
| `CA-IDN-01`, `02` | 必須/推奨 | 発行者鍵分離・短命トークン・外部 OIDC IdP PQC 移行 | 適合 / 一部適合 | リレー鍵・外部 Issuer 鍵・利用者鍵を分離済み。g-BizID `entry`/`member`/`prime` 権限境界を TS/Rust に実装し、外部 OIDC IdP（`RS256` / `ES256`）検証は [`crypto-profile-gov-pqc-2027.json`](../schemas/crypto-profile-gov-pqc-2027.json) の `external_idp_verify` 境界および第 3 節例外登録簿に隔離。 |

---

### 2.1 リレーの適合試験と切替手順

Node と Rust の起動時に `DELIVERY_AGILITY_POLICY=gov-pqc-2027` または `DELIVERY_AGILITY_POLICY=compat-default` を指定できる。
[政府向けプロファイル](../schemas/crypto-profile-gov-pqc-2027.json) および [標準互換プロファイル](../schemas/crypto-profile-compat-default.json) は TS の定義・CBOM 受入れ検査と全項目を照合し、
変換結果を [Rust が読み込むポリシー](../../crates/send-crypto/src/gov-pqc-2027.json)（および [`compat-default.json`](../../crates/send-crypto/src/compat-default.json)）と照合する。
同じ暗号ファミリーに異なる利用制限が混在する場合、TS・Rust 双方で変換を中止する。

1. 切替前に対象環境の発行者 DID、署名鍵の保管先、受領証の検証に必要な旧公開鍵を確認する。
   空のストアではこのプロファイルで ML-DSA-65 を生成する。既設鍵を自動交換する機能はない。
   署名に使えない鍵が設定されている場合は Rust の起動が失敗し、TS の鍵を必要とする処理は 503 を返す。
   事前に新しい鍵を用意し、信頼する発行者の更新手順と旧証跡の検証方法を確認する。
2. 合成データと空の SQLite を使って次の試験を行う。

```sh
npm ci --ignore-scripts
npm run build
cargo build --locked -p send-relay-bin -p send-client
node --test test/interop/relay-parity.mjs
```

3. [HTTP 試験](../../test/interop/relay-parity.mjs) は各リレーを名前指定と JSON 指定で起動し、
   診断 5 項目、BB-01〜10（3 層受領証・受領証異常系・組織名前空間異常系を含む）、同一操作列に対する監査集計・イベント一覧を確認する。
   `doctor` は試験用の鍵と Manifest を作り、blob を保存・取得・削除するため、隔離した検証環境で実行する。
   試験中にリレー自身が返す発行者 DID は整合性確認用であり、実配備では別途信頼する発行者を確認する。
4. 本番切替前に既存の組織窓口を再確認し、実 IdP の署名方式と種別、権限の失効、旧鍵の検証、
   バックアップ復元とロールバックを検証する。外部 IdP の直接登録では TS・Rust ともに RS256・ES256 を扱い、SD-JWT VC 検証では ES256・RS256・ML-DSA-65・ML-DSA-87（kid 照合付き）を扱う。
   [リレー更新と復旧の確認手順](relay-parity-rollout.md) を参照。

監査集計は Node と Rust の SQLite 構成では DB ごと、Worker では専用の Durable Object ごとに保持する。
直近 2,000 件かつ 30 日以内を表示し、期限切れの行は次の書き込み時に削除する。保存時に受信者の識別子を除く。
ステートレス KVS 構成はプロセス内の直近 2,000 件のみ。Worker は非同期で記録し、書き込み失敗時は
`crypto_audit_write_failed` を出力して配信を継続する。読み出し失敗は 503 とする。
この集計は運用監視用で、法的な保全記録や改ざん検知付きの管理操作記録とは別に扱う。
照合対象は上記の操作列に限定する。拒否された古典署名も分母と古典署名の件数に含むため、
`classical_ratio` をそのまま本番の古典署名発行率として扱わない。
四半期報告には各インスタンスからの継続収集と保存期間の管理が必要になる。

## 3. 例外資産登録簿（DS-5x1 第 4.2 節様式の見本）

| 資産（構成要素・実装箇所） | 該当要件 | アルゴリズム | 満たせない理由 | 代替措置（隔離・監視・強度） | 廃止予定日と解消方法 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Android SDK 旅券 NFC 読取モジュール（`crates/vendor/passauf`, `sdk/android`） | `CA-ALG-01`, `CA-ALG-04` | `SHA-1`, `Triple DES-CBC`, `Retail MAC`, `AES-CBC`, `AES-CMAC`, `DH`, `ECDH` | 国際標準（ICAO Doc 9303 Part 11）による外部規定固定。 | 物理カード読取境界に隔離し、ファイル送達暗号へは一切非使用。CBOM に用途明記。 | 外部規格依存のため恒久例外（年次見直し） |
| WebSocket 推移依存（`ws`, `tungstenite`） | `CA-INV-05`, `CA-ALG-04` | `SHA-1` | RFC 6455 ハンドシェイクの仕様固定（機密性非依存）。 | 第一者コードでの SHA-1 使用を `npm run bom:check` で遮断。 | RFC 6455 改定・置換まで継続 |
| 試行 PQC 署名モジュール（`SLH-DSA`, `FN-DSA-512`） | `CA-ALG-01`, `CA-ALG-03` | `SLH-DSA-SHA2-128f`, `FN-DSA-512` 等 | ドラフト仕様 / 仮 COSE ID を含む比較実験実装。 | `ds5x1-profile` の `experimental` 扱いで既定値設定を拒否（`fallback: deny` では拒否）。 | 2027年3月（`ML-DSA-65/87` 正式版へ移行済み） |
| 古典フォールバック鍵交換・署名（`delivery-envelope.ts`, `cose.rs`） | `CA-ALG-01`, `CA-KEY-05` | `ECDH-ES-P256`, `ES256` | 既存互換維持（`compat-default`）。 | `gov-pqc-2027` では新規登録・新規送信を拒否し、`verify-only`（過去検証・`KeySuccessionCert`）のみ許可。 | 2030〜2031年末までに `deprecated` 化 |
| 外部 OIDC IdP トークン検証（[`worker/oidc-provider.ts`](../../worker/oidc-provider.ts), [`crates/send-relay-bin/src/router.rs`](../../crates/send-relay-bin/src/router.rs)） | `CA-IDN-02`, `CA-DES-02` | `RS256`, `ES256` | 外部 IdP（g-BizID 等）の ID Token 発行署名が古典アルゴリズム固定のため。 | `external_idp_verify` に用途限定し、組織内 `did:jwk` / `COSE_Sign1` / 送達受領証パスへの混入を遮断。 | 外部 IdP の PQC 署名対応完了時に廃止 |
