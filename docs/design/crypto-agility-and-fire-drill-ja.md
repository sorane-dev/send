# 全層暗号アジリティーと予行演習（Crypto-Break Fire Drill）設計

[English reference](crypto-agility-and-fire-drill.md) · 日本語

本設計は、soraneSend のプロトコル全体において、KEM・署名だけでなく **ハッシュ関数・KDF・対称暗号（AEAD）を含む全層を暗号アジリティー（Cryptographic Agility）の対象とする**ための仕様と形式モデルを定義する。

本設計は「今すぐ SHA-2 や ES256 をコードベースから物理削除する」ことを目的としない。`AES-256-GCM` は CNSA 2.0 / FIPS 準拠の主力であり、`SHA-256` も一般 FIPS 標準として広く利用される一方、**NSA CNSA 2.0 厳格準拠では `SHA-384` / `SHA-512`・`ML-KEM-1024`・`ML-DSA-87`（NIST Category 5）が要求される**。また過去の署名・レシート・`KeySuccessionCert` の検証には旧アルゴリズムの実装が残っている必要がある。**実装を残したまま、ポリシーによる 4 段階ライフサイクル＋量子セキュリティレベル下限（`minQuantumSecurityLevel`）と鍵・ハッシュ遷移メカニズムによって無停止で切り替え・遮断できることを実証する（予行演習 / Fire Drill および CNSA 2.0 厳格プロファイル）**ことが、暗号アジリティー設計の核心である。

---

## 1. アジリティー境界の分離（Agility Scope）

プロトコル内のすべての暗号利用を以下の 2 区分に分類し、CBOM（[`docs/security/cbom.cdx.json`](../security/cbom.cdx.json) / [`scripts/generate-bom.mjs`](../../scripts/generate-bom.mjs)）および CI ポリシーで明確に分離する。

| 区分 | CBOM 属性値 | 対象領域 | ポリシー制御 |
|---|---|---|---|
| **Sorane 本体プロトコル** | `send:agility-scope = "protocol-agile"` | `did:jwk` 署名、COSE_Sign1 / COSE_Encrypt、KEK 導出、チャンク AEAD、`TaggedDigest`、監査ログチェーン v2+、ローカル Vault KDF、ブラインドエイリアス、Webhook 署名 | 4 段階ライフサイクル・ファミリー別キルスイッチの対象 |
| **外部標準アダプタ層** | `send:agility-scope = "external-standard-fixed"` | AWS S3 / R2 SigV4・`x-amz-checksum-sha256`、ISO 18013-5 mdoc / OpenID4VP（`x5chain`, `IssuerAuth`, `DeviceAuth`, JAR, ECDH-ES JWE）、OIDC / SD-JWT / JWT-VC、Web Push VAPID（RFC 8292）、WebAuthn Passkey（FIDO2）、ICAO 9303 ePassport（`passauf`）、Android `assetlinks.json` | 外部仕様で固定。本体プロトコルのキルスイッチから隔離し、本体鍵との分離（例: SD-JWT 用ホルダー鍵の独立化）を保つ |

---

## 2. 4 段階アルゴリズム・ライフサイクルとファミリー依存合成

すべての暗号ファミリー（`sha2`, `sha3`, `blake3`, `aes`, `camellia`, `chacha20`, `ecdsaP256`, `ecdhP256`, `mlKem`, `x25519`, `mlDsa`, `fnDsa`, `slhDsa`）に対し、ポリシーエンジンは以下の 4 状態を割り当てる。

| 状態 | 新規生成・送信 (`canMint`) | 受信・履歴検証 (`canVerify`) | 用途・Fire Drill での意味 |
|---|---|---|---|
| `preferred` | 最優先で選択 | 許可 | 現行推奨または移行先（例: `X-Wing`, `ML-DSA-65`, `AES-256-GCM` / `Camellia-256-GCM`, `SHA3-256`） |
| `allowed` | フォールバック選択 | 許可 | 移行過渡期・相互運用フォールバック |
| `verify-only` | **禁止** | 許可 | **予行演習・段階廃止の中核状態**。新規署名・新規暗号化を止めつつ、過去のレシート・監査ログ・旧鍵→新鍵の `KeySuccessionCert` 検証を維持 |
| `denied` | **禁止** | **禁止** | 緊急キルスイッチ。特定ファミリーの完全破綻を想定した即時遮断 |

### 依存ファミリーの連鎖評価（Transitive Family Meet）
あるアルゴリズム `A` が複数の暗号ファミリーに依存する場合、`A` の実効状態 `effectiveState(policy, families(A))` は依存ファミリー状態の**最も厳しい状態（meet: `denied < verify-only < allowed < preferred`）**とする。

- `ES256` の依存ファミリー = `[ecdsaP256, sha2]`
- `SLH-DSA-SHA2-128f` の依存ファミリー = `[slhDsa, sha2]`
- `SLH-DSA-SHAKE-128f` の依存ファミリー = `[slhDsa, sha3]`
- `ML-DSA-65` の依存ファミリー = `[mlDsa, sha3]`
- `FN-DSA-512` の依存ファミリー = `[fnDsa, sha3]`
- `HKDF-SHA256` の依存ファミリー = `[sha2]`

これにより、**`sha2` ファミリーを `denied` に設定するだけで、`SHA-256`・`HKDF-SHA256`・`ES256`・`SLH-DSA-SHA2-128f` が漏れなく自動的に連鎖排除**される。

---

## 3. 全層プロバイダ抽象化と構造的多様性

既存の `KEM_PROVIDERS` / `COSE_SIGN1_SIGNERS` に加え、AEAD・Hash・KDF を同一パターンのレジストリとして抽象化し、`EndpointManifest` のケイパビリティ宣言で交渉する。

### 3-1. 対称暗号（AEAD）の構造的多様性：`AEAD_PROVIDERS`

単一のブロック暗号設計（SPN）への依存を避けるため、数学的構造の異なる AEAD を並べる。

| アルゴリズム | 内部構造 | COSE Alg ID | PoC での位置づけ |
|---|---|---|---|
| `AES-256-GCM` | SPN ブロック暗号（128-bit） | `3`（IANA 標準） | 現行デフォルト（CNSA 2.0 / FIPS 準拠） |
| `Camellia-256-GCM` | **Feistel ブロック暗号（128-bit）** | `-65540`（private-use） | CRYPTREC / ISO 18033-3。AES と同一の 128-bit ブロック長のため、GCM（96-bit Nonce / 128-bit Tag / AAD）およびチャンク暗号化形式をそのまま流用可能 |
| `ChaCha20-Poly1305` | ARX ストリーム暗号 | `24`（IANA 標準） | 非ブロック暗号・非 GHASH 系の標準代替。AES-NI 非搭載環境でも定数時間 |
| `AES256GCM+Camellia256GCM` | **SPN × Feistel カスケード** | `-65541`（private-use） | 実験的ハイブリッド AEAD。KDF から独立した 2 鍵を導出して二重暗号化し、単一ファミリー破綻に対する耐性を実証 |

> **実装上の注意（サイドチャネル）**: Camellia は汎用 CPU にハードウェア命令がないため、純ソフトウェアのテーブル参照型実装はキャッシュタイミング攻撃の対象になり得る。CBOM の `executionEnvironment` / `implementationPlatform` に PoC ソフトウェア実装である旨を明記し、定数時間性が必須の環境では `ChaCha20-Poly1305` またはビットスライス実装を選択する設計とする。

### 3-2. ハッシュ・KDF アジリティー：`HASH_PROVIDERS` / `KDF_PROVIDERS`

1. **自己記述型ダイジェスト（`TaggedDigest`）**
   - 従来の素の 64-hex（`^[a-f0-9]{64}$`）に加え、アルゴリズムタグを明示した形式（JSON 表現: `{ "alg": "sha-256" | "sha3-256" | "blake3", "value": "<hex>" }` または文字列表現 `"sha3-256:<hex>"`）を導入する。
   - 次期フィールド名は `plain_digest`, `cipher_digest`, `doc_digest`, `entry_digest` とアルゴリズム中立にし、既存の `plain_sha256` / `cipher_sha256` / `doc_sha256` は後方互換デコーダで `alg: "sha-256"` として解釈する。
   - **アルゴリズム混同拒否**: タグ（`alg`）が一致しないダイジェストは、仮にバイト列が一致しても必ず検証を拒否する。
2. **ルーティング用不透明 ID と完全性ハッシュの分離**
   - マルチパート Blob の「ランダム `blob_id` ＋ `cipher_digest` 検証」パターンを標準とし、エンベロープや新規アカウント識別子でもルーティングキーと完全性ハッシュを分離（またはアルゴリズムプレフィックス付きバケット）することで、ハッシュ移行時の既存ルーティング破壊を防ぐ。
3. **KDF レジストリ**
   - COSE_Encrypt の KEK 導出（現状 `HKDF-SHA256` 固定）とローカル Vault 鍵導出を `KDF_PROVIDERS`（`hkdf-sha256`, `hkdf-sha3-256`, `kmac256`）へ抽象化し、COSE `protected` ヘッダおよび `WrappedVaultEnvelope.kdf` で識別する。
4. **監査ログチェーンのエポック遷移**
   - `OrgOpenAuditEntry` に `hash_alg` と `TaggedDigest` 型の `prev_digest` / `entry_digest` を持たせる。エポック境界で旧ハッシュ（例: `sha-256`）が `verify-only`、新ハッシュ（例: `sha3-256`）が `preferred` の状態でも、チェーン全体の連続検証と改ざん検知が途切れない。

### 3-3. `EndpointManifest` ケイパビリティ宣言（拡張案）

```json
{
  "crypto_capabilities": {
    "aead": ["AES-256-GCM", "Camellia-256-GCM", "ChaCha20-Poly1305"],
    "hash": ["sha-256", "sha3-256"],
    "kdf": ["hkdf-sha256", "kmac256"]
  }
}
```

未記載の既存マニフェストは暗黙に `aead: ["AES-256-GCM"]`, `hash: ["sha-256"]`, `kdf: ["hkdf-sha256"]` と解釈し、v2 互換を維持する。

---

## 4. 3 つの予行演習（Crypto-Break Fire Drill）シナリオ

本プロトタイプでは、以下の 3 シナリオをポリシー設定の切替のみで再現可能にすることを目標とする。

1. **Drill 1: ES256 破綻・段階廃止の予行演習**
   - `ecdsaP256 = verify-only`、`mlDsa = preferred`（または `fnDsa = preferred`）を設定。
   - **期待動作**: 新規のエンベロープ・マニフェスト・レシート・委任の ES256 署名はすべてブロックされ、PQC 署名のみが選択される。一方で、既存の ES256 ルート鍵から新しい PQC ルート鍵への `KeySuccessionCert` 検証と過去履歴の閲覧は正常に通過する。移行完了後、`ecdsaP256 = denied` で完全遮断する。
2. **Drill 2: SHA-2 破綻の予行演習**
   - `sha2 = verify-only`（または `denied`）、`sha3 = preferred` を設定。
   - **期待動作**: `SHA-256`、`HKDF-SHA256`、`ES256`、`SLH-DSA-SHA2-128f` が連鎖的に新規発行不可／遮断され、`SHA3-256` + `KMAC256` + `ML-DSA-65` / `FN-DSA-512` へ自動遷移する。監査ログチェーンはエポック遷移リンクを通じて改ざん検知を維持する。
3. **Drill 3: AES 破綻の予行演習**
   - `aes = denied`、`camellia = preferred`（および `chacha20 = allowed`）を設定。
   - **期待動作**: `EndpointManifest` に `[AES-256-GCM, Camellia-256-GCM]` が並ぶ受信者に対し、送信者は自動的に `Camellia-256-GCM` を選択し、`AES-256-GCM` での封緘・ダウングレードを拒否する。

---

## 5. 段階的実装ロードマップ（次フェーズ）

| フェーズ | 対象 | 主な作業 |
|---|---|---|
| **Phase 1（完了）** | 設計書・Lean 4 | 本設計書（日英）と [`DeliverySpec/CryptoAgility.lean`](../formal/delivery/DeliverySpec/CryptoAgility.lean) による 9 定理の形式検証 |
| **Phase 2（完了）** | `protocol/`, `docs/schemas/`, `scripts/generate-bom.mjs` | [`protocol/crypto-agility.ts`](../../protocol/crypto-agility.ts) に `AEAD_PROVIDERS`（AES-256-GCM / ChaCha20-Poly1305 / Camellia-256-GCM / Cascade）、`HASH_PROVIDERS`（SHA-256 / SHA3-256）、`KDF_PROVIDERS`（HKDF-SHA256 / HKDF-SHA3-256 / KMAC256）、`AgilityPolicy`、3 つの Fire Drill E2E テスト（[`test/crypto-agility-fire-drill.test.mjs`](../../test/crypto-agility-fire-drill.test.mjs)）、CBOM の `agility-scope` タグ追加 |
| **Phase 3（完了・一部ドラフト差異記録）** | `crates/send-crypto`, `interop/go/send` | Rust [`crates/send-crypto/src/agility.rs`](../../crates/send-crypto/src/agility.rs) + [`cose.rs`](../../crates/send-crypto/src/cose.rs)（Camellia-256-GCM / ChaCha20-Poly1305 / Cascade / KMAC256 / SLH-DSA / FN-DSA-512）、Go [`interop/go/send/agility.go`](../../interop/go/send/agility.go)（Camellia-256-GCM / ChaCha20-Poly1305 / Cascade / KMAC256）の実装とクロス言語回帰試験 |
| **Phase 4（完了・PQC 全面展開とワンクリック移行）** | `protocol/`, `worker/` | 未知アルゴリズムの fail-closed 拒否＆Manifest 検証での `agilityPolicy` 強制（PR #70）、`agent-workflow` / `agent-delegation` / `delivery-receipt` での `ML-DSA-65` / `FN-DSA-512` / `SLH-DSA` エージェント DID 対応（PR #100）、soraneSpot `COSE_Encrypt0` の `X-Wing` KEM 対応（PR #102）、OID4VP JAR 署名・検証および SD-JWT ホルダー鍵束縛の `ML-DSA-65` 対応（PR #103）、ワンクリック PQC 移行（`KeySuccessionCert`＋`ML-DSA-65`/`X-Wing` Manifest 生成）と組織 PQC 準備監査（[`protocol/pqc-migration.ts`](../../protocol/pqc-migration.ts), PR #104） |
| **Phase 5（完了・CNSA 2.0 厳格プロファイルと Rust/Relay ML-DSA 全面対応）** | `protocol/`, `worker/`, `crates/send-crypto`, `crates/send-relay-bin`, `scripts/generate-bom.mjs` | Rust [`send-crypto`](../../crates/send-crypto/src/cose.rs) へ `ML-DSA-65` (`-49`) / `ML-DSA-87` (`-50`) / `ML-KEM-1024` (`-65542`) および `CoseSigner` / `SigningKeyPair` を実装し、TS ↔ Rust クロス言語パリティを達成。`SHA-384` / `SHA-512`・`HKDF-SHA384` / `HKDF-SHA512`・可変長 `TaggedDigest`・`createCnsa2Policy()` / `AgilityPolicy::cnsa2_strict()`（`minQuantumSecurityLevel = 5`）を導入。Worker / Rust リレーの `RELAY_SIGNING_KEY_JWK` とレシート発行を ML-DSA 対応にし、`send-relay-bin` の `rustls` を TLS 1.3 限定化。`migrateIdentityToPqc({ profile: 'cnsa-2.0' })` および `cnsa2_compliant` 準備度監査を追加（注: CNSA 2.0 ソフトウェア配布向けの LMS/XMSS リリース署名は Sigstore/SLSA L3 との併用候補として継続検討） |
| **Phase 6（完了・全層暗号アジリティー強化 / PR #124）** | `protocol/`, `worker/`, `crates/`, `interop/go/`, `scripts/generate-bom.mjs` | `effectiveAlgorithmState()` を封緘・開封・署名検証・鍵承継・監査チェーン遷移へ統一適用し `minQuantumSecurityLevel` の貫通を防止。推移的ファミリー依存（`ECDH-ES+HKDF-256` → `sha2`、Cascade → `sha3`）および Rust/Go 空ファミリーの fail-closed を修正。Rust / Go の `EndpointManifest.crypto_capabilities` と `AgilityPolicy` を封緘・開封に全面統合。`DELIVERY_AGILITY_POLICY` 外部ポリシー設定（`parseAgilityPolicy` / `AgilityPolicy::parse`）と `preferred > allowed` KEM 優先順を導入。チャンク Blob AEAD / `TaggedDigest`、Rust Vault（KDF/AEAD アジリティーおよび `rekey_vault_bytes`）、Write-Only コンプライアンス PQC 封緘（`xwing1:` / `mlkem1024v1:`）＆エポック遷移監査チェーン、Webhook HMAC、soraneSpot 封筒のハードコードを排除。既定ポリシーを強化（`fnDsa` / `camellia` / `blake3` をデフォルト `denied` 化・オプトイン必須）、`assessManifestPqcReadiness` の CNSA 2.0 厳格化、CBOM ソース網羅ドリフト自動検知（`checkCbomSourceCoverage`）、`CryptoAlgorithmTelemetry` 観測フック、および純 TS プリミティブの [`protocol/crypto-primitives-pure.ts`](../../protocol/crypto-primitives-pure.ts) 分離を完了 |

---

## 6. SDK 間クロス言語回帰・相互運用試験結果（TS ↔ Rust ↔ Go）

暗号アジリティー PoC の検証として、TypeScript・Rust・Go の各実装を同一テストベクタおよび実データで突合した結果を記録する。**FN-DSA-512 はコードから削除せず維持**し、ドラフト標準の相互運用ギャップを回帰試験として観測し続ける方針とする。

| アルゴリズム | 標準化状態 | TS | Rust | Go | SDK 間クロス言語一致 | 試験ファイル |
|---|---|---|---|---|---|---|
| **AES-256-GCM** (`3`) | FIPS 197 / SP 800-38D / **CNSA 2.0** | ○ | ○ | ○ | **完全一致（3 言語）** | `delivery-protocol.test.mjs`, `cose.rs`, `interop_test.go` |
| **Camellia-256-GCM** (`-65540`) | RFC 3713 / SP 800-38D（確定） | ○ | ○ | ○ | **完全一致（3 言語）** | `crypto-agility-fire-drill.test.mjs`, `agility.rs`, `agility_test.go` |
| **ChaCha20-Poly1305** (`24`) | RFC 8439（確定） | ○ | ○ | ○ | **完全一致（3 言語）** | `crypto-agility-fire-drill.test.mjs`, `agility.rs`, `agility_test.go` |
| **AES×Camellia Cascade** (`-65541`) | 実験ハイブリッド | ○ | ○ | ○ | **完全一致（3 言語）** | `crypto-agility-fire-drill.test.mjs`, `agility.rs`, `agility_test.go` |
| **SHA-384 / SHA-512 / HKDF-SHA384 / 512** | FIPS 180-4 / RFC 5869 / **CNSA 2.0** | ○ | ○ | — | **完全一致（TS ↔ Rust）** | `cnsa2-pqc.test.mjs`, `agility.rs` |
| **SHA3-256 / KMAC256** | FIPS 202 / SP 800-185（確定） | ○ | ○ | ○ | **完全一致（3 言語）** | `crypto-agility-fire-drill.test.mjs`, `agility.rs`, `agility_test.go` |
| **ML-KEM-1024** (`-65542`) | FIPS 203 / **CNSA 2.0**（Cat. 5） | ○ | ○ | — | **完全一致（TS ↔ Rust、64B seed 鍵生成・封緘/開封）** | `cnsa2-pqc.test.mjs`, `cose.rs` |
| **ML-DSA-65** (`-49`) | FIPS 204 / RFC 9964（Cat. 3） | ○ | ○ | — | **完全一致（TS ↔ Rust、32B seed 鍵生成・COSE・レシート・Relay）** | `ml-dsa.test.mjs`, `cnsa2-pqc.test.mjs`, `cose.rs` |
| **ML-DSA-87** (`-50`) | FIPS 204 / RFC 9964 / **CNSA 2.0**（Cat. 5） | ○ | ○ | — | **完全一致（TS ↔ Rust、32B seed 鍵生成・COSE・レシート・Relay）** | `cnsa2-pqc.test.mjs`, `cose.rs`, `receipt.rs` |
| **SLH-DSA-SHA2-128f** (`-65538`) | FIPS 205（確定） | ○ | ○ | — *(未組込)* | **完全一致（TS ↔ Rust）** | `agility.rs` (`slh_dsa_sha2_and_shake_sign_verify_and_match_ts_keygen`) |
| **SLH-DSA-SHAKE-128f** | FIPS 205（確定） | — | ○ | — | Rust 単体検証済み | `agility.rs` |
| **FN-DSA-512** (`-65539`) | **FIPS 206（ドラフト）** | ○ *(Round 3)* | ○ *(FIPS 206 draft)* | — | **非互換（下記 3 点を実測記録）** | `agility.rs` (`fn_dsa_512_rust_roundtrip_and_draft_interop_gap_diagnostic`) |

### FN-DSA-512（FIPS 206 ドラフト）で実測された SDK 間差異
TypeScript 側（[`protocol/vendor/fn-dsa.mjs`](../../protocol/vendor/fn-dsa.mjs)）は Falcon Round 3 形式、Rust 側（`fn-dsa 0.4.0`）は FIPS 206 ドラフト形式を採用しているため、各言語単体では鍵生成・署名・検証が正常に動作する一方、クロス言語検証では以下の 3 点で非互換が生じる：

1. **秘密鍵長**: TS（Round 3）= **1,281 バイト** vs Rust（FIPS 206 draft）= **1,345 バイト**（64 バイトの `hashed_vrfykey` 埋め込み）。
2. **公開鍵エンコーディング**: 両者とも **897 バイト** だが、TS の Round 3 公開鍵を Rust `fn-dsa 0.4.0` のデコーダに渡すとデコード段階で拒否される。
3. **署名形式・ドメイン分離**: TS は可変長圧縮署名（実測 **653 バイト**）、Rust は固定長パディング署名（**666 バイト**）＋ `DOMAIN_NONE` / `HASH_ID_RAW` ドメイン分離。

NIST FIPS 206 の最終標準化および `@noble/post-quantum`・`fn-dsa` の仕様収束後、本回帰テストの期待値を反転させてクロス言語一致を確認する。

---

## 7. 形式検証の範囲

[`docs/formal/delivery/DeliverySpec/CryptoAgility.lean`](../formal/delivery/DeliverySpec/CryptoAgility.lean) において、以下の不変条件を Lean 4 で機械検証している：

- **`selectBest_never_mints_restricted`**: `verify-only` および `denied` 状態のアルゴリズムは新規生成・送信に絶対選択されない。
- **`selectBest_prefers_preferred`**: 候補に `preferred` が存在する場合、`allowed` へのダウングレードは発生しない。
- **`sha2_kill_switch_excludes_all_sha2_dependents`**: `sha2 = denied` により `sha256`・`hkdfSha256`・`es256`・`slhDsaSha2_128f` が連鎖排除される。
- **`aes_kill_switch_selects_camellia`**: `aes = denied` の Fire Drill で `Camellia-256-GCM` へ自動フェイルオーバーする。
- **`cascade_survives_single_family_break`**: `AES × Camellia` カスケードは単一ファミリー破綻時に少なくとも一方の健全な構成要素を保持する。
- **`es256_verify_only_fire_drill`**: `ecdsaP256 = verify-only` 時に新規 ES256 署名を遮断しつつ、`ML-DSA-65` への切替と `KeySuccessionCert` 検証を両立する。
- **`tagged_digest_alg_confusion_rejected`**: `TaggedDigest` のアルゴリズムタグ不一致はバイト列一致時でも拒否される。
- **`audit_chain_epoch_transition_valid` / `audit_chain_epoch_transition_tamper_evident`**: ハッシュエポック遷移リンクの成立性と改ざん検知を保証する。

---

## 8. ONCD / NSA / CISA PQC 推奨事項への対応（2026年12月・PP-26-4956・EO 14412）

- **リリース配布物の耐量子署名**: `.github/workflows/release.yml` で CNSA 2.0 準拠の `SHA384SUMS.txt`・`SHA512SUMS.txt` を生成し、`RELEASE_PQC_SIGNING_KEY_JWK` 設定時に `scripts/release-pqc-sign.mjs` が `ML-DSA-87` / `SLH-DSA-SHA2-256f` / `SLH-DSA-SHAKE-256f` によるデタッチド PQC 署名を生成・検証する。
- **実トラフィック観測とレディネス API**: Worker/TS（`worker/delivery-relay.ts`）と Rust（`crates/send-relay-bin/src/router.rs`）の双方で実マニフェストの暗号利用を観測し、`GET /internal/admin/crypto-readiness`（Bearer 管理者認証）から `active_policy`・`telemetry`・`quantum_vulnerable_observations`・`external_standard_dependencies`（WebAuthn Passkey P-256 / WebPKI 証明書）を取得できる。
- **TLS 1.3 ＋ 耐量子ハイブリッド鍵交換**: `send-relay-bin` で `rustls` の `prefer-post-quantum` を有効化して `X25519MLKEM768` を最優先とし、Valkey TLS 接続を TLS 1.3-only に強制する。
- **非格子 Category 5 バックアップ**: `SLH-DSA-SHA2-256f`（`-65544`）および SHA-2 非依存の `SLH-DSA-SHAKE-256f`（`-65545`）を TS / Rust 双方に実装し、格子暗号の仮定が弱体化した場合も Cat. 5 強度を維持したままフェイルオーバー可能とした。
- **Go SDK の CNSA 2.0 パリティ**: `interop/go/send` に Go 1.24 標準ライブラリ `crypto/mlkem` ベースの `ML-KEM-1024`（`-65542`）、`hkdf-sha384` / `hkdf-sha512`、`SHA-384` / `SHA-512`（`ComputeHash`）を追加した。
