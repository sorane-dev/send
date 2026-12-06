# DID 名前解決（Alias Resolution）＆ 表記揺らぎ正規化設計書

[English reference](did-name-resolution.md) · 日本語

> **ステータス**: Implemented（Step 1–3 実装・単体テスト済み / 2026-11-29）
> **関連ドキュメント**: [Distributed Document Delivery 設計書](distributed-document-delivery.md) / [シート正規化ソース設計](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/docs/design/sheet-normalization-sources.md) / [名寄せ・データクレンジング Phase 1](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/docs/design/data-cleansing-phase1.md)
> **機械可読仕様・形式検証**: [Protocol JSON Schema](../schemas/delivery-protocol-v2.schema.json) / [Relay OpenAPI 3.1](../schemas/delivery-relay-v1.openapi.json) / [Lean 4 形式検証スイート](../formal/delivery/README.md)

---

この文書は評価用 working prototype の名前解決プロトコルを扱う。[プロジェクトの検証範囲](../../README.md#validation-status)

## 1. 背景と目的

[Distributed Document Delivery 設計書](distributed-document-delivery.md) では、災害・リージョン断絶耐性を確保するため、ルート識別子としてサーバーやドメインに依存しない **鍵ベース DID（`did:jwk`）** を採用した。
しかし、`did:jwk:eyJrdHkiOiJFQyIs...` は人間が直接記憶・手入力するには不向きであり、実務の文書（Excel / Markdown / 申請書）には以下のような人間可読な識別子が記載される。

- **SNS / IdP アカウント**: GitHub ユーザー名、GitLab ユーザー名、Google Workspace メールアドレス / ドメイン
- **法人・組織情報**: 13 桁の法人番号、表記揺らぎを含む商号・自治体名・所在地
- **個人属性（基本 4 情報）**: 氏名・住所・生年月日・性別

本設計書では、これらの人間可読な識別子（**Alias**）から表記揺らぎを吸収して正規化キーを導出し、**なりすまし・辞書攻撃（プライバシー侵害）・存在オラクル・災害時の単一障害点** を防ぎながら `did:jwk` および `EndpointManifest` へ解決する仕組みを定義する。

---

## 2. 設計原則（4 つの柱）

1. **Identity ≠ Alias（名前は入口、鍵が本体）**:
   - エイリアスは「鍵を探すための入口」に過ぎない。暗号化・署名検証・Inbox 認可のルート識別子は常に `did:jwk` とする。
   - 解決結果の `EndpointManifest` はローカル側でも `verifySignedManifest` および `manifest.subject_did === did` で再検証してからピン留めする。
2. **信頼レベル（Trust Level）の明示と登録制限**:
   - エイリアスと `did:jwk` の紐づけには必ず検証根拠を伴う信頼レベル（`self_asserted` / `idp_verified` / `vc_attested`）を付与し、送信確認 UI に表示して取り違え・なりすましを防ぐ。
   - `corp:jp:*` および IdP 系エイリアス（`github:*`, `gitlab:*`, `google:*`）に対する `self_asserted` 登録は Relay API 側で拒否（`403`）する。
3. **基本 4 情報の非公開・ブラインド原則**:
   - 氏名・住所・生年月日・性別はエントロピーが低く、単純な `SHA-256` ハッシュでも総当たり（辞書攻撃）で容易に逆算される。**基本 4 情報に由来する識別子は公開ディレクトリに一切登録・検索させない**。
   - `person:blind:*` の解決 API はレコード存在有無を検査する前にテナント認証ヘッダの有無を確認し、未認証時は一律 `401` を返して存在オラクル（Existence Oracle）を防ぐ。
4. **災害耐性（TOFU キャッシュ / ピン留め）**:
   - 一度検証・解決した `(AliasKey -> did:jwk, EndpointManifest, TrustLevel)` は送信側のローカル Vault（`localStorage` 永続化対応 `AliasVaultStore`）にピン留めする。災害時に名前解決ディレクトリや法人番号 DB が停止していても、キャッシュ済み `did:jwk` と生存リレー（Firebase / GitHub Drop / Google Drive Drop）で通信を継続できる。

---

## 3. 正規化エイリアス体系（`AliasKey`）

すべての解決対象は、接頭辞付きの正規化キー（`AliasKey`）へ変換してから解決する。

| 分類 | `AliasKey` 形式 | 正規化・導出元 | 公開検索可否 |
| :--- | :--- | :--- | :--- |
| **GitHub** | `github:<login>` | 小文字化・トリム済み GitHub ユーザー名（`@user` / `https://github.com/user` も自動変換） | 可（OAuth 検証済み） |
| **GitLab** | `gitlab:<host>:<username>` | ホスト名・ユーザー名を小文字化正規化（セルフホスト含む） | 可（OAuth 検証済み） |
| **Google** | `google:email:<email>`<br>`google:hd:<domain>` | 小文字化済みメール / Google Workspace `hd` クレーム | 可（OIDC 検証済み） |
| **Web / WebFinger** | `web:<domain>`<br>`acct:<user@domain>` | `/.well-known/sorane-send.json`（`WellKnownSendDescriptor`）、WebFinger（`/.well-known/webfinger`）、または DNS TXT（`_sorane-send.<domain>`） | 自己署名 COSE 検証（TOFU） |
| **Matrix** | `matrix:@<localpart>:<server>` | Matrix `.well-known/matrix/client` → `/_matrix/client/v3/profile/{mxid}/dev.sorane.send.endpoint`（`MatrixEndpointBinding`） | 自己署名 COSE 検証（TOFU） |
| **直接 URI / カード** | `send://v1/<key_hash>`<br>`send:<key_hash>` | 署名付き連絡先カード（`SignedContactCard`）または `SendUri`（`did`・リレーヒント付き） | 自己署名 COSE 検証（TOFU） |
| **法人（日本）** | `corp:jp:<13桁法人番号>` | 13 桁チェックデジット検証（全角数字・`−`/`ー`/`―`/`‐` 除去）、または [`tools_reconcile.rs`](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/crates/ibis-doc-service/src/tools_reconcile.rs) / `FIELDMATCH` / ABR・法人番号データセットからの名寄せ | 可（g-Biz ID / VC / 検証済み OIDC 必須） |
| **個人（基本4情報）** | `person:blind:<hmac_hex>` | 表記揺らぎ正規化済み基本 4 情報 ＋ 組織/テナント秘密 Pepper による `HMAC-SHA256` | **不可（`tenant_id` 必須・テナント認証付き限定）** |
| **ローカル連絡先等** | `<prefix>:<value>` | 上記予約接頭辞以外の任意キー（`[a-z][a-z0-9_-]{1,31}:...`） | 任意（`self_asserted`） |

---

## 4. 表記揺らぎ正規化（Canonicalization）仕様

Worker 環境（`@cloudflare/workers-types`）とブラウザ環境の双方から共有できるよう、純粋な正規化関数は [`protocol/alias-normalization.ts`](../../protocol/alias-normalization.ts) に分離し、[`protocol/alias-resolver.ts`](../../protocol/alias-resolver.ts) から再エクスポートしている。

### 4.1 法人番号・商号 → `corp:jp:<13桁法人番号>`
1. 文書内フィールドまたは UI 入力（`recipient_name`, `recipient_org`, `corporate_number` 等）を抽出。
2. 13 桁の法人番号が直接記載されている場合は、Unicode `NFKC` 正規化に加えて **NFKC で ASCII `-` に変換されない全角マイナス `U+2212`（`−`）・長音 `ー`・ダッシュ `―`・ハイフン `‐`・空白** を除去したうえで、モジュラス 9 による最上位桁チェックデジット（[`isValidCorporateNumber`](../../protocol/alias-normalization.ts)）を検証して確定する。
3. 法人名のみが記載されている場合は、既存の [`reconcile_datasets.rs`](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/crates/ibis-office-xlsx/src/reconcile_datasets.rs) / `FIELDMATCH` 基盤および [`normalizeJapaneseOrgName`](../../protocol/alias-normalization.ts) を用い、以下の表記揺らぎを吸収して法人番号候補を確定する：
   - 法人格略称の正規化（`（株）`, `(株)`, `㈱` → `株式会社`、`(有)`/`㈲` → `有限会社` 等）
   - Unicode NFKC 正規化（全角英数・半角カナ・空白除去）
   - 異体字・旧字体テーブル（`髙→高`, `﨑→崎`, `齋/齊→斉`, `邊/邉→辺` 等）および所在地（ABR 町字 ID）との複合照合

### 4.2 基本 4 情報 → `person:blind:<hmac_hex>`
ローカル名簿（Vault）照合および組織内ブラインド索引で用いる正規化ルールは以下の通りとする。

1. **氏名 (`normalizePersonName`)**:
   - NFKC 正規化、異体字テーブル適用、前後・中間の空白文字および中黒（`・`/`･`）除去、小文字化。
2. **生年月日 (`normalizeBirthDate`)**:
   - 和暦（明治/大正/昭和/平成/令和、略号 `M/T/S/H/R`、`元年` 対応）・区切り記号（`/`, `.`, `-`, `年月日`）・8 桁連続数字（`YYYYMMDD`）をすべて検証付きで ISO 8601 `YYYY-MM-DD` へ変換（不正日付は例外送出）。
3. **住所 (`normalizeAddress`)**:
   - NFKC 正規化、異体字適用、漢数字→算用数字変換（十の位含む）、ハイフン類統一、`丁目・番地・番・号` のハイフン変換、空白除去。
4. **性別 (`normalizeSex`)**:
   - 表記揺らぎ（`男`/`男性`/`M`/`1`、`女`/`女性`/`F`/`2` 等）を標準コード（`1`: 男性, `2`: 女性, `9`: 適用不能/その他）へ統一。
5. **ブラインド識別子導出 (`derivePersonBlindAlias`)**:
   ```text
   canonical_bytes = CBOR(["sorane.person.v1", norm_name, norm_birth, norm_addr, norm_sex])
   blind_id = hex(HMAC-SHA256(key = tenant_pepper, msg = canonical_bytes))
   alias_key = "person:blind:" + blind_id
   ```
   - `tenant_pepper` は自治体・避難所・組織ごとに発行する 16 バイト以上（推奨 256-bit）の秘密鍵であり、外部へ公開しない。これにより、異なる組織間で同一人物の `person:blind:*` が相関せず、かつリレー DB 漏洩時も辞書攻撃に耐える。

---

## 5. 解決フローと信頼モデル（なりすまし防止）

```mermaid
flowchart LR
    Input["文書 / 名寄せ結果<br/>例: 80000-1201-0038 / tanaka@city.lg.jp / 基本4情報"] --> Norm["1. 表記揺らぎ正規化<br/>(alias-normalization / FIELDMATCH / ABR)"]
    Norm --> Key["2. AliasKey 導出<br/>corp:jp:... / google:email:... / person:blind:..."]
    Key --> Cache{"3. AliasVaultStore<br/>TOFU キャッシュ確認"}
    Cache -- "Hit (災害時・オフライン含む)" --> Pin["ピン留め済み did:jwk + Manifest"]
    Cache -- "Miss (平時)" --> Dir["4. Alias Resolver API<br/>(/api/delivery/v1/aliases/resolve)"]
    Dir --> Verify["5. Manifest 署名 & subject_did 検証<br/>(TrustLevel 付与)"]
    Verify --> Pin
    Pin --> Send["6. recipient_did 確定 & COSE 暗号化"]
```

### 5.1 信頼レベル（Trust Level）と裏付け要件

以下はディレクトリの共通契約と TypeScript の実装を記述する。Rust リレーでは予約外の `self_asserted` だけを登録・公開解決できる。過去に保存された予約済み・検証済みのレコードも解決時に返さない。発行者付き VC または IdP を検証する経路が実装されるまで、呼び出し側が申告した信頼レベルや保持者の鍵署名から信頼レベルを昇格させない。

| Trust Level | 登録可能な Alias | 必須となる暗号学的裏付け（Attestation） | UI バッジ表示 |
| :--- | :--- | :--- | :--- |
| **`vc_attested`** | `corp:jp:*`, `person:blind:*`, 各種 | 検証済み VC（`sd-jwt`, `mdoc`, `domain-linkage`, `corp-registry`, `jwt_vc`）＋ `verifyVcAttestation` 検証 | `公的VC検証済` |
| **`idp_verified`** | `github:*`, `gitlab:*`, `google:*`, `corp:jp:*` | GitHub/GitLab OAuth、Google Workspace `hd`/メール OIDC、g-Biz ID / Digital Auth OIDC | `IdP検証済` |
| **`self_asserted`** | ローカル連絡先・`person:blind:*`（予約接頭辞除く） | 本人の `did:jwk` による Manifest `COSE_Sign1` 署名のみ | `自己署名・要注意` |

> **原則**: `corp:jp:<法人番号>` および `github:*` / `gitlab:*` / `google:*` を公開ディレクトリに登録する場合、`self_asserted` は拒否（`403`）し、IdP 検証または VC アテステーションを必須とする。

`vc_attested` の SD-JWT は、次をすべて満たすときだけ受け付ける（`worker/vc-verifier.ts`）。

- 発行者 JWT に `exp` があり、期限内であること（`exp` のない VC は拒否）。
- 所持者の鍵結合 JWT（`typ: kb+jwt`、`ES256` または `ML-DSA-65`（PR #103）、`cnf.jwk` の鍵で署名）が付いていること。`aud` はリレーのオリジン、`iat` は 5 分以内、`sd_hash` は提示した SD-JWT のハッシュ、`nonce` はリレーが `GET /api/delivery/v1/challenge?recipient_bucket=<所持者の key_hash>` で発行した未使用のチャレンジ（使い捨て）。クライアントは `presentSdJwtWithKeyBinding`（`protocol/alias-vault.ts`）で付ける。
- `person:blind:*` は、VC の `alias_key` がその別名と一致すること。リレーは Pepper を持たず別名を再計算できないため、Pepper を持つテナント側の発行者が VC に別名を書く。未検証の `tenant_id` やクロスドメイン `jwks_uri` による SSRF は拒否される（PR #63）。
- 別の DID がすでに持つ別名は上書きしない（`409 alias_already_bound`）。同じ DID による更新は可。TOFU キャッシュ側でも `data.alias_key` 不一致を拒否しキャッシュ汚染を防ぐ（PR #65）。

---

## 6. Relay API 拡張仕様（`/api/delivery/v1/aliases`）

[`worker/delivery-relay.ts`](../../worker/delivery-relay.ts) および Rust [`crates/send-relay-bin/src/router.rs`](../../crates/send-relay-bin/src/router.rs) に `/api/delivery/v1/aliases/*` を実装し、既存の `/api/delivery/v1/accounts/bind`・`/api/delivery/v1/accounts/bind-oidc` からも `aliases` ストアへ自動ミラーリングしている。

| エンドポイント | 認証・検証 | 動作 |
| :--- | :--- | :--- |
| `POST /api/delivery/v1/aliases/bind`<br>（および `/accounts/bind*`） | **ルート鍵チャレンジ / セッション PoP 必須（PR #85, #86）** ＋ Manifest `COSE_Sign1` 検証 ＋ Git OAuth / OIDC ID Token / VC アテステーション（または予約外キーの `self_asserted`；`web:`・`matrix:` 予約名前空間での `self_asserted` スクワッティングは拒否、PR #96） | `AliasKey` を正規化し、`trust_level`・`display_name`・`org_domain`・`tenant_id`・`attestation` 付きで `did:jwk` と `EndpointManifest` を登録。`person:blind:*` は `tenant_id` 必須 |
| `GET /api/delivery/v1/aliases/resolve?alias=...` | `person:blind:*` はテナント Bearer トークンまたはルート DID チャレンジ署名必須（未認証時は存在確認前に `401`）。その他は公開 | `alias_key`, `did`, `key_hash`, `trust_level`, `verified_name`, `org_domain`, `tenant_id`, `attestation`, `updated_at`, `manifest` を返却 |
| `DELETE /api/delivery/v1/aliases/bind` | ルート鍵 `did:jwk` チャレンジ署名 ＋ `existing.did === auth.did` 所有者一致検証 | 鍵ローテーションや退職・異動時にエイリアス紐づけを解除（他者からの解除は `403 alias_owner_mismatch`） |

### 6.1 永続ストア構成（4 系統）

`DeliveryRelayStore`（`bindAlias`, `getAliasBinding`, `deleteAliasBinding`）は以下の 4 系統すべてで共通化されている（旧 Firebase Functions アダプタ `deploy/firebase/` は廃止され、ステートレス KVS へ一本化）。

- **In-Memory（テスト・デフォルト）**: [`worker/delivery-relay.ts`](../../worker/delivery-relay.ts) / [`crates/send-relay-core/src/store.rs`](../../crates/send-relay-core/src/store.rs)
- **Cloudflare Durable Object SQLite**: [`worker/index.ts`](../../worker/index.ts)（`delivery_aliases` テーブル、`alias:<aliasKey>` シャード）
- **5 クラウドステートレス KVS（Cloud Run + Firestore / DynamoDB / Valkey / OCI NoSQL / Cosmos DB）**: [`worker/kvs-store.ts`](../../worker/kvs-store.ts)・[`worker/firestore-kv.ts`](../../worker/firestore-kv.ts) および Rust [`crates/send-relay-core/src/kvs.rs`](../../crates/send-relay-core/src/kvs.rs)・[`crates/send-relay-bin/src/firestore_kv.rs`](../../crates/send-relay-bin/src/firestore_kv.rs)（`alias#<b64u(alias_key)>`）
- **Container `node:sqlite` / Rust SQLite**: [`deploy/container/server.mjs`](../../deploy/container/server.mjs) / [`crates/send-relay-bin/src/sqlite_store.rs`](../../crates/send-relay-bin/src/sqlite_store.rs)（`delivery_aliases` テーブル）

---

## 7. 実装済みモジュール一覧と今後の拡張

### 7.1 実装済みファイル（Step 1–3）
- **Step 1（表記揺らぎ正規化・ブラインド導出）**:
  - [`protocol/alias-normalization.ts`](../../protocol/alias-normalization.ts) / [`protocol/alias-resolver.ts`](../../protocol/alias-resolver.ts)
- **Step 2（Relay API & 永続ストア）**:
  - [`worker/delivery-relay.ts`](../../worker/delivery-relay.ts) / [`worker/index.ts`](../../worker/index.ts) / [`worker/kvs-store.ts`](../../worker/kvs-store.ts) / [`worker/firestore-kv.ts`](../../worker/firestore-kv.ts) / [`deploy/container/server.mjs`](../../deploy/container/server.mjs) / [`crates/send-relay-bin/src/router.rs`](../../crates/send-relay-bin/src/router.rs)
- **Step 3（Vault TOFU キャッシュ & 名寄せ統合）**:
  - [`protocol/alias-vault.ts`](../../protocol/alias-vault.ts) / [`www/sorane-delivery-bridge.js`](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/www/sorane-delivery-bridge.js) / [`protocol/delivery-ui.ts`](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/www/spot/delivery-ui.ts)
- **検証テスト**:
  - [`test/alias-resolver.test.mjs`](../../test/alias-resolver.test.mjs)（`npm test`）

### 7.2 今後の拡張（Next Steps）
1. **シート / 文書エディタ UI からのワンクリック接続**: [`tools_reconcile.rs`](https://github.com/sorane-dev/docs/blob/ddf4e80a2e6515aae03cc235b9f6ab1bece5a134/crates/ibis-doc-service/src/tools_reconcile.rs) の `FIELDMATCH` 結果行（法人番号・ABR 住所）から直接 `window.soraneDelivery.resolveFromReconcile(...)` を呼び出す操作導線の追加。
2. **実サービスの VC 検証器との接続評価**: `DeliveryRelayOptions.verifyVcAttestation` へ SD-JWT / mDOC / Domain Linkage VC 検証器を接続し、デジタル認証アプリ・商業登記 VC による自動検証を有効化。
3. **TOFU キャッシュの更新・鍵ローテーション UI**: `AliasVaultStore` 上のピン留め済み連絡先一覧表示、`forceRefresh` による `manifest.seq` 更新確認、ピン解除 UI の追加。

---

## 8. 二層 ID モデルによるホスト非依存 BCP と Matrix / Web 相互補完

### 8.1 設計原則（Trust Anchor と Discovery Hint の直交分離）
- **正規 ID（不変の Trust Anchor）**: ホスト名を含まない `KeyHash`（`= sha256(did:jwk)`）のみ。
- **発見エイリアス（可変の Discovery Hint）**:
  - `web:<domain>`: `https://<domain>/.well-known/sorane-send.json`（`WellKnownSendDescriptor`, `schema = "sorane.delivery.wellknown.v1"`）
  - `matrix:@localpart:server`: Matrix `.well-known/matrix/client` → Homeserver `/_matrix/client/v3/profile/{mxid}/dev.sorane.send.endpoint`（`MatrixEndpointBinding`, `schema = "dev.sorane.send.endpoint.v1"`）

### 8.2 乗っ取り耐性と BCP 継続フロー
1. **双方向リンク検証**: Web / Matrix 側が公開する記述子には `did:jwk` による `COSE_Sign1` 署名（`proof`）を必須とし、Web ホストや Matrix Homeserver による勝手な `KeyHash` 差し替えを防ぐ。
2. **ローカル TOFU ピン留め (`TofuVault`)**: 初回解決後は `alias -> (did, key_hash, relays)` をローカルに固定する。2回目以降にドメインや Matrix アカウントが乗っ取られて異なる `KeyHash` が返された場合は `TofuKeyMismatch` として即拒否する。
3. **正当な鍵交代とドメイン独立継続**: 正当な鍵交代は旧鍵・新鍵の二重署名を持つ `KeySuccessionCert` のみで許可し、配送自体はマニフェスト上の独立リレー群で継続する（`crates/send-client/src/lib.rs`, `crates/send-crypto/src/cose.rs`）。

---

## 9. `send` 単体での発見性（Findability）と Passkey PRF クロスデバイス鍵管理

### 9.1 コンテナ不要の 3 つの発見経路
1. **WebFinger (`acct:user@domain`)**: `https://<domain>/.well-known/webfinger?resource=acct:<user>@<domain>` から `rel = "https://sorane.dev/ns/send-endpoint"` のリンクを辿り、SSRF ガード付きで `WellKnownSendDescriptor` を検証する。
2. **DNS TXT (`_sorane-send.<domain>`)**: `v=sorane-send1; kh=<key_hash>; did=<did:jwk>; r=<relay1>,<relay2>` 形式の TXT レコードで、Web サーバーなしにリレーヒント付きで公開できる（`DnsTxtSendRecord` / `parseDnsTxtDescriptor`）。
3. **直接交換 (`send://v1/<key_hash>` URI & `SignedContactCard`)**: ドメインを持たない個人同士が対面 QR やチャットで安全に鍵交換できるよう、COSE_Sign1 署名付きの `SignedContactCard`（`sorane.delivery.contact.v1`）と `send://v1/` URI を提供する。

### 9.2 Web 簡易クライアント（PWA）と Passkey (WebAuthn PRF) による Web・スマホ鍵共有
- **Passkey を直接の E2EE 鍵にしない理由**: WebAuthn Passkey の署名鍵自体は ECDH 復号や任意 COSE ペイロード署名に使えない。
- **WebAuthn PRF + HKDF-SHA256 ラッピング方式**: 同期型 Passkey（iCloud キーチェーン / Google パスワードマネージャー）の `prf` 拡張から固定ソルト（`sorane.send.vault.prf.v1`）で 32 バイトの決定的シークレットを取得し、HKDF-SHA256 で導出した AES-256-GCM 鍵で `did:jwk` 秘密鍵一式と `TofuVault` を暗号化（`sorane.send.wrapped-vault.v1`）する。
- **Web とスマホの同一鍵利用条件**: Web PWA（`site/app/` → `/app/`）とネイティブスマホアプリが **同一 RP ID（ドメイン）** を共有し、iOS Associated Domains（`webcredentials:<domain>`）および Android Digital Asset Links（`/.well-known/assetlinks.json`）を設定することで、同じ同期済み Passkey から同一 `did:jwk` / `KeyHash` を復元できる。PRF 非対応環境向けには PBKDF2-SHA256（310,000 回）パスフレーズ保護をフォールバックとして備える。

### 9.3 設計判断（ADR）: なぜ「PRF 直接導出」ではなく「PRF ラッピング」を採用したか
Passkey（またはハードウェア Authenticator）の `prf` 出力から `did:jwk` や X-Wing 鍵を直接決定的に導出するステートレス方式ではなく、**「ランダム生成した鍵ペア群を PRF 由来の鍵でラップ（暗号化）する」方式**を採用した理由は以下の 4 点にある。

1. **ハードウェア Authenticator の冗長化（単一障害点の回避）**:
   - YubiKey 等の非同期ハードウェア鍵が返す `hmac-secret` / `prf` は各デバイス固有の内部シークレットに依存するため、**2 本目のスペア物理鍵から同一の `did:jwk` を再導出できない**。1 本の紛失・故障で全データが永久に復号不能になるリスクを避けるため、ラッピング方式により同一 Vault を複数の Passkey（メイン＋スペア物理鍵／パスフレーズ）で並列保護できる設計とした。
2. **鍵ローテーション（`KeySuccessionCert`）および PQC 鍵との両立**:
   - 同一 Passkey の PRF 出力は不変だが、ラッピング方式であれば外側の Passkey を変更することなく、内側の `did:jwk` や耐量子暗号鍵（X-Wing）を `KeySuccessionCert` に従って安全にローテーション・更新できる。
3. **`TofuVault`（ピン留め済み連絡先）の一括保護**:
   - 鍵ペアだけをステートレスに再導出できても、ピン留めした相手の `KeyHash`（`TofuVault`）が失われると新端末で TOFU がリセットされ MITM リスクが高まる。Vault ごとラップしてローミングすることで、連絡先信頼状態もそのまま安全に引き継げる。
4. **低敷居・エファメラル利用との親和性と段階的強化**:
   - 初回はブラウザ上で即座にランダム鍵を生成してエファメラル（使い捨て・匿名）に利用開始でき、継続利用・複数端末共有が必要になった段階でのみ Passkey PRF 保護や暗号化バックアップを追加できる（高セキュリティ運用では、Passkey 保護有効時に平文鍵を `localStorage` に残さずメモリ保持・都度アンロックとする構成へ段階的に強化可能）。
