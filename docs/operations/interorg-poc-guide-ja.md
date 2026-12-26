# 組織間 PQC ファイル転送 PoC ガイド（ローカル2組織再現 → クラウド実環境展開）

本書は、**CLI（`send-client`）とブラウザ Web UI（`/app/`）のハイブリッド構成**で、2つの独立組織間での耐量子暗号（PQC: `ML-DSA-65` + `X-Wing`）ファイル転送および **3層 PQC 受領証・タイムスタンプ・Crypto Posture 監査証跡** を検証し、そのままクラウド本番環境へ移行するための手順書です。

---

## 1. PoC アーキテクチャ概要

| 役割 | ローカル 2組織再現 | クラウド実環境（移行先） |
|---|---|---|
| **組織 A（送信/自動受信側）** | Rust Relay (`send-relay-bin`, `:8781`) + `send-client` CLI (`send-file` / `watch`) | Rust Relay (`deploy/rust/` or Cloud Run / ECS / さくら) + S3互換オブジェクトストレージ |
| **組織 B（相手組織・ハイブリッド）** | Node Relay + Web UI (`:8782/app/`) + `send-client` CLI | Cloudflare Workers + R2 (`wrangler.jsonc`) または Node コンテナ + S3 |
| **暗号プロファイル** | `DELIVERY_AGILITY_POLICY=gov-pqc-2027` | 同一（`gov-pqc-2027`） |
| **送達証跡（3層 VC）** | L1 受付 + L2 リレー引渡 + L3 受信者受領確認（`doc_sha256` 紐づけ）+ PQC タイムスタンプ | 同一 + 外部 RFC 3161 TSA / PQC TSA 連携 |
| **監査証跡** | `/internal/admin/crypto-posture`（`classical_ratio = 0.0`）+ オフライン証跡バンドル JSON | 同一 + 定期 `npm run audit:reconcile` 監視 |

---

## 2. フェーズ 1：ローカル 2組織自動 E2E 検証（5分）

リポジトリルートでビルドし、ワンコマンドで 3 シナリオを一気通貫検証します：

```bash
npm run build:site
cargo build --locked -p send-relay-bin -p send-client
npm run poc:interorg -- --out-dir ./poc-artifacts
```

生成される証跡アーティファクト（`./poc-artifacts/`）：
- `poc-summary.json`: 全 3 シナリオ（CLI→CLI、Web/TS→CLI `watch`、Live Crypto Posture 監査）の合否サマリ
- `receipt-bundle-timestamped.json`: L1/L2/L3 すべての受領証 VC と `sha-384` + `ML-DSA-65` タイムスタンプ証跡を含む `sorane.delivery.receipt_bundle.v1` バンドル
- `org-a-crypto-posture.json` / `org-b-crypto-posture.json`: 両リレーの `classical_ratio = 0.0` 監査スナップショット

保存した証跡バンドルは、リレー停止後でも完全にオフラインで再検証できます：

```bash
target/debug/send-client receipt-verify ./poc-artifacts/receipt-bundle-timestamped.json \
  --profile gov-pqc-2027 \
  --require-timestamp \
  --require-all-layers
```

---

## 3. フェーズ 2：Docker Compose による対話的ハイブリッド PoC（CLI ↔ ブラウザ Web UI）

相手組織が CLI をインストールせずブラウザだけで受信・証跡検証できることを確認します：

```bash
cd deploy/poc-interorg
cp env.example .env
docker compose up --build
```

1. **事前診断（`doctor`）**:
   ```bash
   target/debug/send-client doctor http://127.0.0.1:8781/api/delivery/v1
   target/debug/send-client doctor http://127.0.0.1:8782/api/delivery/v1
   ```
2. **組織 A（CLI）の鍵生成・マニフェスト公開**:
   ```bash
   target/debug/send-client keygen ./org-a.json              # 既定で ML-DSA-65 + X-Wing
   target/debug/send-client manifest ./org-a.json http://127.0.0.1:8781/api/delivery/v1 1
   target/debug/send-client well-known-init ./org-a.json http://127.0.0.1:8781/api/delivery/v1 ./org-a-well-known.json
   ```
3. **組織 B（ブラウザ Web UI）**:
   - `http://127.0.0.1:8782/app/` を開き、アイデンティティを作成（設定から PQC 鍵でマニフェスト公開）。
   - 組織 B の `key_hash` を組織 A へ共有。
4. **ファイル暗号化送信（組織 A CLI → 組織 B Web UI）**:
   ```bash
   target/debug/send-client send-file ./org-a.json http://127.0.0.1:8782/api/delivery/v1 <ORG_B_KEY_HASH> ./sample.pdf
   ```
   - 出力される `envelope_id` と `doc_sha256` を控えます。
5. **ブラウザ側での受信・L3 受領証自動発行・3層証跡検証**:
   - 組織 B のブラウザが受信・復号すると、自動的に `doc_sha256` と `sender_did` を紐づけた **L3 `RecipientReceiptCredential`（`receipt_level: "principal_confirmed"`）** を署名・送信します。
   - チャット画面のメッセージにある **`🧾 証跡`** ボタンをクリックすると、ブラウザ内で L1・L2・L3 すべての署名を `gov-pqc-2027` ポリシーで検証でき、**「3層証跡バンドル JSON を保存」** からダウンロードできます。
6. **組織 A（CLI）での 3層受領証取得・オフライン再検証**:
   ```bash
   target/debug/send-client receipts ./org-a.json http://127.0.0.1:8782/api/delivery/v1 <ENVELOPE_ID> \
     --recipient-bucket <ORG_B_KEY_HASH> \
     --profile gov-pqc-2027 \
     --doc-sha256 <DOC_SHA256> \
     --require-all-layers \
     --out ./evidence-bundle.json

   # ブラウザから保存した JSON でもそのままオフライン検証可能
   target/debug/send-client receipt-verify ./evidence-bundle.json \
     --profile gov-pqc-2027 \
     --doc-sha256 <DOC_SHA256> \
     --require-all-layers
   ```

---

## 4. フェーズ 3：クラウド実環境への移行チェックリスト

ローカル 2組織 PoC の環境変数は、そのまま本番クラウドへ横展開できます：

### A. リレー・ストレージ切替

- **Cloudflare Workers + R2 構成**（相手組織向け Web UI 併設に最適）:
  - `DELIVERY_AGILITY_POLICY=gov-pqc-2027`
  - `RELAY_SIGNING_KEY_JWK`（シークレット管理：`ML-DSA-65` 秘密 JWK）
  - `ADMIN_AUTH_TOKEN`（シークレット管理）
  - R2 バケット `DELIVERY_BLOBS` をバインド
- **Rust Relay (`send-relay-bin`) + S3 互換ストレージ構成**（大容量 1〜5GB multipart / 自社クラウド保持向け）:
  - `DELIVERY_AGILITY_POLICY=gov-pqc-2027`
  - `RELAY_PUBLIC_URL=https://relay.org-a.example.jp/api/delivery/v1`
  - `S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`（または IAM / Workload Identity）
  - `RELAY_SIGNING_KEY_JWK`（KMS / Secret Manager 経由）

### B. 組織本人確認・宛先解決の有効化（`soraneSites` 連携対応）

1. 自組織ドメインの静的サイト（`soraneSites` 等の静的ディレクトリ）向けに `/.well-known/sorane-send.json`（COSE-Sign1 署名済み）と `/.well-known/webfinger`（RFC 7033 JRD）を出力し、公開配置します：
   ```bash
   target/debug/send-client well-known-init ./org-b.key.json \
     https://relay.org-b.example.jp/api/delivery/v1 \
     --domain org-b.example.jp \
     --acct intake@org-b.example.jp \
     --department intake:<DEPT_KEY_HASH>:総務受付 \
     --site-dir ./my-sorane-site/static
   ```
   相手組織からは `send-client resolve-org org-b.example.jp --department intake` で検証・解決でき、`send-client send-file ./org-a.key.json https://relay.org-a.example.jp/api/delivery/v1 org:org-b.example.jp#intake ./contract.pdf` のようにドメイン＋部署指定で送信できます。
2. 企業 IdP（Entra ID / Google Workspace / Keycloak）または gBizID と連携する場合は、`OIDC_*` / `TRUSTED_ISSUER_JWKS` を設定し、`corp:jp:<13桁法人番号>` または `oidc:` / `google:` 検証済みエイリアスを発行。

### C. 受入れ・運用ゲート（PoC 完了判定基準）

1. **ネットワーク疎通（企業プロキシ配下含む）**: 両組織のクライアント端末から `send-client doctor <RELAY_URL>` が `passed: true`。
2. **黒箱適合性試験**: 本番相当ステージングリレーに対し `node scripts/check-conformance-blackbox.mjs --relay <RELAY_URL>` が **10/10 PASS**（BB-01〜BB-10）。
3. **Live Crypto Posture 監査**:
   ```bash
   node scripts/check-live-crypto-audit.mjs \
     --relay https://relay.org-a.example.jp \
     --token "$ADMIN_AUTH_TOKEN" \
     --profile gov-pqc-2027 \
     --max-classical-ratio 0
   ```
   が `passed: true`（`classical_ratio === 0`）。
4. **3層受領証の第三者オフライン検証と PDF/A-2b 送達証明書（`soraneMark` / `sorane-typeset` 連携）**:
   - 代表ファイルについて、`send-client receipt-verify <bundle.json> --profile gov-pqc-2027 --relay-issuer <PINNED_RELAY_DID> --recipient-did <PINNED_RECIPIENT_DID> --doc-sha256 <SHA256> --require-all-layers` が終了コード `0` で成功し、改ざん時に確実に失敗すること。
   - 監査・稟議提出用に `soraneMark` 互換の Markdown 証明書、および `sorane-typeset`（`SORANE_TYPESET_BIN`）による PDF/A-2b を出力可能：
     ```bash
     # Node CLI 経由（Markdown + PDF/A-2b）
     npm run receipt:cert -- --bundle ./evidence-bundle.json --org "Org A" \
       --out-md ./receipt-certificate.md --out-pdf ./receipt-certificate.pdf --require-all-layers

     # Rust send-client 経由（単体バイナリ運用向け）
     target/debug/send-client receipt-report ./evidence-bundle.json --org "Org A" \
       --out-md ./receipt-certificate.md --out-pdf ./receipt-certificate.pdf --require-all-layers
     ```
   - Web UI の `🧾 証跡` モーダルからも `Markdown 証明書` ボタンで同じ形式の `.md` を直接保存でき、`👁 証明書プレビュー` からブラウザ内ローカル表示も可能です。
5. **公文書 XML / SVG / PDF / Markdown のゼロ知識ローカルプレビュー・CDR 無害化（`@sorane/xml` v0.13.0 / `@sorane/mark` v0.14.0 WASM 連携）**:
   - Web UI の受信メッセージに添付された公文書・セキュリティ・地理空間 XML / SVG / ZIP / PDF（e-Gov、e-Tax `.xtx`、eLTAX、JP PINT / Peppol UBL、法務局登記・地図、EDINET XBRL / iXBRL、PMDA 添付文書、CycloneDX / SPDX / JVN / SCAP、SAML / XACML、JATS / TEI / EPUB OPF、IFCXML、DCAT RDF/XML、ボーリング柱状図、LandXML、基盤地図情報 GML、PLATEAU CityGML、法令 XML、署名付き PDF 等）や `.md` / `.procedure.md` は、**`👁 プレビュー`** ボタンからメモリ内復号・`<iframe sandbox="">` 内でゼロ知識閲覧（統合ワンショット WASM パイプラインによる XXE / XSLT / XSW 静的セキュリティ監査・最大 16 MiB 対応の XMLDSig / XAdES-LTV / PAdES-LTV / e-Gov ZIP 内埋め込み PDF 含む電子署名・RFC 3161 タイムスタンプ検証・XSLT 様式・印刷用 HTML 保存・**CDR 無害化済みファイルのローカル保存**を含む）できます。
   - 公開ビルドへ WASM パックを同梱する場合は、SHA-256 検証付きステージャを実行してからサイトをビルドします：
     ```bash
     npm run wasm:fetch && npm run build:site
     ```
     （WASM 未配置時は簡易ローカルプレビューに安全にフォールバックします。）


