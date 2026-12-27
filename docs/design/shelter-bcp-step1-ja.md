# 自治体向け・災害 BCP 電子申請システム Step 1 設計書（避難所現場完結 PoC）

> **ステータス**: Step 1 Implemented（2026-12-26）
> **関連ドキュメント**: [名簿管理・QR 受付・VC 発行・AI 補助 設計書](roster-management-ja.md) / [フォームテンプレートの作り方](../procedure-template-ja.md) / [避難所ボックス 15 分デモキット](../../deploy/shelter-box/README.md)

---

## 1. 目的と位置づけ

`soraneSend` を「安全な電子申請システム」として段階的に発展させる第 1 段階（Step 1）として、**通信・電源途絶や即席混成スタッフ体制に直面する自治体の災害時・避難所運営（BCP）**を対象に、現場完結で実運用できる最小構成を定義・実装する。

平時の防災訓練や地域イベントと同一のテンプレート・UI 基盤を用いる **フェーズフリー運用** を前提とし、Step 2（罹災証明書の写真添付・閉域名寄せ・デジタル証明書交付）へそのまま接続できるデータモデル・鍵階層を維持する。

---

## 2. 解決した 5 つの現場ギャップ（WP1〜WP5）

| WP | 現場の課題 | Step 1 の実装解決策 | 主な実装箇所 |
| :--- | :--- | :--- | :--- |
| **WP1** | インターネット遮断下では住民の初見スマホからフォームが開けない（`send.sorane.dev` 固定依存） | `send-relay-bin` に `STATIC_SITE_DIR` 静的配信と `/api/delivery/v1/forms/{id}` を追加し、PWA と `spot.js` で同一オリジン LAN リレーを許可 | [`crates/send-relay-bin/src/router.rs`](../../crates/send-relay-bin/src/router.rs), [`crates/send-relay-bin/src/main.rs`](../../crates/send-relay-bin/src/main.rs), [`site/spot/spot.js`](../../site/spot/spot.js) |
| **WP2** | 単一端末・自己同期前提のため、受付レーン間同期・救護班鍵分離・端末全損時の本部復旧ができない | `buildShelterRecipientManifest`（`general` + `medical_officer` + `hq_escrow`）、暗号化オフラインバンドル（`.sroster.cose`）、マルチピア同期（`peerManifests`）を実装 | [`protocol/roster.ts`](../../protocol/roster.ts), [`protocol/spot-intake.ts`](../../protocol/spot-intake.ts), [`site/app/roster-ui.js`](../../site/app/roster-ui.js) |
| **WP3** | スマホ非所持者（高齢者等）に配布できる個人情報なしの受付票 QR と配給重複ガードがない | PII を一切含まない COSE 署名付き紙 QR 避難者証（`EVAC1:`）、サーマル／A4 印刷 CSS、世帯単位の重複受給ブロック（`checkSupplyRoundDuplicate`）を実装 | [`protocol/roster.ts`](../../protocol/roster.ts), [`site/app/roster-ui.js`](../../site/app/roster-ui.js), [`site/app/app.css`](../../site/app/app.css) |
| **WP4** | `.procedure.md` で救護班限定項目を含む避難所実務テンプレートが Web 受付発行できない | 実務テンプレート `shelter-evacuee-bcp.procedure.md` を追加し、対象ロール鍵が設定済みの場合は Web 受付発行を許可 | [`docs/templates/shelter-evacuee-bcp.procedure.md`](../templates/shelter-evacuee-bcp.procedure.md), [`site/app/roster-ui.js`](../../site/app/roster-ui.js) |
| **WP5** | 自治体防災担当者がそのまま試せる訓練手順・ワンコマンド起動構成がない | `deploy/shelter-box/start-shelter-box.sh`、15 分訓練台本、および暗号分離・エスクロー復旧・世帯重複・静的配信の自動テストを整備 | [`deploy/shelter-box/`](../../deploy/shelter-box/README.md), [`test/shelter-bcp-step1.test.mjs`](../../test/shelter-bcp-step1.test.mjs) |

---

## 3. 鍵階層・ロール非干渉・本部エスクローモデル

避難所運営では「一般受付スタッフ」「救護班（保健師・DMAT/DHEAT）」「災害対策本部（端末全損時の復旧主体）」の 3 者で閲覧権限を明確に分離しつつ、単一端末の故障によるデータ消失を防ぐ必要がある。

| 鍵ロール | 保持主体 | 復号可能範囲 | 備考 |
| :--- | :--- | :--- | :--- |
| `general` | 避難所受付スタッフ端末 | 一般名簿列・暗号化同期バンドル | 救護班限定列（`medical_notes`）は**復号不可** |
| `medical_officer` | 救護班・保健師端末（外部公開鍵登録可） | 一般名簿列（同期対象時）＋救護班限定列 | 受付端末に外部公開鍵のみ登録すれば、受付端末は**暗号化専用** |
| `hq_escrow` | 自治体災害対策本部（オフライン保管推奨） | 暗号化同期バンドル・S3 スナップショット・救護班限定列（`includeHqEscrow: true` 時） | 現場タブレット水没・紛失・職員交代時の最終復旧手段 |

- **HNDL 排他性**: `sealDeliveryEnvelope` により、PQC 鍵（`X-Wing` / `ML-KEM-1024`）が揃っている場合は古典鍵を混在させず PQC のみでマルチレシピエント CEK ラップを行う。
- **秘密鍵誤貼付ガード**: PWA の BCP 鍵設定画面では、公開鍵 JWK 入力欄に `d` / `seed` / `priv` / `k` を含む秘密鍵が貼り付けられた場合に即座に拒否する。

---

## 4. PII ゼロ紙 QR 避難者証（`EVAC1:`）仕様

スマホを持たない被災者・高齢者へ紙レシートやカードで手交するため、紛失・盗み見されても個人情報が一切露出しないコンパクトトークンを採用する。

- **形式**: `EVAC1:` + Base64url(無パディング) の `COSE_Sign1`
- **External AAD**: UTF-8 `"sorane.evacuee.pass.v1"`（他プロトコルとのドメイン分離）
- **ペイロード（JSON / UTF-8）**:
  ```json
  {
    "s": "sorane.evacuee.pass.v1",
    "r": "<roster_id>",
    "e": "<entry_id>",
    "i": 1766700000,
    "c": "A1B2C3"
  }
  ```
- **検証ルール（Fail-Closed）**:
  1. `allowedIssuerDids`（主催者 Anchor DID・自端末 DID・登録済み同期ピア DID）のいずれかのルート鍵で `COSE_Sign1` 署名および `kid == <did>#root` を検証する。
  2. `r === expectedRosterId` を検証する（別避難所・別名簿への転用を拒否）。
  3. 復号済みローカル名簿から `e`（`entry_id`）を解決し、`checkSupplyRoundDuplicate` で **本人および同一 `household_id` の既受領** を照合してから `entry.checkin` イベントを署名記録する。

---

## 5. 避難所ボックス（`send-relay-bin` 静的配信）のセキュリティ境界

`STATIC_SITE_DIR` を指定して `send-relay-bin` を起動した場合のフォールバック配信は、以下の防御を強制する：
1. `GET` / `HEAD` 以外の HTTP メソッドを `405 Method Not Allowed` で拒否。
2. `/api/*`・`/internal/*`・`/.well-known/*` への未定義パスは静的ファイルへフォールバックせず JSON `404`。
3. NULL バイト・バックスラッシュ・`..`・`.` 始まりの隠しファイル（`.env`, `.git` 等）を拒否し、`std::fs::canonicalize` 後に `STATIC_SITE_DIR` 配下であることを検証してシンボリックリンク脱出を防止。
4. 全静的応答に `X-Content-Type-Options: nosniff` と `Cache-Control: no-cache` を付与。

---

## 6. Step 2（罹災証明・閉域名寄せ）への接続点

Step 1 で整備した `buildShelterRecipientManifest`・`hq_escrow`・`shelter-evacuee-bcp.procedure.md`・`EVAC1:` 受付番号は、そのまま Step 2 の以下へ接続する：
- オンラインフォームの S3 マルチパート直結（被害状況写真の大容量・複数枚 E2EE 添付）
- `.procedure.md` v1.1 拡張（`repeatable_group` 世帯明細、`visible_when` 条件表示）
- エアギャップ／LGWAN 閉域網での `send-identity-match` 住基名寄せ → 罹災証明 VC 交付と再調査時の自動失効
