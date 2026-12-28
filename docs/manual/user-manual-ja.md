---
type: user-manual
title: soraneSend 取扱説明書（利用者・現場運用者マニュアル）
status: active
topic: Manual
audience: ["user", "operator", "developer"]
updated_at: "2026-12-28"
tags:
  - soraneSend
  - manual
  - pwa
  - pqc
  - soraneSpot
  - mcp
---

# soraneSend 取扱説明書（利用者・現場運用者マニュアル）

> [!IMPORTANT] 評価プロトタイプに関する注意
> 本リポジトリはエンドツーエンド暗号化（E2EE）文書配信・現場受付・名簿管理プロトコルの評価プロトタイプです。公開評価リレーでは合成データおよびテスト鍵を使用してください。本番運用には独自リレーおよび法務体制の整備が必要です。

---

## 目次

1. [全体構成と対応クライアント](#1-全体構成と対応クライアント)
2. [Web アプリ（`/app/` と実験版 `/lab/`）の基本操作](#2-web-アプリapp-と実験版-labの基本操作)
3. [ポスト量子暗号（PQC）準備度監査とワンクリック移行（`/lab/`）](#3-ポスト量子暗号pqc準備度監査とワンクリック移行lab)
4. [現場受付（soraneSpot `/spot/`）と避難所・名簿運用](#4-現場受付soranespot-spotと避難所名簿運用)
5. [宣言的手続きテンプレート（罹災証明リファレンス）](#5-宣言的手続きテンプレート罹災証明リファレンス)
6. [モバイルアプリ（Android / iOS）](#6-モバイルアプリandroid--ios)
7. [AI エージェント連携（MCP サーバー・CLI・Profile E 委任）](#7-ai-エージェント連携mcp-サーバーcliprofile-e-委任)
8. [法務・コンプライアンス運用 CLI](#8-法務コンプライアンス運用-cli)
9. [テスト・E2E・トラブルシューティング](#9-テストe2eトラブルシューティング)

---

## 1. 全体構成と対応クライアント

soraneSend は、リレーサーバーが本文や添付ファイルを一切復号できない **エンドツーエンド暗号化（COSE + X-Wing ハイブリッド PQC KEM）** を基盤に、以下の利用形態を提供します。

| コンポーネント | パス / 入口 | 主な対象者 | 用途 |
| :--- | :--- | :--- | :--- |
| **Web アプリ（標準）** | `/app/`（[`site/app/`](../../site/app/)） | 受付担当・避難所運営・一般組織スタッフ | 3 画面・3 タブのシンプルな暗号化受付フォーム・被災者台帳（印刷 QR / 紙避難者証・安全な画像/PDF プレビュー・差戻し/再提出紐づけ・バックアップ引継ぎ） |
| **回答者向けフォーム** | `/app/form/`・`/spot/`（[`site/spot/`](../../site/spot/)） | 避難所・窓口の来訪者／申請者 | アカウント不要・3 ステップ案内・受付番号控えカード・オフライン `SPOT1:` QR 提出 |
| **Web 実験版（Lab）** | `/lab/`（[`site/lab/`](../../site/lab/)） | 評価者・高度な運用者・開発者 | チャット・証明書ウォレット・AI 補助（BYOAI）・Profile E HITL 承認・S3 バケット管理・PQC 移行・多ロール鍵名簿 UI（`/app/` と同じ暗号化 IndexedDB Vault を共有） |
| **Android / iOS アプリ** | [`sdk/android/`](../../sdk/android/)・[`sdk/ios/`](../../sdk/ios/) | モバイル利用者 | NFC マイナンバーカード／ePassport 読取・OpenID4VP 提示・チャット |
| **CLI / MCP サーバー** | `npm run send:cli` / `npm run send:mcp` | 開発者・自動化運用・AI エージェント | スコープ委任（Profile E）・HITL 承認・名簿トリアージ・PQC 移行 |
| **法務運用 CLI** | [`scripts/compliance-ops.mjs`](../../scripts/compliance-ops.mjs) | 法務・CSIRT・コンプライアンス担当者 | Write-Only ECIES 監査ログ復号・チェーン検証・透明性レポート出力 |

---

## 2. Web アプリ（`/app/` と実験版 `/lab/`）の基本操作

### 2.1 標準版 `/app/` の初回起動と受付運用（3 画面・3 タブ）
1. ブラウザで `/app/` を開き、表示名を入力して **「この端末ではじめる」** を押すと、端末内で署名鍵・暗号化鍵が生成されます（既定はパスキー保護、非対応環境や共有端末では「保護方法・接続先の設定」から 12 文字以上のパスフレーズを指定可能）。
2. ホーム画面で 3 つのテンプレート（**避難所・被災者台帳** / **申請・書類提出フォーム** / **かんたん受付・アンケート**）または `.procedure.md` ファイル読み込みから受付を作成します。
3. 作成した受付は次の 3 タブで管理します。
   * **1. 配布・受付**: 回答用 URL・掲示用 QR コードのコピー／**A4 ポスター印刷**、オフライン `SPOT1:` / `EVAC1:` QR 読取（カメラ連続スキャン・**QR 画像からの `EVAC1:` 読取**・高コントラストの結果バナー・**読取音/バイブ通知**・配給回プリセット切替＆受給進捗表示）、避難所向けの代理登録（**A4 / サーマル 80mm / 58mm 対応の個人情報なし簡易避難者証**）。
   * **2. 回答一覧**: ステータス更新、**配給プリセットチップ・進捗バッジ（`受給済: X / Y 名`）・紙パススキャンへのショートカット**、重複候補の統合、**A4 一覧印刷**、**スマホ幅でのカード表示**、CSV / 定時報告 JSON 出力、**安全な画像（PNG/JPEG/GIF/WebP）・PDF インラインプレビュー**（SHA-256・マジックバイト検証済み）、**差戻し・再提出リンク（`~rev_...`）発行と再提出の相互ジャンプ／差し替え受理**。オンライン公開中の受付は画面表示・復帰時に控えめな自動同期（30 秒間隔・ヘッダーに `最終確認: HH:MM` 表示）を行います。
   * **3. 管理・設定**: 回答リンクの再発行、バックアップ状態の確認と引き継ぎ画面、テンプレート書き出し、受付削除。
4. 同じブラウザではパスキーまたはパスフレーズでロックを解除します。別の端末・交代スタッフへ移る場合は **「バックアップファイルから復元」** を使います。

### 2.2 鍵保護・バックアップ案内・スタッフ交代（3 ステップ引き継ぎ）

パスキーはこのブラウザにある暗号化データのロック解除に使います。パスキーを同期しても受付台帳や鍵の暗号化データは移りません。`/app/` と `/lab/` はブラウザ内の同一 IndexedDB Vault（`sorane-send-vault`）を共有しており、どちらからでも同じデータを継続利用できます。

Web版はアカウントと受付台帳を暗号化してブラウザの IndexedDB に保存します。旧版のデータは初回のロック解除時に移行し、保存に成功してから旧データを削除します。移行に失敗した場合は、このサイトのデータを消さずに端末の空き容量やブラウザの設定を確認し、もう一度ロックを解除してください。

`/app/` では、未保存のデータや前回保存以降の更新があるときだけ上部に控えめなバックアップ案内バナー（閉じて「あとで」可）が表示されます。交代や端末移行は次の 3 ステップで行えます。

1. **この端末で保存**: 設定の「バックアップと別端末への引継ぎ」でパスフレーズを入力し、**「バックアップを保存」** を押して日時付きファイル（`sorane-send-backup-YYYYMMDD-HHMM-*.json`）を退避します。ファイルには鍵、連絡先、トーク、保留中の承認、受付台帳、回収した回答とインライン添付書類、審査履歴、登録テンプレートが入ります。
2. **交代端末で開く**: 新しいブラウザで `/app/` を開き、**「バックアップファイルから復元」** でファイルとパスフレーズを入力します（既存データがある場合は上書き前に保存してください）。パスフレーズはファイルとは別経路で共有します。
3. **そのまま運用継続**: 回答件数・審査状態・バックアップ状態（最新の状態）を確認し、同じ受付 URL・QR・台帳から運用を続けます。

複数のタブで更新が競合したときは、未保存の入力を控えてから古いタブを再読み込みしてください。受信箱の確認では、本人が発行したフォームの回答が対応する受付に保存されます。リレーへの受領確認は保存後に送られます。審査は担当者が別途行います。

空き容量が不足すると、受付一覧と回答画面に未保存の件数が表示されます。すでに保存した回答はそのまま残ります。リレーの保管期限内に、このサイトのデータを残したまま端末の空き容量を増やし、回答一覧の **「更新」** を押してください。回収後は回答件数と添付書類を確認し、バックアップを取り直してください。

### 2.3 チャット・ファイル送受信・安全性検証（実験版 `/lab/`）
* **連絡先追加**: 相手の共有リンクまたは `send:` URI を入力して登録します（初回信頼 TOFU + 検証済み VC / IdP バッジ表示）。
* **添付ファイル送信**: `Attach` からファイルを選択して送信します。利用者別 S3 バケット（設定画面の「S3 storage」）を登録している場合は、10 MB 超のファイルでもマルチパート暗号化アップロードが利用できます。
* **添付ファイル安全性チェック**: 受信時には [`protocol/file-safety.ts`](../../protocol/file-safety.ts) により、実行可能拡張子・二重拡張子・MIME 不一致・危険な SVG/HTML 等が自動検査され、警告が表示されます。

### 2.4 ウォレット・選択的開示と mdoc の署名検証（試験用・実験版 `/lab/`）

「証明書」タブに保存したカードから必要な項目を選んで送ると、相手には**自己申告**と表示されます。トークの暗号化と証明書の発行者署名の検証は別の処理です。Web 版の提示リクエストでは個人番号を扱いません。

試験用の mdoc で発行者と端末の署名を確認する場合は、次の手順で操作します。

1. 担当者がトークで 📋 を開き、必要な項目を選びます。信頼する発行元から別途取得した IACA ルート証明書（DER）を指定して送信します。証明書を指定しない場合は署名なしの要求が送られ、応答は未検証です。
2. 相手は同じサイトの Web 版で依頼者と要求項目を確認し、対応する OS ウォレットで提示を承認します。署名付き要求には端末内の自己申告カードで代用する操作はありません。
3. 担当者は送信から10分以内に元のブラウザで受信します。指定した相手からの最初の対応する応答で検証用の鍵を使い切ります。再読み込みは可能です。端末移行用のバックアップには一時鍵が入らないため、移行後は依頼し直してください。
4. 「mdoc の発行者署名と端末署名を検証済み」と表示された場合は、発行元のフィンガープリントと提示内容を確認します。失効状態の照会は行いません。トークでの検証結果は受付台帳の本人確認状態を変更しません。

この試験は P-256 のアカウント、単一の mdoc、文字列・数値・真偽値の項目を対象としています。ブラウザ試験では合成証明書を使い、OS ウォレットの応答を模擬しています。

### 2.5 内蔵 AI アシスタント（BYOAI）と Profile E 承認（実験版 `/lab/`）
* **✨ AI** モードでは、端末内オフライン推論または任意のプロバイダー（BYOAI）を明示同意のもとで利用できます。
* 画面右上の **🤖（Agents）** から、AI エージェントへの限定委任（`AgentDelegationCredential`）の発行・失効、および人間承認キュー（`ApprovalAttestation`）への署名が行えます。

### 2.6 プライバシー管理（APPI / GDPR）と不適切コンテンツ報告（実験版 `/lab/`）
* 設定画面の **「Privacy & relay data (APPI / GDPR)」** から、リレー上の Manifest・通知購読・未読エンベロープの **エクスポート** または **即時削除** を実行できます。
* メッセージや不審な送信者に対しては、E2EE 証拠バンドルを添えた不適切報告を送信できます（詳細は [`docs/operations/compliance-runbook-ja.md`](../operations/compliance-runbook-ja.md) を参照）。

### 2.7 オフライン動作（Service Worker）
* `/app/`・`/spot/`・`/lab/` は初回アクセス時に各 Service Worker（[`site/app/sw.js`](../../site/app/sw.js) / [`site/spot/sw.js`](../../site/spot/sw.js) / [`site/lab/sw.js`](../../site/lab/sw.js)）が必要なスクリプト・暗号モジュール・QR ライブラリをすべてプリキャッシュします。
* 通信遮断下でもアプリ起動・ローカル名簿閲覧・QR 受付が継続でき、通信復旧後にリレー／S3 へ再送できます。

---

## 3. ポスト量子暗号（PQC）準備度監査とワンクリック移行（`/lab/`）

既存アカウント（古典 `ES256` ルート鍵等）を **ML-DSA-65 + X-Wing（標準 PQC、`require_pqc_encryption: true`）** または **ML-DSA-87 + ML-KEM-1024（CNSA 2.0 厳格プロファイル / NIST Category 5）** へ安全に移行できます。

### 3.1 Web 実験版（`/lab/`）からの手順
1. **⚙（Settings）** を開き、**「Post-Quantum Cryptography (PQC) readiness」** セクションを確認します。
2. 現在の Manifest に対する **Grade（A〜F）・スコア（0〜100）・CNSA 2.0 準拠判定・検出リスク** が自動表示されます。
3. 移行先の署名アルゴリズム（既定：`ML-DSA-65`、CNSA 2.0 厳格：`ML-DSA-87`、他に `SLH-DSA-SHA2-128f` / `SLH-DSA-SHAKE-128f`。なお `FN-DSA-512` は FIPS 206 ドラフトのため既定 `denied`・オプトイン専用）を選択し、必要に応じて古典 P-256 フォールバック維持チェックを設定します。
4. **「Migrate identity to PQC」** をクリックすると、双方向署名の `KeySuccessionCert` と新 Manifest が生成され、リレーの `POST /manifests/{old_key_hash}/succeed` へ自動送信されます（オフライン時はローカル更新後に再公開可能）。

### 3.2 CLI からの手順
```bash
# 現在の準備度を監査（JSON 出力）
npm run send:cli -- pqc audit --principal alice

# 標準 PQC（ML-DSA-65 + X-Wing）へワンクリック移行（--publish でリレー継承 API へ送信）
npm run send:cli -- pqc migrate --principal alice --alg ML-DSA-65 --publish

# CNSA 2.0 厳格プロファイル（ML-DSA-87 + ML-KEM-1024）へ移行
npm run send:cli -- pqc migrate --principal alice --profile cnsa-2.0 --publish
```

> [!TIP] リレー側のランタイム暗号ポリシー強制
> リレー環境変数 `DELIVERY_AGILITY_POLICY` に `cnsa-2.0`（またはカスタム JSON ポリシー）を設定すると、Manifest 検証・Webhook HMAC・アルゴリズム利用テレメトリまで一貫してランタイム強制できます。

---

## 4. 現場受付（soraneSpot `/spot/`）と避難所・名簿運用

### 4.1 名簿の作成と QR 受付フォームの公開
1. Web PWA の **📋 名簿** タブを開き、テンプレート（`避難者名簿` / `参加者名簿` / `従業員名簿`）を選択して名簿を作成します。
2. **QR 受付フォーム** を生成すると、`soraneSpot v2` 形式の URL / QR コードが表示されます。来訪者は `/spot/` でカメラ読取またはリンク経由で回答し、暗号化 QR またはリレー経由で提出できます。

### 4.2 避難所・災害現場向けオペレーション
* **カメラ QR 連続スキャン**: 受付担当者の端末カメラで来訪者の応答 QR（`SPOT1:`）や紙 QR 避難者証（`EVAC1:`）を連続読み取りし、オフラインのまま取り込み・配給打刻ができます（`/app/` では結果バナー・読取音/バイブ通知・QR 画像からの `EVAC1:` 読取に対応）。
* **世帯登録・代理受付（`proxy_by`）**: 端末を持たない高齢者・乳幼児等を、家族や職員が代理登録できます。
* **DV 支援措置・安全同意**: 要配慮者（DV 被害者等）の所在非公開・閲覧制限カラムをロール別暗号化（`restricted_envelopes`）で隔離します。
* **物資配給・チェックイン打刻**: 発行済み証明書や紙 QR 避難者証へのチェックイン打刻で個人・同一世帯の二重受給を防止します（`/app/` では配給プリセットチップ・受給進捗カウンター・A4 一覧印刷に対応）。
* **本部向け集計レポート（PII レス）**: 個人情報を一切含まない人数・要配慮者数・物資状況の集計を本部へ送信・一斉連絡（ブロードキャスト）できます。
* **VC 発行と自動失効**: 名簿行から **ISO mDOC（`mso_mdoc`）** または **SD-JWT VC（`dc+sd-jwt`）** を発行し、退所・離職等のステータス変更時に自動失効対象を検出します。
* **S3 同期**: カスタム S3 バケットへ暗号化名簿イベントログを同期できます。

### 4.3 オフライン本人照合（`send-identity-match`）
異体字（旧字体・新字体）・和暦/西暦・かな表記ゆれ・住所表記ゆれを吸収したオフライン名寄せを Rust クレート [`crates/send-identity-match/`](../../crates/send-identity-match/) で提供しており、MCP ツール（`roster_triage_entries` / `roster_reconcile_subject`）から利用できます。

---

## 5. 宣言的手続きテンプレート・3 領域電子申請・文選明朝プレビュー

行政手続き・企業人事・B2B 高機密申請の項目定義・役割分離暗号化・条件分岐（`visible_when`）・繰り返し入力（`repeatable_group`）・大容量 E2EE 添付（`storage_mode: blob`）・VC 発行ルールを Markdown + YAML フロントマターで宣言的に記述できます。

### 5.1 実務テンプレート一覧（全 3 領域・4 本）
| 領域 | テンプレート | 主な外部担当ロール | 設計書 |
| :--- | :--- | :--- | :--- |
| **Domain 1: 自治体・災害 BCP（避難所）** | [`shelter-evacuee-bcp.procedure.md`](../templates/shelter-evacuee-bcp.procedure.md) | `medical_officer` | [`shelter-bcp-step1-ja.md`](../design/shelter-bcp-step1-ja.md) |
| **Domain 1: 自治体・災害 BCP（罹災証明）** | [`risai-shomei-field.procedure.md`](../templates/risai-shomei-field.procedure.md) | `damage_inspector` | [`risai-shomei-step2-ja.md`](../design/risai-shomei-step2-ja.md) |
| **Domain 2: 企業人事・マイナンバー収集** | [`hr-mynumber-onboarding.procedure.md`](../templates/hr-mynumber-onboarding.procedure.md) | `my_number_officer`, `payroll_officer` | [`enterprise-hr-mynumber-ja.md`](../design/enterprise-hr-mynumber-ja.md) |
| **Domain 3: B2B 高機密・取引先審査** | [`b2b-vendor-screening.procedure.md`](../templates/b2b-vendor-screening.procedure.md) | `compliance_officer`, `finance_officer` | [`b2b-vendor-screening-ja.md`](../design/b2b-vendor-screening-ja.md) |

* 統合アーキテクチャ設計書: [`docs/design/electronic-application-suite-ja.md`](../design/electronic-application-suite-ja.md)
* 既存サンプル（[`risai-shomei.procedure.md`](../templates/risai-shomei.procedure.md) / [`employee-onboarding.procedure.md`](../templates/employee-onboarding.procedure.md) / [`site-entry.procedure.md`](../templates/site-entry.procedure.md)）も後方互換のまま維持しています。

### 5.2 Web アプリでのマルチロール鍵・本人確認（IACA ルート証明書）設定
1. 名簿・受付画面でテンプレートを選択後、**「詳細設定 → 役割分離・BCP 鍵設定」** を開きます。
2. 必要に応じて本部エスクロー公開鍵（`hq_escrow`）および外部救護班公開鍵（`medical_officer`）を入力します。
3. 人事・B2B テンプレート等の追加ロールは **外部担当ロール公開鍵マップ JSON** 欄へ `{ "compliance_officer": { ... }, "finance_officer": { ... } }` の形式で公開鍵 JWK のみを入力し保存します（秘密鍵や予約ロール `general` / `hq_escrow`、同一鍵の使い回しは自動拒否されます）。
4. 本人確認必須テンプレート（罹災証明書・入社手続き/マイナンバー収集）では、同パネルの **「本人確認用 IACA ルート証明書（DER / PEM）」** に検証元の IACA ルート証明書を登録します（P-256 署名アカウント必須）。
5. 必須ロール鍵や IACA ルート証明書が不足したまま招待発行を押すと、不足している項目名が明示されてブロックされます。
6. 申請者側の Web Spot 画面（`/spot/` または `/app/form/`）では **「マイナンバーカード / OS ウォレットで本人確認」**（W3C Digital Credentials API / `openid4vp-v1-signed`）から提示でき、`from_id_claim` 項目は空欄でもカード情報から自動転記（手入力した場合は照合・異体字は fail-closed の要人手確認）されます。
7. 受領時に署名・X.509 `x5chain`・リプレイ検知・`require_identity_match` を自動検証し、完全一致・自動転記項目には **`🪪 VC確認済`** バッジが付与されます。

### 5.3 差戻しと再提出
Web 版では、回答一覧から理由を記録して差し戻し、再提出を原回答と照合して受理できます。[差戻しと再提出の手順](../procedure-template-ja.md#差戻しと再提出)を参照してください。

### 5.4 文選明朝（Bunsen Mincho）による IVS / 行政事務標準文字プレビュー
添付文書（公文書 XML / PDF / Markdown / 受領証プレビュー）モーダルは [`protocol/bunsen-font.ts`](../../protocol/bunsen-font.ts) を統合しており、氏名・住所に含まれる IVS / 異体字 / 外字（`葛󠄂`・`辻󠄃`・`𠮷`・`髙`・`﨑` 等）を自動検出します。

1. IVS / 外字を検出すると **「IVS/外字 N 件（文選明朝推奨）」** バッジが表示されます。
2. **「文選明朝モード」** ボタンで文書全体に統一明朝体スタック（`Bunsen Mincho` / `文選明朝` / `IPAmjMincho`）を適用します。
3. **「フォント読込 (.woff2/.ttf)」** から手元の文選明朝フォントファイルを読み込むと、完全オフライン環境（LGWAN 等）でも `script-src 'none'` / `connect-src 'none'` を維持したままサンドボックス内に埋め込み表示できます。印刷用 HTML 保存にも選択中のフォント設定が引き継がれます。

---

## 6. モバイルアプリ（Android / iOS）

* **Android（SendApp / SendCore / SendAndroid）**: [`sdk/android/README.md`](../../sdk/android/README.md) を参照してください。UniFFI 経由で Rust 暗号コア（`send-crypto-ffi`）および ICAO 9303 ePassport / NFC 読取を統合しています。
* **iOS（SendApp / SendKit）**: [`sdk/ios/`](../../sdk/ios/) に Swift Package（`SendKit` / `SendApp`）および XCFramework ビルドスクリプトを収録しています。

---

## 7. AI エージェント連携（MCP サーバー・CLI・Profile E 委任）

AI エージェントには常に **最小権限の委任クレデンシャル（Profile E）** を付与し、重要操作（送信・名簿確定・VC 一括発行）は人間の **HITL 承認（`ApprovalAttestation`）** を必須とします。

```bash
# 1. プリンシパルとエージェントプロファイルの初期化
npm run send:cli -- principal init --name org-admin --relay https://send.sorane.dev/api/delivery/v1
npm run send:cli -- agent init --profile triage-bot --relay https://send.sorane.dev/api/delivery/v1

# 2. スコープ限定委任の発行（例：名簿集計・トリアージ・下書きのみ許可）
npm run send:cli -- delegate grant \
  --principal org-admin \
  --agent-profile triage-bot \
  --label "Shelter Triage Bot" \
  --scopes roster:read_summary,roster:read_general,roster:draft \
  --ttl-hours 24 --publish

# 3. MCP サーバー起動（stdio）
npm run send:cli -- mcp serve --profile triage-bot
```

* 名簿向け MCP ツール（`roster_draft_form` / `roster_summarize` / `roster_triage_entries` / `roster_reconcile_subject` / `roster_draft_vc_batch`（`mso_mdoc` / `dc+sd-jwt` 両対応） / `roster_commit_draft`）は制限カラムを復号せず、申請者入力を常に `untrusted_external_input` として隔離します。
* 全 3 領域統合ツール（`roster:read_summary` スコープ・完全 PII レス）:
  * `roster_eapp_catalog`: 3 領域 4 本の実務テンプレートカタログを返却
  * `roster_check_lifecycle`: 保存済み名簿の法定保存期間満了判定（`enterprise_hr`）または年次再審査期限判定（`b2b_procurement`）を実行
* 監査ログの改ざん検証: `npm run send:cli -- audit verify --profile triage-bot`

---

## 8. 法務・コンプライアンス・電子申請オフライン運用 CLI

開示請求・権利侵害申告（DMCA / DSA / 情報流通プラットフォーム対処法）・CSAM/NCMEC 通報およびアクセス監査ログのオフライン運用には、[`scripts/compliance-ops.mjs`](../../scripts/compliance-ops.mjs) を使用します。リレー側公開鍵（`DELIVERY_AUDIT_PUBLIC_KEY_JWK`）は `P-256` ECIES に加え **PQC 公開鍵（`X-Wing` / `ML-KEM-1024`）による Write-Only 封緘** に対応し、管理者監査チェーンは `sha-256` / `sha-384` / `sha-512` / `sha3-256` のエポック遷移を検証できます。詳細な手順は [`docs/operations/compliance-runbook-ja.md`](../operations/compliance-runbook-ja.md) に従ってください。

```bash
# 監査用鍵ペア生成（オフライン端末で実行）
node scripts/compliance-ops.mjs keygen --out-dir ./audit-keys

# Write-Only 暗号化アクセス監査ログの復号（p256v1: / xwing1: / mlkem1024v1: 対応）
node scripts/compliance-ops.mjs decrypt-audit --private-key ./audit-keys/audit-priv.jwk.json --input ./audit-log.ndjson

# ハッシュチェーン整合性検証（エポック遷移対応）
node scripts/compliance-ops.mjs verify-chain --input ./audit-log.ndjson

# 透明性レポート集計
node scripts/compliance-ops.mjs transparency-report --input ./compliance-export.json
```

### 電子申請スイート（Domain 1–3 / Phase 4）オフライン CLI
| スクリプト | 用途 |
| :--- | :--- |
| [`scripts/risai-reconcile.mjs`](../../scripts/risai-reconcile.mjs) | エアギャップ LGWAN 住基台帳 CSV 照合・突合ワークシート出力 |
| [`scripts/municipal-audit-export.mjs`](../../scripts/municipal-audit-export.mjs) | 自治体 PII レス監査チェーン生成・独立検証 |
| [`scripts/hr-mynumber-ops.mjs`](../../scripts/hr-mynumber-ops.mjs) | 権限確認済み給与/税務 CSV 出力・法定保存期間判定・暗号化シュレッディング廃棄証明 |
| [`scripts/b2b-vendor-ops.mjs`](../../scripts/b2b-vendor-ops.mjs) | 反社/制裁ウォッチリスト照合・2 名承認検証・年次再審査・ERP マスタ CSV 出力 |
| [`scripts/eapp-verify.mjs`](../../scripts/eapp-verify.mjs) | 全テンプレート一括検査（`--mode catalog`）・3 領域統合監査検証（`--mode verify-audit`）・Manifest 鍵分離検証（`--mode check-manifest`） |

---

## 9. テスト・E2E・soraneDocs 変換・トラブルシューティング

### ローカル検証コマンド
```bash
# ビルド & ユニット/結合テスト
npm test

# 静的サイト & PWA ビルド
npm run build:site

# 実ブラウザ E2E テスト（Headless Chrome / CDP：/lab/・/app/・SPOT1 QR 往復・E2EE 画像/PDF プレビュー＆差戻し・Passkey/バックアップ引継ぎ 全 5 シナリオ）
npm run test:e2e

# Passkey PRF 保護・キャンセル再試行・パスフレーズ解除（Playwright：/lab/・/app/ 両対応）
node --test test/browser/local-passkey.mjs

# 手続き受付・B2B マルチロール鍵・文選明朝プレビュー実ブラウザ E2E（Playwright）
npm run test:procedure-browser

# Rust ワークスペース検証（フォーマット・Lint・テスト）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Go 相互運用 SDK テスト
(cd interop/go && go test -v -race ./...)

# SBOM / CBOM 整合性・ソース網羅性・弱暗号チェック
npm run bom:check
```

### soraneDocs での文書出力・PQC 移行ワークブック生成
```bash
# 本マニュアル・総合設計書を配布用 DOCX / PDF/A-2b へ書き出し
soraneDocs --export pdf     --out-dir ./out docs/manual/user-manual-ja.md
soraneDocs --export docx    --out-dir ./out docs/architecture/soranesend-comprehensive-guide-ja.md
soraneDocs --export pdfa-2b --out-dir ./out docs/architecture/soranesend-comprehensive-guide-ja.md

# 概要解説スライドを PowerPoint (.pptx) へ書き出し
soraneDocs --export pptx --out-dir ./out docs/architecture/soranesend-overview-slides-ja.marp.md

# CycloneDX 1.6 CBOM から PQC 移行リスク評価ワークブック（XLSX）を生成
soraneDocs --export cbom-migration --out-file ./out/soranesend-pqc-migration.xlsx docs/security/cbom.cdx.json
```

### よくあるトラブル
* **オフライン時に PWA が古いキャッシュのまま更新されない**: ブラウザの DevTools → Application → Service Workers から更新（またはキャッシュ削除）を行ってください。`site/app/sw.js` のキャッシュバージョン更新で自動切替されます。
* **Passkey 復元ができない**: 同一の RP ID（ドメイン）かつ WebAuthn PRF 対応ブラウザ／認証器であることを確認してください。非対応端末では暗号化バックアップファイルを使用してください。
* **MCP で `hitl_approval_required` が返る**: 仕様どおりの保護動作です。返却された `draft_sha256` を人間側（PWA の 🤖 承認キューまたは `send:cli approve`）で署名し、`approval_attestation` を渡して再実行してください。
