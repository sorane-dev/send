# soraneSend

[English](../README.md) · **日本語**

**soraneSend は、暗号アジリティー（crypto agility）とケイパビリティーベースの分散文書配信を検証する working prototype です。** 本番品質には達していません。公開デモ・クライアント・リレーの評価には合成データとテスト鍵を使ってください。

[Web アプリを開く](https://send.sorane.dev/app/) · [フル機能実験版（Lab）](https://send.sorane.dev/lab/) · [プロジェクトサイト・開発者ガイド（日本語）](https://send.sorane.dev/ja/) · [English site](https://send.sorane.dev) · [文書配信プロトコル設計](design/distributed-document-delivery-ja.md) · [DID 管理・Social Graph 設計](design/did-management-and-social-graph-ja.md)

---

## 既存の申請様式から受付を作る

soraneDocs で紙 Excel の入力項目を `.procedure.md` に起こし、原本と照合して申請案内と必須条件を編集します。シンプルな受付・被災者台帳の運用は [`/app/`](https://send.sorane.dev/app/) の作成画面から、多ロール鍵・本人確認などの詳細設定は実験版 [`/lab/`](https://send.sorane.dev/lab/#procedure-template) から読み込んで申請台帳に登録できます。

[申請テンプレートの作り方と書式](procedure-template-ja.md) · [入構申請の試用サンプル](templates/site-entry.procedure.md)

登録した台帳から申請者用の Spot 招待を作成し、送られた回答を台帳に回収できます。登録前のプレビューで署名付き招待が QR 1 枚に収まることを確認します。Web 受付では回答を自己申告として審査待ちにし、担当者が確認後に台帳の状態を更新します。申請案内は AI Hub から参照できます。`credential` は証明書を発行する手続きで指定します。本人確認が必須、または限定閲覧の入力項目を含むテンプレートは Web で登録・確認でき、Web 受付の招待には対応する本人確認や担当者の鍵が必要です。[罹災証明書のテンプレート例](templates/risai-shomei.procedure.md)

## アーキテクチャ概要

soraneSend は、自己検証可能な `did:jwk` と署名付き `EndpointManifest` を共通基盤として、**識別子**・**チャネル確立**・**暗号トランスポート**・**リレー配置**を疎結合な層に分離しています。

### 1. 暗号アジリティーと 3 段階データプレーン（Core）

- **COSE Sign-then-Encrypt 封筒**: すべてのペイロードを `COSE_Sign1` で署名し、`COSE_Encrypt` で暗号化します。宛先 DID・文書 ID・メタデータを External AAD にバインドし、取り違えを防ぎます。
- **耐量子優先の鍵選択と全層暗号アジリティー**: 宛先 Manifest に利用可能な `X-Wing`（ML-KEM-768 + X25519）または `ML-KEM-1024`（FIPS 203 / CNSA 2.0 Cat. 5）鍵がある場合は PQC 鍵のみに CEK をラップして HNDL 耐性を維持し（soraneSpot の `COSE_Encrypt0` 封筒や Write-Only アクセス証跡封緘を含む）、古典鍵のみの宛先には `P-256`（`ECDH-ES+HKDF-256`）へフォールバックします。既定の署名は `ES256` で、TypeScript・Rust 双方で `ML-DSA-65` / `ML-DSA-87`（FIPS 204 / RFC 9964、COSE・レシート・リレー・OID4VP JAR・SD-JWT キーバインディング・エージェント DID 対応）をパリティ実装するほか、`SLH-DSA`、ドラフト `FN-DSA`（オプトイン）、`EndpointManifest.crypto_capabilities` による AEAD/KDF/ハッシュ交渉、およびワンクリック PQC / CNSA 2.0 移行・準備監査（[`protocol/pqc-migration.ts`](../protocol/pqc-migration.ts)）を備えます（対応アルゴリズムは SDK により異なります）。
- **3 段階ペイロード配信（Push / Pull 両対応）**: 512 KiB 以下の COSE ワンショット、10 MiB 未満の単発 S3 Presigned PUT、10 MiB 以上（または利用者別 S3 指定時）のストリーミング Multipart + チャンク AEAD を自動切替します。受信者ホスト型（Push）と送信者ホスト型（Pull / `blob_url` + 検疫・二重ハッシュ照合）の両方を扱います。

### 2. 3 層 `did:jwk` モデルと一般化 Social Graph（2 プリミティブ × 3 軸）

新しい DID メソッドを増やさず、また公開窓口への無差別スパムを構造的に防ぐため、単一の `did:jwk` を公開範囲とライフサイクルで 3 層に分類し、あらゆるチャネル確立を **2 プリミティブ × 3 軸**に集約しています（[詳細設計](design/did-management-and-social-graph-ja.md)）。

| 層 | 役割 | 公開ディレクトリー | ライフサイクル |
| :--- | :--- | :--- | :--- |
| **1. Public / Anchor DID** | 受付入口・信頼アンカー（`corp:jp:*` / `web:*` / `github:*` / DNS TXT） | **公開** | 長期運用（`KeySuccessionCert`） |
| **2. Pairwise Relationship DID** | 継続的な 1 対 1 チャネル兼スパム対策ケイパビリティーバケット | **非公開** | 相手単位でローカル `revoked` |
| **3. Thread / Ephemeral DID** | 案件・手続き単位の時限チャネル（電子申請・マイナンバー収集・匿名相談） | **非公開** | 完了時に `archived` / 破棄 |

- **Pairwise ケイパビリティーによるスパム対策と `ContactVault`**: 非公開の 256-bit バケットを相手ごとに発行するため、名簿クロール型のスパムを防ぎ、漏えい時は当該チャネルだけを `revoked` にして影響範囲を局所化できます。端末間同期には Passkey WebAuthn PRF 暗号化 Vault を用い、**5 状態 Join-Semilattice**（`revoked > archived > active > pending_verification > invited`、失効が常に勝利）と直交する LWW ミュート、通知秘匿レベル（`standard` 共有 Push / `high` バケット分離）を備えます。
- **2 プリミティブ（`Invite` / `Knock`）× 3 軸**:
  1. **確立プリミティブ**: **`Invite`**（使用回数・期限付き `ChannelInvitation`。`max_uses > 1` の避難所・イベント QR 等は `channel.invite-upgrade` で応答者ごとの Pairwise DID へ昇格）または **`Knock`**（公開 Anchor の `submission_policy` を通過し、認証付きで専用チャネルへ昇格）。
  2. **信頼ブートストラップ（直交ガード）**: OOB / なし、Anchor 署名、第三者紹介（`EndorsementAttestation`・信頼格上げ禁止）、**代理委任証明**（Profile E `AgentDelegationCredential` に `channel:establish` と `allowed_target_anchors` を統合）、OID4VP / 属性 VC。
  3. **運用パラメータ**: `kind`（`relationship` | `thread`）、`key_scope`（`personal` | `org_duty` | `role_restricted`）、`privacy_tier`（`standard` | `high`）。

この単一モデルにより、個人チャット、避難所・イベント掲示 QR、住民からの電子申請、**組織起点のマイナンバー収集**（`Invite` + Anchor 署名 + OID4VP + `role_restricted: ["pii_officer"]`）、B2B 取引、匿名相談・内部通報、士業・家族・AI による代理申請（`role: "principal"` 鍵の必須バインドと非対称ルーティング）を統一的に扱います。

### 3. Core + Optional Profiles（A〜E）

リレー API（`/api/delivery/v1`）は **Core** のみから相互運用でき、必要なプロファイルを独立して追加できます。

| 層 | 機能 | 主なエンドポイント・要素 |
| :--- | :--- | :--- |
| **Core（必須）** | `did:jwk`、署名付き `EndpointManifest`、COSE 封筒、Inbox、Push/Pull S3 Presign & チャンク AEAD Multipart | `/challenge`, `/auth/session`, `/manifests/*`, `/submit`, `/inbox`, `/inbox/ack`, `/blobs/*` |
| **Social Graph** | 3 層 DID、`Invite` / `Knock` 確立、`ContactVault` 5 状態同期 Lattice、Pairwise スパム対策、ロール限定鍵 | `ChannelInvitation`, `channel.knock`, `channel.accept`, `channel.invite-upgrade`, `EndorsementAttestation` |
| **Profile A: Directory** | 公開・テナント限定 Blind エイリアス解決、OIDC/VC バインディング、TOFU Vault | `/aliases/bind`, `/aliases/resolve` |
| **Profile B: Realtime & Signaling** | 生バイナリ COSE WebSocket（DO Hibernation）、SSE フォールバック、Web Push / CloudEvents Webhook、WebRTC シグナリング | `/inbox/stream`, `/inbox/ephemeral`, `/notifications/subscriptions`, `webrtc.*` |
| **Profile C: eDelivery & Workflow** | 3 層送達証跡 VC（受付・引渡・受領）と審査ステータス遷移を伴う業務スレッド | `/receipts/:envelope_id`, `/threads*` |
| **Profile D: Identity Authz** | OID4VCI Wallet（mdoc の発行受領）と OID4VP（SD-JWT VC / ISO 18013-5 mdoc による Pull 認可・Push 窓口書込制限） | `oid4vci.*`, `oid4vp.*`, `submission_policy.require_oid4vp`, `x-delivery-oid4vp` |
| **Profile E: Agent Delegation & Audit** | スコープ縮小付き `AgentDelegationCredential`（`channel:establish` 統合）、`seq++` 即時失効、Passkey HITL `ApprovalAttestation`、改ざん検知監査チェーン v2 | `/auth/session`（委任セッション）, `agent.approval.*`, CLI / MCP / Skills |

### 4. クロススタック実装

| 実装 | パス | 範囲 |
| :--- | :--- | :--- |
| **TypeScript / リレー群** | [`protocol/`](../protocol), [`worker/`](../worker), [`deploy/container/`](../deploy/container) | リファレンス COSE / X-Wing / ML-DSA-65 / SLH-DSA / FN-DSA、PQC 移行監査、Social Graph、名簿・避難所運用・mdoc/SD-JWT VC 発行・宣言的手続きテンプレートコンパイラ（`procedure-template.ts`）、Profiles A〜E、法令対応・5 クラウド `ComplianceStore`、Node/SQLite・5 クラウド KVS・Cloudflare Worker/DO/R2 |
| **Rust ランタイム・CLI・FFI** | [`crates/`](../crates) | 単一バイナリ Axum/SQLite & 5 クラウドステートレス KVS リレー（TS/OpenAPI フルパリティ：サーバー側 S3 Multipart・`/storage/buckets` CRUD・SD-JWT OID4VP 検証・`/accounts/*`・法令対応/Write-Only ECIES 監査・CORS・フォールバック Blob SHA-256 検証・TEE 基盤）、`send-client` CLI（危険ファイル防御含む）、`send-crypto`（`social_graph` / `delegation` / `mdoc` / `x509`）、オフライン属性照合 [`send-identity-match`](../crates/send-identity-match/README.md)、UniFFI バインディング |
| **Go 相互運用 SDK・CLI** | [`interop/go/`](../interop/go) | Go 標準ライブラリ暗号のみ（`crypto/mlkem` 等）、Core、Multipart/S3、OID4VP、Social Graph、Profile E 代理委任 |
| **Android / Kotlin SDK・アプリ** | [`sdk/android/`](../sdk/android) | Kotlin/Coroutines SDK、Compose アプリ、NFC IC 書類/旅券読取、Passkey PRF Vault、OID4VP/DC API、Social Graph、Profile E HITL |
| **iOS / macOS Swift SDK・アプリ** | [`sdk/ios/SendKit/`](../sdk/ios/SendKit) | UniFFI XCFramework 経由の `SendKit` + SwiftUI `SendApp`、NFC 読取、OID4VP、Social Graph、Profile E HITL |
| **Web PWA** | [`site/app/`](../site/app/index.html), [`site/spot/`](../site/spot/index.html), [`site/lab/`](../site/lab/index.html) | 暗号化受付フォーム・被災者台帳に特化した `/app/`（3 画面・3 タブ、A4／サーマル印刷、安全な画像・PDF インラインプレビュー、差戻し・再提出紐づけ、バックアップ案内・3 ステップ引継ぎ）、回答者向け `/app/form/`・`/spot/`（3 ステップ案内・受付番号控え・オフライン `SPOT1:` QR）、全実験機能を保持した `/lab/`（同一 IndexedDB Vault `sorane-send-vault` を共有） |
| **AI エージェント CLI・MCP・Skills** | [`mcp/`](../mcp), [`skills/`](../skills) | ゼロ依存 MCP サーバー（`send_*` 13 種＋`roster_*` 6 種、OAuth 保護 HTTP 転送対応）、委任管理 CLI、7 種の運用 Skill |
| **Lean 4 形式検証スイート** | [`docs/formal/delivery/`](formal/delivery/README-ja.md) | 17 モジュール（`SocialGraph.lean` の 25 定理、`KvsStateless.lean`、`CryptoAgility.lean`、`Roster.lean`、`Compliance.lean`、`ProcedureTemplate.lean` を含む zero-`sorry` / zero-`axiom` 証明） |

---

## 検証済みの範囲

- Lean 4 により **17 モジュール**で主要プロトコル不変条件（アルゴリズム選択・HNDL 排他性・宛先バインド・ディレクトリー非干渉・BCP 生存性・並行インターリーブ＆分割フェーズ TOCTOU 解析・Dolev-Yao 攻撃者耐性・時刻付きスレッド Lattice・任意位置チャンク AEAD 順序検証・OID4VP 認可・Profile E 委任/MCP HTTP/A2A と監査チェーン・利用者別 S3・`SocialGraph.lean` の 25 定理・`KvsStateless.lean` の 5 クラウド KVS/Claim Check/TEE 結合・`CryptoAgility.lean` の CNSA 2.0/Fire Drill/Vault 再暗号化・`Roster.lean` の列隔離/CRDT/HITL・`Compliance.lean` の Legal Hold/Write-Only 封緘/通報束縛・`ProcedureTemplate.lean` のポリシー保存と審査分離）をモデル上で機械検証しています。
- 模擬 S3 では TypeScript・Go・Rust 間の 6 MiB マルチパート転送を照合し、各 SDK（TS / Rust / Go / Android / iOS）の単体テストおよび Social Graph テストを確認しています。
- ローカル OIDF の HAIP 1.0 試験で、OpenID4VCI の mdoc Wallet は Wallet 起点と発行者起点の各オファー形式で全23件が `PASSED`。OpenID4VP は同じ mdoc の提示と、mdoc・SD-JWT VC の Verifier を検証しました。画面確認を要する項目はスクリーンショット添付済みの `REVIEW` です。[試験結果と範囲](conformance/openid4vc.md)。
- 自動運用準備ドリル（`npm run ops:drill`）により、32 並列 PQC 配送・Inbox 回収・ACK、`KeySuccessionCert` ローテーション＋`seq` ロールバック拒否＋Profile E 即時失効、SQLite WAL 再起動復旧、定数メモリ・ストリーミングマルチパート転送（ファイルバック S3 シミュレーター・実 S3/R2 向け CLI オプション対応）を継続検証し、`npm run release:check` でクロススタック版数と必須成果物の整合を確認しています。
- 実ストレージでの 5 GB・10 GB 転送、実機での送受信、ステージング環境での継続負荷・障害復旧、独立したセキュリティーレビューは今後の検証対象です。手順とチェックリストは [本番準備・運用ランブック](operations/production-readiness-ja.md)（[CHANGELOG](../CHANGELOG.md)）および [英語 README の検証範囲・開発手順](../README.md#validation-status) を参照してください。

## プロジェクトメトリクス

実装コード・テストコードの規模推移と、Rust / TypeScript (Node.js) / Go のテストカバレッジを定点観測しています。計測範囲や更新手順の詳細は [計測スコープ](../metrics/README.md) および [直接依存インベントリー](../metrics/dependency-inventory.md) を参照してください。

![コード規模推移（実装コード・テストコード）](../metrics/code-size.svg)

![テストカバレッジ推移（Rust / TS・JS / Go）](../metrics/coverage.svg)

## 設計書・仕様一覧

- **[soraneSend 総合設計書・技術解説書（全機能網羅・soraneDocs 対応）](architecture/soranesend-comprehensive-guide-ja.md)** · [概要解説スライド（Marp / PPTX 互換）](architecture/soranesend-overview-slides-ja.marp.md) · [ドキュメント一覧（soraneDocs Live Base View）](soranesend-docs.base.md)
- [取扱説明書（利用者・現場運用者マニュアル）](manual/user-manual-ja.md) · [本番準備・運用ランブック](operations/production-readiness-ja.md) · [変更履歴（CHANGELOG）](../CHANGELOG.md)
- [文書配信プロトコル設計書](design/distributed-document-delivery-ja.md)
- [全層暗号アジリティーと予行演習（Fire Drill）](design/crypto-agility-and-fire-drill-ja.md)
- [DID 管理モデル・Pairwise Spam 対策・Social Graph 設計書](design/did-management-and-social-graph-ja.md)
- [DID 名前解決設計書](design/did-name-resolution-ja.md)
- [KVS バックエンド・Immutable コンテナ・Confidential Computing](design/kvs-stateless-containers-ja.md)
- [利用者別 S3 と大容量転送](design/custom-s3-storage-ja.md)
- [OID4VP / ISO 18013-5 mdoc & Digital Credentials API](design/oid4vp-mdoc-dc-api.md)
- [アプリ内ガイドと AI アシスタントの設計](design/ai-assistant-and-byoai-ja.md)
- [エージェント委任・CLI・MCP・Skills 設計書](design/agent-delegation-and-mcp-ja.md)
- [A2A 拡張（send-cose-a2a-v1）設計・運用](design/send-cose-a2a-v1-ja.md) · [MCP HTTP 転送（OAuth 保護）](design/mcp-http-ja.md)
- [モバイル SDK（iOS SendKit / Android SendApp）＆ UniFFI 設計書](design/mobile-sdk-and-ffi-ja.md)
- [名簿管理・QR 調製・VC 発行・AI 補助 設計書](design/roster-management-ja.md) · [宣言的手続きテンプレート例（罹災証明）](templates/risai-shomei.procedure.md)
- [法令対応・安全性設計（情報流通PF法・電気通信事業法・APPI・E2EE 危険ファイル対策）](design/legal-compliance-and-safety-ja.md) · [コンプライアンス運用ランブック](operations/compliance-runbook-ja.md)
- [標準適合性仕様・検証記録]: [OpenID4VC / HAIP](conformance/openid4vc-ja.md) · [EUDI プライバシー / ZKP](conformance/eudi-privacy-ja.md) · [OIDC 登録 / AuthZEN](conformance/oidc-registration-ja.md) · [Shared Signals (SSF 1.0)](conformance/shared-signals-ja.md)
- [Relay OpenAPI 3.1](schemas/delivery-relay-v1.openapi.json) · [Protocol JSON Schema](schemas/delivery-protocol-v2.schema.json)
- [Lean 4 形式検証スイート](formal/delivery/README-ja.md)
- [SBOM・CBOM・VEX・SLSA 来歴証明・PQC リリース署名](security/slsa-sbom-cbom-ja.md)
