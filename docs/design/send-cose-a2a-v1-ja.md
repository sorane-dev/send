# A2A v1.0 上での Send COSE 封筒トランスポート仕様

> English source: [`docs/design/send-cose-a2a-v1.md`](send-cose-a2a-v1.md)

## 1. 拡張 URI と Agent Card

- **拡張 URI**: `https://send.sorane.dev/developers/spec/send-cose-a2a-v1.md`

Agent Card には必須拡張 URI、Send の `EndpointManifest` URL、ペイロードスキーマ URL、および X-Wing KEM を宣言する。
クライアントは暗号化を行う前に、受信者 DID を既存の組織信頼バインディングと照合し、署名済み `EndpointManifest` を検証する。
運用者は受付を有効化する前に、ピアごとの Bearer 認証情報を交換し、各ピアの署名済み Manifest をピン留めする。

## 2. メッセージフレームと暗号要件

- クライアントは以下の HTTP ヘッダーを送信する：
  - `A2A-Version: 1.0`
  - `A2A-Extensions: https://send.sorane.dev/developers/spec/send-cose-a2a-v1.md`
  - `Authorization: Bearer <peer-credential>`
- `SendMessage` には **`application/cose` パートを厳密に 1 つだけ** 含め、その `raw` フィールドに Send の `COSE_Encrypt` バイト列を標準 Base64 エンコードして格納する。
- `messageId` は署名済みペイロード内の `message_id` および封筒の認証済み `doc_id` と一致していなければならない。
- 内側のコンテントタイプは `application/json` とする。
- すべての受信者鍵ラップには X-Wing（または CNSA 2.0 構成時は ML-KEM-1024）を使用し、Send 既存のバージョニング済み COSE 封筒プロファイルをそのまま適用する。

## 3. タスクライフサイクル・領収書・べき等性

- 合成雇用受付（synthetic employment intake）アダプターは A2A タスクを返却する：
  1. 日付欠落のある初回リクエストは `TASK_STATE_INPUT_REQUIRED` を返す。
  2. クライアントは `status.message.parts` 内の訂正指示を検証・復号し、サーバーのタスク ID と署名済み訂正メッセージ ID を `in_reply_to` に指定した `employment.resubmission` を送信する。
  3. 完了したタスクには暗号化済みの受理通知が含まれる。
- タスクの `metadata.recipientReceipt` は受付エージェントによる検証を証明し、その `envelopeId` は提出された暗号文を厳密に特定する。業務上の受理証跡は署名・暗号化された `employment.accepted` メッセージである。
- `GetTask` は認証済みピア向けに最新ステータスを返す。同一の `messageId` と同一封筒の再送では（再起動後を含め）記録済みレスポンスを返し、**同一 `messageId` で異なる封筒を再利用した場合は拒否する**。
- アダプターは有界 JSON リクエスト、構成済みピアリスト、単一訂正ラウンド、および SQLite ジャーナルを備えた評価用サービスであり、`ListTasks` と `CancelTask` にも対応する。外部承認ワークフローには Send Profile E を引き続き併用できる。
- ループバック外での運用にはリバースプロキシでの HTTPS 終端が必須である。トランスポート層の PQC 保護については、クライアント〜プロキシ間の実際の接続で `X25519MLKEM768`（RFC 10024）がネゴシエートされていることを検証する（ハイブリッド TLS と Send の E2EE は独立した検証経路を持つ）。

## 4. ローカル運用セットアップ手順

1. リポジトリ指定の Node.js 26 環境で `npm ci` と `npm run build` を実行する。
2. Send CLI で受付側・ピア側の合成アイデンティティを生成する：
   ```sh
   npm run send:cli -- principal init --name intake --require-pqc --signing-alg ML-DSA-65
   ```
   （別名でピア側も同様に生成する。）
3. 運用者のみ読み取り可能なサービス構成ファイルを作成し、以下を設定する：
   - `manifest`: 受付プロファイルの署名済み Manifest
   - `signingKey`: 受付プロファイルの署名用秘密鍵 JWK
   - `encryptionKeys`: 受信者復号用秘密鍵 JWK 配列
   - `peers`: 各ピアの署名済み公開 `manifest` と CSPRNG で生成した独立の `bearer` 認証情報（秘密鍵は含めない）
4. アダプターを起動する：
   ```sh
   node deploy/container/employment-agent.mjs /path/to/config.json /path/to/intake.sqlite
   ```
   `http://127.0.0.1:8081/.well-known/agent-card.json` から Agent Card を取得できる（受付アイデンティティの ES256 または ML-DSA-65 JWS 鍵で署名済み）。HTTPS リバースプロキシ経由の場合は起動前に `publicOrigin` を外部公開オリジンへ設定する。

自動クライアントテストでは、2 台の SQLite Send リレーとループバック上の独立 A2A JSON-RPC リクエストを用い、暗号化リクエスト送信・A2A アダプターへの COSE バイト列受け渡し・訂正通知返信・再起動を跨いだ SQLite ジャーナル永続化を検証する。単体の A2A インターフェースを直接利用し、タスク上の `recipientReceipt` を検証する構成も可能である。

## 5. 暗号プロファイルバージョンと将来展望

本拡張は現行の Send X-Wing COSE 封筒および TypeScript 実装の RFC 9964 ML-DSA-65 署名を使用する。IETF の PQ HPKE および COSE HPKE PQ/T ドラフトは将来のネゴシエーション済み封筒バージョン候補として追跡しており、現行ワイヤーフォーマットとは独立に管理する。
