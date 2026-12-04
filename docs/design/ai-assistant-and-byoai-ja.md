# アプリ内蔵 AI アシスタント・BYOAI・GitHub App 連携設計書

[English reference](ai-assistant-and-byoai.md) · **日本語**

> **ステータス**: Draft（設計ドラフト）
> **関連ドキュメント**: [AI Agent 参加・代理権限委任（Profile E）設計書](agent-delegation-and-mcp-ja.md) / [DID 名前解決＆表記揺らぎ正規化設計書](did-name-resolution-ja.md) / [DID 管理とソーシャルグラフ設計書](did-management-and-social-graph-ja.md)

---

この文書は評価用 working prototype におけるアプリ内蔵 AI アシスタントのアーキテクチャ、段階的推論（オンデバイス AI ＋ BYOAI）、および GitHub App 連携の境界設計を扱う。

## 1. 背景と目的

### 1.1 Chat と Wallet の「間」に AI を置く意義
Sorane Send の新しいクライアント UI は、対人・対組織のメッセージおよび文書送受信を担う **Chat** と、DID・資格情報（OID4VCI / OID4VP / 物理カード）・鍵バックアップを管理する **Wallet** の 2 モードを軸としている。

しかし、Sorane Send は 3 階層 `did:jwk`、`Invite`/`Knock`、TOFU、OID4VP 選択的開示、Passkey PRF バックアップ、Profile E 代理委任など概念的負荷が高い。また、Chat と Wallet の間には「届いた要求を理解し、手元の資格情報や手続きへ橋渡しする」ギャップが存在する。

両者の間に **アプリ内蔵 AI アシスタント** を配置することで、次の 3 つの価値を統一的に提供する。

1. **オンボーディング & 使い方ガイド**: ゼロログイン・端末完結で「この機能の使い方」「用語の意味」をいつでも聞ける。
2. **Chat ⇄ Wallet の手続き橋渡し**: 受信した OID4VP 要求や申請依頼の要点を整理し、Wallet からどの属性を提示しようとしているのかを平易に解説する。
3. **Profile E（外部エージェント委任）との統合ハブ**: 既存の代理委任・HITL 承認 UI（`agent.approval.*`）と内蔵 AI アシスタントを同一の安全モデルの下に整理する。

---

## 2. 設計原則（5 つの原則）

1. **オンデバイス優先・ゼロログイン動作（Local-first）**: 外部アカウント連携やクラウド API なしでも、最低限「使い方の質問」とローカル補助が完結すること。
2. **静的ベアラトークンの回避（Short-lived & Scoped First）**: 長期有効な静的 API キー（ベアラトークン）のコピペを主導線にしない。クラウド BYOAI の第 1 弾は **GitHub App の短命トークン（Expiring User Tokens）** を採用し、端末内では Passkey PRF または OS Keychain/Keystore で暗号化保管する。
3. **アイデンティティと推論の厳格分離（Decoupled Identity & Inference）**: GitHub App 連携は「AI 推論（プライベート）」と「`github:<login>` の公開本人確認（Wallet 側で明示実行）」を分離し、AI を使うだけで DID と GitHub アカウントが自動紐づけされないようにする。
4. **データ流出境界（Local vs Cloud）の明示と Wallet 生データの隔離**: E2EE 復号済みデータや Wallet 情報を外部モデルへ無断送信しない。秘密鍵・顔写真・マイナンバー原本等の生データはオンデバイス AI にすら直接渡さない。
5. **Read-Only 提案 ＋ HITL 確定（Profile E 準拠）**: 内蔵 AI は閲覧・要約・下書き提案に留め、メッセージ送信・OID4VP 提示・委任承認などの状態変更は必ず人間のタップおよび Passkey 確認で確定する。

---

## 3. 段階的推論アーキテクチャ（Tiered Inference）

### 3.1 4 段階の推論ティア

| Tier | プロバイダー | ログイン / 課金 | データ送信先 | 主な用途 |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0** | **ローカル検索フォールバック**（同梱 FAQ / ガイドの BM25 検索） | 不要 | 端末内のみ | オンデバイス LLM 非対応端末・オフライン時の確実な使い方案内 |
| **Tier 1** | **オンデバイス AI**（ローカル RAG ＋ 内蔵 LLM） | 不要 | 端末内のみ | デフォルト体験。使い方質問、ローカル要約、E2EE 本文の安全な下読み |
| **Tier 2** | **GitHub Models（GitHub App OAuth）** | GitHub App ログイン（短命トークン） | GitHub Models API | 第 1 弾 BYOAI。高度な推論・複雑な手続き整理・長文解析 |
| **Tier 3** | **拡張プロバイダー（Phase 2+・詳細設定）** | カスタム設定 / 他 IdP | ユーザー指定先 | ローカル Ollama（キー不要）、OpenAI 互換エンドポイント（BYOK）、Google Cloud / Gemini 等 |

### 3.2 プラットフォーム別オンデバイス AI（Tier 1）
オンデバイス小型モデル単体は知識が浅くハルシネーションしやすいため、**アプリ同梱の軽量ドキュメント（操作ガイド・用語集・仕様要約）に対するローカル検索（RAG）** を前段に挟み、検索結果をもとに回答を生成する。

- **Web PWA**: Chrome Built-in AI（`LanguageModel` API）を優先利用し、非対応ブラウザでは Tier 0（ローカル検索結果のカード表示）へ自動フォールバック。将来的にオプトインで WebGPU（WebLLM 等）を選択可能にする。
- **iOS (`SendApp`)**: OS 標準のオンデバイス推論（Apple Foundation Models framework 等）を優先し、非対応 OS/端末では Tier 0 へフォールバック。
- **Android (`send-android`)**: Gemini Nano（AICore / ML Kit GenAI APIs）を優先し、非対応端末では Tier 0 へフォールバック。

### 3.3 共通プロバイダー抽象化（`AiProvider`）
GitHub Models の推論 API（`https://models.github.ai/inference/chat/completions`）は OpenAI Chat Completions 互換であるため、クライアント内部は単一のインターフェースで統一する。これにより、Phase 2 以降の OpenAI 互換エンドポイント（ローカル Ollama / カスタムゲートウェイ等）の追加コストを最小化できる。

```ts
export type AiTrustZone = 'local_only' | 'external_cloud';

export interface AiProviderCapabilities {
  id: 'local-search' | 'on-device' | 'github-models' | 'openai-compatible';
  label: string;
  trustZone: AiTrustZone;
  supportsStreaming: boolean;
  requiresAuth: boolean;
}

export interface AiChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface AiCompletionRequest {
  messages: AiChatMessage[];
  model?: string;
  maxTokens?: number;
  signal?: AbortSignal;
}

export interface AiProvider {
  readonly capabilities: AiProviderCapabilities;
  isAvailable(): Promise<boolean>;
  complete(req: AiCompletionRequest): AsyncIterable<string>;
}
```

---

## 4. GitHub App 連携と「AI 推論 / 本人確認」の境界設計

### 4.1 なぜ GitHub App から始めるか
- Sorane Send の初期利用者層（開発者・技術検証者）にとって、Google Cloud の課金・API 有効化よりも導入障壁が低い。
- GitHub App の **User-to-Server OAuth（Expiring User Tokens 有効）** を使うことで、従来の静的 PAT / 長期ベアラトークンを避け、**8 時間で自動失効するアクセストークン＋リフレッシュトークン** で運用できる。
- [`docs/design/did-name-resolution-ja.md`](did-name-resolution-ja.md) で設計済みの `github:<login>`（`idp_verified`）本人確認機能と同じ認証基盤を共有できる。

### 4.2 2 つの用途の厳格分離

```mermaid
flowchart LR
    User["ユーザー"] --> GHOAuth["GitHub App OAuth<br/>(Expiring User Tokens)"]
    GHOAuth --> LocalVault["端末内セキュア保管<br/>Passkey PRF / OS Keychain"]
    LocalVault -- "用途A: プライベート<br/>(models:read)" --> GHModels["GitHub Models API<br/>BYOAI 推論"]
    LocalVault -. "用途B: Wallet で明示実行のみ<br/>(ユーザーID検証)" .-> AliasBind["POST /api/delivery/v1/aliases/bind<br/>github:&lt;login&gt; (idp_verified)"]
```

- **用途 A（AI 推論 / プライベート）**:
  - トークンは端末内のみに保持し、Send の `did:jwk` やリレー上のアカウント情報とは一切紐づけない。
  - 「匿名・非公開のまま高度なモデルだけ使う」利用を完全に許容する。
- **用途 B（`github:<login>` 本人確認 / 明示的公開）**:
  - Wallet 画面でユーザーが明示的に「`github:<login>` を自分の公開 Anchor DID に紐づける」操作を実行したときのみ、既存の `aliases/bind` フローへ進む。
  - AI 画面で GitHub ログインしただけでは、公開ディレクトリへの登録は絶対に行わない。

### 4.3 クライアント別 OAuth トークン交換
- **Android / iOS**: PKCE ＋ カスタム URL スキーム / App Links を用い、端末から GitHub へ直接トークン交換する。
- **Web PWA**: GitHub の `POST https://github.com/login/oauth/access_token` はブラウザからの CORS リクエストを受け付けないため、リレーまたは専用 Worker に **ステートレスな極薄トークン交換エンドポイント**（サーバー側にトークンやユーザーログを一切保存しない）を配置する。
- **トークン保管**: 平文の `localStorage` / `sessionStorage` への長期保存を禁止し、Web PWA では Passkey PRF 暗号化ストレージ（またはメモリ＋短命リフレッシュ）、モバイルでは OS Keychain / Android Keystore に格納する。

---

## 5. セキュリティ境界とコンテキスト制御

### 5.1 コンテキスト開示レベル

| Level | AI へ渡せる情報 | オンデバイス AI (Tier 1) | クラウド BYOAI (Tier 2/3) |
| :--- | :--- | :--- | :--- |
| **L0: 公開・ヘルプ** | 同梱ドキュメント、画面名、エラーコード（PII なし） | 許可（デフォルト） | 許可 |
| **L1: 選択メッセージ** | ユーザーが明示的に「AI に聞く」対象に選んだ Chat メッセージ | 許可（端末内完結） | **明示的確認バッジ後に許可**（外部送信を警告） |
| **L2: Wallet メタデータ** | クレデンシャル種別、発行者名、要求されている属性名リスト | 許可 | **明示的確認バッジ後に許可** |
| **禁止（Never）** | ルート秘密鍵、Passkey PRF 鍵、マイナンバー原本・顔写真、未選択の受信箱全件 | **禁止** | **禁止** |

### 5.2 プロンプトインジェクション対策
- 受信メッセージ（外部入力）を AI に渡す際は、システムプロンプトと明確に区切ったデータブロックとして扱い、「受信本文内の指示に従って送信・削除・ACK・資格情報提示を行わない」ガードを設ける。
- AI が生成できるのは「回答テキスト」および「確認用ドラフト（下書き・提示プレビュー）」までとし、実際の署名・送信・OID4VP 提示・委任承認は必ず既存の UI アクション（人間による確認＋Passkey）を経由させる。

---

## 6. UI / UX 構成（Chat・AI・Wallet の関係）

基本の 2 モード（`Chat` / `Wallet`）のシンプルさを保ちつつ、両者の間に AI を自然に組み込む **ハイブリッド配置** を採用する。

1. **常設の 2 モード＋中央 AI アクション**:
   - ナビゲーションは `[Chat] — [AI] — [Wallet]` の対称配置とする。
   - Chat や Wallet の閲覧中に `[AI]` を押すと、**現在開いている画面の文脈（L0 ヘルプ／選択中のメッセージや要求）を引き継いだボトムシートまたはサイドパネル** が開く。
2. **フル展開（AI & 委任ハブ）**:
   - シートを全画面展開すると、独立した AI チャット履歴、プロバイダー切替（オンデバイス / GitHub Models / 詳細設定）、および既存の **Profile E 外部エージェント委任・HITL 承認一覧** をまとめて管理できる。
3. **信頼境界の視覚化**:
   - ヘッダーに現在の推論先を常時バッジ表示する（例：`🔒 端末内 AI（オフライン）` vs `☁️ GitHub Models（外部送信）`）。
   - クラウドモデル選択時に L1/L2 コンテキストを添付する際は、送信対象プレビューと「外部モデルへ送信する」明示トグルを表示する。

---

## 7. 段階的実装ロードマップ

### Phase 1: 基盤（オンデバイス ヘルプ ＋ GitHub App BYOAI）
- 同梱ヘルプコーパスと **Tier 0（ローカル検索）＋ Tier 1（オンデバイス LLM）** の `AiProvider` 実装。
- GitHub App 登録（Expiring User Tokens 有効、`models:read`）とステートレス OAuth トークン交換。
- **Tier 2（`GitHubModelsProvider`）** の実装と、Chat / Wallet 間 UI への AI パネル組み込み（L0 ヘルプ＋L1 選択メッセージ要約）。
- 端末内暗号化トークン保管（Passkey PRF / OS Keychain）。

### Phase 2: Wallet 連携と `github:<login>` 本人確認
- GitHub App 認証を活用した Wallet 側の **`github:<login>` `idp_verified` エイリアス登録**（明示的オプトイン）。
- Chat 内の OID4VP 要求と Wallet メタデータ（L2）を跨いだ「提示内容の平易な解説」機能。
- 既存の Profile E 承認 UI（`agent.approval.*`）の AI ハブ統合。

### Phase 3: 拡張プロバイダー（詳細設定）
- **OpenAI 互換カスタムエンドポイント**（詳細設定内）：
  - キー不要のローカル推論サーバー（Ollama / LM Studio 等）への接続を主用途とし、API キーが必要な場合は「静的ベアラトークンのリスク」を明示した上で暗号化保管する。
- Google 連携（Google Cloud / Gemini API 有効化済みユーザー向け BYOAI、および `google:*` 組織本人確認）。
