# DID 管理モデル・Pairwise ベース Spam 対策・Social Graph 設計書

[English reference](did-management-and-social-graph.md) · **日本語**

> **ステータス**: Implemented（2 プリミティブ × 3 軸モデルを TS `protocol/social-graph.ts`・Rust `crates/send-crypto/src/social_graph.rs`・Go `interop/go/send/social_graph.go`・Android/iOS SDK・JSON Schema へ実装済み、Lean 4 `DeliverySpec/SocialGraph.lean` 25 定理 `sorry` ゼロ検証済み）
> **関連ドキュメント**: [Distributed Document Delivery 設計書](distributed-document-delivery-ja.md) / [DID 名前解決＆表記揺らぎ正規化設計書](did-name-resolution-ja.md) / [エージェント委任と MCP 設計書](agent-delegation-and-mcp-ja.md)
> **形式検証スイート**: [Lean 4 形式検証スイート](../formal/delivery/README-ja.md)

---

## 1. 背景と目的

[Distributed Document Delivery 設計書](distributed-document-delivery-ja.md) および [DID 名前解決設計書](did-name-resolution-ja.md) により、`did:jwk` と署名付き `EndpointManifest`、公開/ブラインドエイリアス解決、TOFU キャッシュ、OID4VP 認可などの基盤要素が定義された。

本設計書では、これらを個人間連絡・行政の電子申請・企業からのマイナンバー回収・B2B 取引・公益通報・避難所配布など多様なユースケースへ統一的に適用するため、以下を定義する。

1. **同一メソッド（`did:jwk`）による 3 層の DID 役割分類**（固定・公開窓口 / 関係性 Pairwise / スレッド・案件）
2. **Pairwise DID を基本とした Capability ベース Spam 対策**（有効性・限界・リレー層補完）
3. **低管理コストなローカル Contact / Channel Graph**（既存 `AliasVaultStore` と `PairwiseIdentityStore` の統合、鍵管理、N バケット通知のプライバシーティア）
4. **「2 プリミティブ（`Invite` / `Knock`）× 3 軸」による Social Graph 構築の一般化モデル**（完全マトリクスと禁止セル）
5. **Lean 4 形式検証モデル（`DeliverySpec/SocialGraph.lean`）の不変条件**

---

## 2. DID 管理モデル：同一メソッド（`did:jwk`）による 3 層分類

新たな DID メソッドを導入せず、既存の **`did:jwk` + 署名付き `EndpointManifest`** を共通プリミティブとしたまま、**公開範囲とライフサイクル**で 3 層に分類する。

| 層 | 役割 | 公開ディレクトリ登録 | 主な用途 | 鍵交代・終了 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 固定・公開窓口 DID**<br>（Public / Anchor DID） | **入口（Intake）＆ 信頼アンカー（署名主体）** | **する**（`corp:jp:*`, `web:*`, `github:*`, DNS TXT 等） | 組織の公式窓口、公開プロフィール、VC・招待状の署名主体 | 長期運用（`KeySuccessionCert` で継承） |
| **2. 関係性 DID**<br>（Pairwise DID） | **1 対 1 の継続チャネル** | **しない** | 個人間の継続連絡、個人↔組織の継続チャネル（マイページ・定期通知）、B2B 継続取引 | 相手単位で `revoked` して局所遮断 |
| **3. スレッド / 案件 DID**<br>（Ephemeral / Thread DID） | **手続き・回収・相談案件単位の一時チャネル** | **しない** | 電子申請、問い合わせ、**マイナンバー等の機微情報回収**、公益通報・匿名相談 | 案件完了時に `archived` / 破棄 |

### 設計原則
- **公開固定 DID は「常に使い続ける宛先」ではなく「入口と信頼の起点」**: 初回の身元確認・手続き開始申請・招待状署名に役割を絞り、実務のやり取りは速やかに Pairwise / Thread DID へ昇格（Upgrade）させる。
- **外側（配送バケット）と内側（本人性証明）の分離**: 既存原則（[Distributed Document Delivery §3.4](distributed-document-delivery-ja.md#L148-L152)）に従い、リレー上の `recipient_bucket = sha256(did:jwk)` は非相関な Pairwise / Thread DID とし、実名や資格の証明（SD-JWT / mDOC）は COSE 暗号文の内側でやり取りする。

---

## 3. Pairwise DID を基本とした Spam 対策の有効性と限界

### 3.1 なぜ強力な Spam 対策になるか（Capability ベースのアクセス制御）
1. **未承諾送信（Unsolicited Spam）の構造的遮断**:
   - `recipient_bucket` は 256-bit の推測不能なハッシュ値であり、公開ディレクトリに載らない Pairwise DID は**「送信許可ケイパビリティ（Capability）」**として機能する。アドレス収集による無差別スパムが原理的に成立しない。
2. **漏洩元の特定（Canary）と局所遮断（Blast-Radius Containment）**:
   - 相手 A にだけ渡した Pairwise DID へ不審な封筒が届いた場合、漏洩元が A 側であると即座に特定できる。
   - 当該チャネルのみ `revoked`（受信停止）にすれば、**他の相手との関係（Social Graph）を一切傷つけずに遮断できる**。

### 3.2 限界と補完策

| 限界・攻撃面 | 具体的な脅威 | 補完策 |
| :--- | :--- | :--- |
| **1. 公開固定 DID（窓口）への攻撃** | 公開ディレクトリから誰でも解決できるため、窓口バケット自体はスパム・DoS の標的になる | 既存の `EndpointManifest.submission_policy`（`require_oid4vp`, `pow_difficulty`, `min_trust_level`, `quarantine_unknown_senders`）を**入口専用ゲート**として適用し、通過した正当な案件のみ Pairwise / Thread DID へ逃がす |
| **2. 漏洩した Pairwise バケットへのリレー滞留** | クライアントが受信停止しても、漏洩バケットへゴミ封筒が投げられ続けるとリレーの Inbox クォータ（256 件）を消費する | **運用モードを選択可能にする**：<br>・**停止宣言（`410 Gone` / Tombstone）**: 受信者がリレーにバケット閉鎖を通知し以降の `/submit` を拒否<br>・**任意 ACL（送信者 1 名限定）**: 許可する `sender_bucket` 以外をリレー層で `403` 拒否（※リレーに通信ペア相関が見えるため、`privacy_tier = high` では使用しない） |
| **3. N 個のバケットの受信・通知コスト** | 相手が増えるとポーリング回数・電池消費が増大する | §4.3 のライフサイクル間引き＋プライバシーティア別通知で解決 |

---

## 4. 低管理コストな紐づけ管理（Contact / Channel Graph）

ユーザーが数百の Pairwise DID を意識せずに運用できるよう、既存の [`AliasVaultStore`](../../protocol/alias-vault.ts)（公開エイリアスの TOFU キャッシュ）と [`PairwiseIdentityStore`](../../protocol/delivery-client.ts)（相手別 Pairwise 鍵）を統合した **ローカル Contact / Channel Graph** モデルを定義する。

### 4.1 統合データモデル（概念スキーマ）

```text
ContactVault (Passkey PRF WrappedVaultEnvelope で暗号化・クロスデバイス同期)
 └── Contact[] (ローカル UUID：人間または組織の論理エンティティ)
      ├── contact_id: string
      ├── display_name: string
      ├── notes?: string
      ├── verified_claims: VerifiedClaim[]      # 受領済み VC / IdP 属性 / trust_level
      ├── public_anchors: PublicAnchorRef[]     # 相手の固定 DID / corp:jp:* / web:* 等（任意）
      └── channels: ChannelRecord[]             # Pairwise / Thread 単位で 1..N 本
           ├── channel_id: string
           ├── kind: "relationship" | "thread"
           ├── establishment: "invite" | "knock"
           ├── status: "invited" | "pending_verification" | "active" | "archived" | "revoked"
           ├── mute: { muted: boolean, updated_at: number }  # status と直交する LWW 通知抑止フラグ
           ├── privacy_tier: "standard" | "high"
           ├── key_scope: "personal" | "org_duty" | "role_restricted"
           ├── allowed_roles?: string[]         # 例: ["pii_officer"], ["counselor"], ["principal"]
           ├── attestations: ChannelAttestation[] # oob | anchor_sig | endorsement | delegation_vc | oid4vp_vc
           ├── my_identity: { did, bucket, key_ref, manifest }
           ├── peer_identity?: { did, bucket, pinned_manifest, verified_anchor_did? }
           ├── invite_state?: { invite_nonce, expires_at, max_uses, used_count }
           ├── created_at: number
           ├── updated_at: number
           └── revoked_at?: number
```

- **UX の隠蔽**: ユーザーに提示するのは「〇〇さん」「〇〇株式会社」という `Contact` と、その配下のスレッド一覧のみ。裏側の Pairwise DID 生成・交換・ピン留め・終了はすべて自動化される。
- **同一相手に対する複数チャネルの束ね**: 1 つの `Contact` の下に、`public_anchors`（固定窓口 DID）と複数の `channels[]`（継続通知・個別申請・機微回収）を一元管理できる。

### 4.2 状態遷移とマルチデバイス同期（Revocation Wins + 直交 LWW Mute）

```mermaid
stateDiagram-v2
    [*] --> invited : Invite 発行 (QR / Link / 依頼 / 紹介)
    [*] --> pending_verification : Knock 送信 / 本人確認・審査待ち
    invited --> active : channel.accept 検証・Pairwise 確定
    invited --> revoked : 期限切れ / 使用上限到達 / キャンセル
    pending_verification --> active : Policy・OID4VP 通過 & 昇格確定
    pending_verification --> revoked : 却下 / タイムアウト
    active --> archived : 案件完了 (正常終了)
    active --> revoked : スパム遮断 / 漏洩検知
    archived --> [*]
    revoked --> [*]
```

- **終端状態の単調性**: `archived` および `revoked` は**不可逆な終端状態**とする。再接続時は旧バケットを再利用せず必ず新しい Pairwise DID で新チャネルを作成する。
- **マルチデバイス同期時の競合解決**: 端末 A で `revoked` にしたチャネルが、オフラインだった端末 B の古い `active` 状態で上書き復活しないよう、ライフサイクル状態マージは **`revoked` > `archived` > `active` > `pending_verification` > `invited`** の 5 状態単調順序（Revocation Wins の Join-Semilattice）に従う。
- **可逆な通知ミュートの分離（直交 LWW）**: 一時ミュート（`mute: { muted, updated_at }`）はライフサイクル `status` から切り離し、Last-Write-Wins（`muteJoin`）で同期する。これにより `active` チャネル上でミュート／解除を端末間で可逆的に切り替えつつ、終端状態（`archived` / `revoked`）の不可逆性を壊さない。

### 4.3 鍵管理と N バケット着信通知のスケーリング
1. **鍵保管**: Master Seed からの HKDF 導出またはランダム生成鍵の直接保存のいずれも採り得るが、Contact Graph 台帳自体を既存の Passkey PRF ラッピング（[`WrappedVaultEnvelope`](../../protocol/findability.ts)）で一括暗号化・同期する。
2. **着信通知のプライバシーティア分離**:
   - **`standard` ティア**: 複数 Pairwise バケットに同一端末の Web Push Subscription を登録し、着信トリガーを受信したバケットのみ `GET /inbox` する（ポーリング不要・省電力）。
   - **`high` ティア（匿名相談・公益通報・厳格な非相関が必要）**: Web Push エンドポイントを他バケットと**共有禁止**とし、現行の [`collectPairwiseInboxes`](../../protocol/delivery-client.ts) による独立ポーリング（またはバケット専用 WebSocket）のみを使用する。
   - `archived` / `revoked` のチャネルは巡回・購読対象から即時除外する。

---

## 5. Social Graph 構築の一般化モデル（2 プリミティブ × 3 軸）

多様なチャネル確立シナリオは個別プロトコルとして増殖させる必要がなく、**直交する 3 つの軸の組み合わせ**へ完全に一般化できる。

### 5.1 3 つの直交軸

1. **軸 1：確立プリミティブ（実質 2 つ）**
   - **`Invite`（招待＝有限 Capability 起点）**: 片方が `ChannelInvitation(channel_did, invite_nonce, expires_at, max_uses)` を発行し、任意の経路（QR / URL / 既存チャネル / ポータル / 書面）で渡す。相手が `channel.accept(peer_channel_did, invite_nonce, ...)` で応答して Pairwise チャネルを確立する。
     - `max_uses = 1` はそのままワンタイム招待として確立する。`max_uses > 1`（避難所掲示板・イベント配布・回覧板 QR）では招待状の `inviter_channel_did` を**有限ランデブー入口**に限定し、応答ごとに招待者署名の `channel.invite-upgrade` で**個別の Pairwise チャネル DID（`upgraded_channel_did ≠ inviter_channel_did`）へ昇格**させることで、相手単位の Canary 追跡・局所遮断を維持する。
   - **`Knock`（公開窓口ノック＝無限入口からの昇格）**: 公開固定 DID（Anchor）へ `channel.knock(initiator_channel_did, ...)` を送り、入口の `submission_policy`（PoW / OID4VP / Quarantine / 紹介状優先）を通過後、窓口側が `channel.accept(responder_channel_did)` を返して Pairwise / Thread チャネルへ昇格する。検証時は `resp.responder_did == req.target_anchor_did`・`knock_id`・相手 DID・双方署名・双方 `EndpointManifest` の検証を必須とし、MITM すり替えを防止する。
2. **軸 2：信頼の起点 / Attestation（直交して付け外しできる検証ガード）**
   - **OOB（物理対面・既存経路）**: 追加証明なし（人間が経路自体を担保）
   - **Anchor 署名**: 検証済みの固定 DID（`corp:jp:*` / `web:*` / `github:*` 等）による「この Pairwise/Thread DID は自組織・本人の正当なチャネルである」という COSE 署名
   - **第三者紹介署名（Endorsement）**: 既存の `active` チャネル上の相手（知人・他機関・総合窓口）の `peer_did` による COSE 署名付き `EndorsementAttestation`（紹介された相手が**自分自身のチャネル**として接続。紹介のみでは `vc_attested` に昇格させない）
   - **代理委任証明（Delegation Proof）**: Profile E に統合された本人（Principal）署名の `AgentDelegationCredential`（スコープ `channel:establish`・対象窓口 `constraints.allowed_target_anchors`・期限限定、必要に応じ士業資格 VC・HITL カウンター署名併用。代理人が**本人に帰属するチャネル**を確立・操作し、確立時 Manifest への有効な `role: "principal"` 暗号化鍵バインドを必須とする）
   - **OID4VP / 属性 VC**: 本人確認（実名）または選択的開示の資格 VC（SD-JWT / mDOC）提示
3. **軸 3：運用パラメータ**
   - **寿命（`kind`）**: `relationship`（継続） vs `thread`（案件完了で自動 `archived`）
   - **鍵スコープ（`key_scope`）**: `personal`（個人鍵） vs `org_duty`（組織当番マルチキャスト） vs `role_restricted`（特定ロール限定、例: `pii_officer`・`counselor`・`principal` のみ）
   - **プライバシーティア（`privacy_tier`）**: `standard`（Push 共有可） vs `high`（Push 共有禁止・独立ポーリング）

### 5.2 完全マトリクス（軸 1 × 軸 2 の全セルと代表シナリオ）

| 軸 2：信頼の起点<br>（Attestation） | 軸 1 = **`Invite`**（事前 Capability 起点） | 軸 1 = **`Knock`**（公開窓口起点 → 昇格） |
| :--- | :--- | :--- |
| **1. OOB / 証明なし** | ・**対面 QR 交換**（`max_uses = 1`, `relationship`）<br>・**ワンタイム招待リンク**（`max_uses = 1`）<br>・**避難所掲示板 / イベント配布 QR**（`max_uses = N` → 応答者別 Pairwise 昇格） | ・**匿名相談・公益通報（内部告発）・災害時オープン受付**<br>（窓口側は Anchor 検証＋`counselor` 限定鍵、相談者側は本人確認なし＋`privacy_tier = high`） |
| **2. Anchor 署名**<br>（固定 DID 束縛） | ・**組織起点の機微情報回収：マイナンバー収集等**（`thread`, `role_restricted: ["pii_officer"]`）<br>・**組織→個人の継続チャネル開設**：自治体マイページ、学校連絡網、かかりつけ病院（`relationship`） | ・**電子申請・企業問い合わせ**（個人→組織・片側 Anchor, `thread`）<br>・**B2B 企業間取引**（法人↔法人・双方向 `corp:jp:*` Anchor 署名, `relationship`） |
| **3. 第三者紹介署名**<br>（Endorsement） | ・**知人紹介（Web of Trust）**<br>・**組織内の総合窓口 → 専門部署への引き継ぎ転送** | ・**紹介状付きノック（Vouched Knock）**<br>（診療情報提供書付き転院、取引先紹介による新規取引申請、紹介制コミュニティ参加） |
| **4. 代理委任証明**<br>（Delegation Proof） | ・**本人宛て回収依頼の代理応答**（家族・成年後見人・顧問士業が Profile E 委任状 VC で応答） | ・**士業・家族による代理申請**（e-Tax 税理士・e-Gov 社労士・特許弁理士が Profile E `AgentDelegationCredential`＋資格 VC で窓口へ `Knock`） |
| **5. OID4VP / 属性 VC**<br>（本人確認・資格証明） | ・**マイナンバー回収での本人確認付き提出**（Anchor 署名＋OID4VP）<br>・**資格限定・匿名招待**（学会員・医師・住民 VC のみ要求し実名非開示） | ・**本人確認必須の行政手続き・機密データセット Pull 認可**<br>・**匿名資格ノック**（住民限定パブリックコメント、医療従事者限定相談：`privacy_tier = high`） |

### 5.3 意図的に禁止・制限する組み合わせ（安全境界）
1. **`Knock` × 窓口側の Anchor 未検証（`self_asserted`）での機微送信**: 公開ディレクトリ上の未検証窓口への機微ペイロード送信・VC 提示をブロック（フィッシング防止）。
2. **第三者紹介署名のみによる `vc_attested` への信頼昇格**: 紹介状は `active` な紹介者チャネル存在と `EndorsementAttestation` の COSE 署名検証の双方を要求し、スパム除外・入口優先には使えるが公的本人確認の代替にはしない。
3. **`privacy_tier = high` × 共有 Push Endpoint**: 確立経路（`Invite` / `Knock`）を問わず、高秘匿チャネルの Push 共有を禁止。
4. **代理人によるルート専用チャネル操作・本人鍵欠落**: 代理人は本人に帰属するチャネルの破壊（`revoked`）や本人復号鍵の削除を行えず、また有効な `role: "principal"` 暗号化鍵を欠く Manifest での代理チャネル確立は拒否される。

### 5.4 代表例：組織起点の機微情報回収（マイナンバー収集：`Invite` × Anchor 署名 × OID4VP × `role_restricted`）

電子申請（`Knock`：個人→組織）と対称になる組織起点の代表例として、企業が従業員・取引先へマイナンバー提出を求めるフローを示す。

```mermaid
sequenceDiagram
    autonumber
    participant OrgA as 企業 (固定 Anchor DID<br/>corp:jp:法人番号 検証済)
    participant OrgT as 企業・特定個人情報事務取扱担当<br/>(回収専用 Thread DID: Org_T1)
    participant User as 従業員 / 取引先個人<br/>(使い捨て Thread DID: User_T1)

    Note over OrgA,OrgT: 1. role="pii_officer" 鍵のみを encryption_keys に持つ Org_T1 を生成
    OrgA->>User: Invite (Org_T1 Manifest + invite_nonce + max_uses=1 + 期限)<br/>※Org_Anchor 署名付き / ポータル・メール・書面 QR で通知
    Note over User: 2. Org_Anchor 署名と corp:jp:* を検証（偽回収サイト防止）
    User->>OrgT: channel.accept + マイナンバー提出 + 本人確認 VC<br/>(COSE Sign-then-Encrypt / AAD に User_T1, Org_T1, doc_id バインド)
    Note over OrgT: 3. 事務取扱担当者のみ復号可能（一般窓口鍵では復号不可）<br/>OrgOpenAuditEntry で開封監査ログを記録
    OrgT->>User: RecipientReceiptCredential (受領証明 VC) + channel.close
    Note over OrgT,User: 4. 双方で Org_T1 / User_T1 を archived 化し使い捨て破棄
```

### 5.5 代理（Delegation）の統合モデルとスコープ境界

既存の電子申請における最大の課題である「代理（税理士・社労士・司法書士・弁護士・家族・成年後見人・法人事務員・AI エージェント）」は、重複する独自フォーマットを作らず既存の Profile E（[エージェント委任と MCP 設計書](agent-delegation-and-mcp-ja.md)）の `AgentDelegationCredential` をそのまま統合して扱う。

1. **Profile E への完全統合（2 つの代理形態）**:
   - **チャネル内代理（In-Channel Delegation）**: 確立済みの本人チャネルの `EndpointManifest` に代理人サブ鍵と `AgentDelegationCredential` を追加。本人が `Manifest.seq` を更新すれば即時失効できる。
   - **代理起点のチャネル確立（Proxy-Initiated Channel）**: 代理人が `scopes` に `channel:establish`、`constraints.allowed_target_anchors` に対象窓口（再委任時は単調縮小を強制）を明記した Profile E `AgentDelegationCredential`（＋必要に応じ士業資格 VC）を添えて `Knock` / `Invite` 応答を行い、**本人に帰属する案件チャネル**を立ち上げる。確立されるチャネルの `EndpointManifest.encryption_keys[]` には、有効（非 retiring）な **`role: "principal"` 暗号化鍵のバインドを必須**とする。
2. **非対称ルーティング（本人直達 vs 代理人共有）**:
   - 案件チャネルの `EndpointManifest.encryption_keys[]` に `role: "principal"`（本人鍵）と `role: "delegate"`（代理人鍵）を並置する。
   - 通常の補正・照会連絡は `allowed_roles: ["principal", "delegate"]`（双方復号可）、重要処分・交付決定・還付通知・登記識別情報等は **`allowed_roles: ["principal"]`（本人のみ復号可）** とすることで、代理人の不正や失踪があっても本人が確実に受領できる。
3. **解任・引き継ぎの安全性**:
   - 税理士・弁護士を変更する際は、本人が `EndpointManifest` から旧代理人鍵を除去（または `retiring` 化）して新代理人鍵を追加するだけで、**行政との案件チャネルと履歴を壊さずに代理人だけを切り離せる**。
4. **動的 Social Graph のスコープ外として明示する領域**:
   - **機関間バックエンド照会（情報提供 NW 等）**: 静的な G2G グラフ（固定 Anchor 同士または事前設定済み Pairwise チャネル）上の E2EE として素直にカバーできるため、動的な Social Graph 状態機械には組み込まない。
   - **法定強制送達（Opt-out 不可）・開札前復号禁止（電子入札タイムロック）・公開公簿（官報等）**: 同意ベース Pairwise E2EE の外側の要件（みなし到達・閾値復号・公開透明性ログ）として境界を明確に分離する。

---

## 6. Lean 4 形式検証モデル（`DeliverySpec/SocialGraph.lean`）の設計

2 プリミティブ × 3 軸（＋Profile E 代理統合）への一般化により、Lean 4 で形式化する不変条件は以下の **4 層・25 定理（`sorry` ゼロ）** に集約される。

### Layer 1：確立プリミティブ（`Invite` / `Knock`）の健全性
1. **`invite_bounded_uses` / `invite_single_use_no_replay`**: `Invite` の消費回数は常に `used_count <= max_uses` を満たし、`max_uses = 1` の場合は 1 回消費後の再利用・乗っ取りを必ず拒否する。
2. **`invite_expired_rejected`**: `now > invite.expires_at` の期限切れ招待でのチャネル確立を拒否する。
3. **`multi_use_invite_upgrades_to_distinct_channel`**: 複数回招待（`max_uses > 1`）のランデブー昇格は、招待チャネル DID とは異なる個別 Pairwise DID への昇格を必須とする。
4. **`knock_upgrade_binds_responder_to_target_anchor` / `knock_upgrade_binds_session_and_peer` / `sensitive_knock_rejects_self_asserted_target`**: `Knock` からの Pairwise/Thread 昇格は `resp.responder_did == req.target_anchor_did`・初回 `knock_id`・相手 DID・双方署名・双方 Manifest の検証一致を必須とし、未検証（`self_asserted`）窓口への機微 `Knock` を拒否する。

### Layer 2：直交ガード（Attestation・鍵スコープ・プライバシー）
5. **`anchor_bound_invite_requires_verified_anchor`**: Anchor 署名必須の `Invite`（マイナンバー回収・自治体通知等）は、検証済み固定 Anchor DID の有効な署名がない限り拒否する。
6. **`endorsement_requires_active_introducer` / `endorsement_requires_valid_signature` / `endorsement_no_trust_escalation`**: 第三者紹介は紹介者チャネルが `active` かつ紹介 COSE 署名が有効な場合のみ受理し、紹介のみでは `vc_attested` へ昇格させない。
7. **`role_restricted_thread_excludes_other_roles`**: `key_scope = role_restricted(allowed)` の暗号化鍵選択は `allowed` 外のロール（一般窓口鍵・代理人鍵等）をラップ対象に含めない。
8. **`high_privacy_tier_no_shared_push_endpoint`**: `privacy_tier = high` のバケットへ他バケットと同一の Web Push Endpoint を登録する操作を拒否する。

### Layer 3：Contact / Channel Graph の状態機械と同期収束
9. **`revoke_channel_isolates_blast_radius` / `terminated_channel_rejects_delivery`**: 1 チャネルを `revoked` にしても別チャネルの `active` 状態は不変であり、`revoked` / `archived` 遷移後の新規配送受理を拒否する。
10. **`channelStatusJoin_idempotent` / `_comm` / `_assoc` / `channel_sync_revocation_wins` / `channel_sync_archived_cannot_reopen_to_active`**: マルチデバイス同期の 5 状態ライフサイクルマージは Join-Semilattice を成し、片端末の `revoked` や `archived` は他端末の古い `active` で復活しない。
11. **`mute_toggle_reversible_on_active`**: 通知ミュートはライフサイクル状態と直交する LWW（`muteJoin`）として同期され、`active` チャネル上で可逆的にミュート解除できる。

### Layer 4：Profile E 代理（Delegation）× Social Graph 統合
12. **`proxy_establish_requires_target_and_scope`**: 代理人によるチャネル確立は、有効な本人署名 Profile E `AgentDelegationCredential`・期限内・`DelegationScope.channelEstablish`・`allowed_target_anchors` 一致・`role: "principal"` 暗号化鍵バインドをすべて満たさない限り拒否する。
13. **`delegate_cannot_perform_channel_root_op`**: 代理人は本人に帰属するチャネルの破壊（`revoked`）や本人鍵の削除（Root-Only 操作）を実行できない。
14. **`principal_only_notification_excludes_delegate`**: `role_restricted: ["principal"]` を指定した重要通知では、`role = "delegate"` の代理人鍵がラップ対象から確実に除外される。
15. **`removed_delegate_excluded_from_future_wraps`**: 本人が `EndpointManifest` から旧代理人鍵を除去した後は、チャネルを維持したまま旧代理人鍵が新規暗号化対象から即時除外される。

---

## 7. 実装状況

1. **Lean 4 形式仕様 — 完了**: [`docs/formal/delivery/DeliverySpec/SocialGraph.lean`](../formal/delivery/DeliverySpec/SocialGraph.lean) を実装し、CI（`delivery-formal.yml`）の `lake build` で 25 定理すべて `sorry`/`axiom` ゼロで検証済み。
2. **スキーマ・プロトコル定義 — 完了**: [`docs/schemas/delivery-protocol-v2.schema.json`](../schemas/delivery-protocol-v2.schema.json) へ Social Graph 型群を追加し、[`protocol/social-graph.ts`](../../protocol/social-graph.ts)・[`crates/send-crypto/src/social_graph.rs`](../../crates/send-crypto/src/social_graph.rs)・[`interop/go/send/social_graph.go`](../../interop/go/send/social_graph.go) で 3 言語統一ワイヤー形式および相互検証テストを整備済み。
3. **クライアント統合 — 実装済み（UI 拡張継続）**: TypeScript / Rust / Go / Android / iOS SDK へ `ContactVault` と `Invite` / `Knock` / `Endorsement` / 代理チャネル確立を実装済み。Web PWA（`site/app/`）での QR 交換・回収招待・匿名相談フローのさらなる UX 磨き込みを継続する。
