# Google Cloud ゼロコスト試験ノード配備ガイド（Cloud Run + Firestore + GCS）

Cloud SQL（RDB）も Confidential VM も使わず、Google Cloud の常時無料枠に収まる構成で soraneSend リレーの試験ノードを立ち上げる手順です。

## 構成と月額目安（低トラフィック前提）

| コンポーネント | 設定 | 月額目安（東京 `asia-northeast1`） |
| :--- | :--- | :--- |
| **Cloud Run**（Rust 推奨 / Node 対応） | `--min-instances=0`, `1 vCPU`, `256 MiB`, `--cpu-throttling`, `@sha256:` ダイジェスト配備, `RATE_LIMIT_PER_MIN=120` | **$0**（Tier 1 無料枠: 18万 vCPU秒 / 36万 GiB秒 / 200万 req/月） |
| **Firestore**（Standard モード） | `(default)` DB・`sdd_kv` コレクション・`expireAt` TTL（旧 Firebase Functions アダプタは廃止・ステートレス KVS へ一本化） | **$0**（日次無料枠: 1 GiB / 読取 5万 / 書込 2万 / 削除 2万） |
| **Cloud Storage (GCS)** | S3 互換 HMAC + [`gcs-lifecycle.json`](gcs-lifecycle.json)（7日未完了中止 / 30日削除） | **$0 〜 $0.05**（US リージョンなら 5 GB まで $0） |
| **Artifact Registry** | [`artifact-cleanup-policy.json`](artifact-cleanup-policy.json)（最新 3 世代保持） | **$0**（0.5 GB まで無料） |
| **Secret Manager** | HMAC ID / HMAC Secret / メンテナンス用トークンの計 3 シークレット（任意で `RELAY_SIGNING_KEY_SECRET`） | **$0**（6 バージョン・1万アクセス/月まで無料） |
| **Cloud Scheduler**（任意） | `ENABLE_SCHEDULER=true` で 6 時間毎に OIDC 認証（`--oidc-service-account-email`）で `/internal/maintenance/storage` 起動 | **$0**（3 ジョブ/月まで無料） |

> 受領証署名鍵（`receipt-issuer`）は未指定時でも初回起動時に Firestore へ原子的に永続化（`put_if_absent`）されるため、Cloud Run の複数インスタンスやスケールトゥゼロ後でも同じ DID を維持します。

## クイックスタート

```bash
# 1. Google Cloud へログインしプロジェクトを指定
gcloud auth login

# 2. Rust コンテナで東京リージョンへ配備（推奨・最小イメージ & 高速コールドスタート）
PROJECT_ID=your-gcp-project-id ./deploy/gcp/deploy-cloud-run.sh

# Node コンテナで配備したい場合
PROJECT_ID=your-gcp-project-id RUNTIME=node ./deploy/gcp/deploy-cloud-run.sh

# ローカル Docker でビルドして push したい場合（Cloud Build 不使用）
PROJECT_ID=your-gcp-project-id BUILD_MODE=docker ./deploy/gcp/deploy-cloud-run.sh

# ストレージ保守用 Cloud Scheduler も有効化する場合（OIDC 認証使用・静的シークレット平文保存なし）
PROJECT_ID=your-gcp-project-id ENABLE_SCHEDULER=true ./deploy/gcp/deploy-cloud-run.sh
```

## 動作確認

デプロイ完了後に表示される URL に対して以下を実行します。

```bash
curl -fsS "https://<your-service>.a.run.app/healthz"
# => {"ok":true,"storage":"firestore","immutable":true,...}

curl -fsS "https://<your-service>.a.run.app/api/delivery/v1/receipt-issuer"
# => {"issuer":"did:jwk:..."}
```

> 初回デプロイ直後は Firestore 複合インデックス（`(pk ASC, sk ASC)` / `(pk ASC, sk DESC)`）の構築に 1〜3 分かかる場合があります。進捗は `gcloud firestore indexes composite list --project="$PROJECT_ID"` で確認できます。

## 意図せぬ課金を避けるチェックリスト

- **Cloud Load Balancing を追加しない**: 外部 HTTPS LB は転送ルールだけで約 $18/月かかります。試験ノードは `*.run.app` または無料の Cloud Run Domain Mapping を使用してください。
- **`--min-instances=0` を維持する**: 常時起動（`1` 以上）にすると無料枠を超えます。
- **Serverless VPC Access Connector を作らない**: Firestore REST / GCS HTTPS 直接通信のため不要です。
- **Budget Alert を設定する**: Google Cloud Console の「お支払い → 予算とアラート」で月 $1 / $5 の通知を設定しておくと安心です。

## ISMAP / 国内固定 / Confidential Space 本番プロファイル

公的調達・ISMAP・ハードウェア TEE（`SORANE-SEC-GL` `SEC-SYS-07` / `SEC-SYS-12`）要件の下で `send-relay-bin`（`tee_gcp.rs`）を配備する場合は、[`deploy-confidential-space.sh`](deploy-confidential-space.sh) および運用ガイド [`docs/operations/gcp-ismap-confidential-space-ja.md`](../../docs/operations/gcp-ismap-confidential-space-ja.md) を参照してください。
