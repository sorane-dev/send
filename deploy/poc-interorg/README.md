# ローカル 2組織間 PQC ファイル転送 PoC スターター

**組織 A（Rust Relay: `send-relay-bin`）** と **組織 B（Node Relay + Web UI）** の 2 つの独立リレーを `gov-pqc-2027`（厳格 PQC: `ML-DSA-65` + `X-Wing`）で起動し、CLI ↔ CLI / CLI ↔ Web UI のハイブリッド転送と **3層 PQC 受領証 + PQC タイムスタンプ + Crypto Posture 監査（`classical_ratio = 0.0`）** をローカルで再現します。

## 1. 自動 E2E 検証（ビルド済みバイナリでワンコマンド実行）

Docker なしでも、リポジトリルートから 1 コマンドで全 3 シナリオを自動検証できます：

```bash
npm run build:site
cargo build --locked -p send-relay-bin -p send-client
npm run poc:interorg -- --out-dir ./poc-artifacts
```

検証内容：
1. **CLI → CLI（Org A → Org B）**: `send-client doctor` → `keygen`（`ML-DSA-65` + `X-Wing`）→ `manifest` → `well-known-init` → `send-file` → `save-file --ack` → `receipts --require-all-layers` → PQC タイムスタンプ付与 → `receipt-verify --require-timestamp --require-all-layers`（および改ざん検知）
2. **Web/TS → CLI `watch`（Org B → Org A）**: ブラウザ相当の TS クライアントから Org A（Rust Relay）へ暗号化送信 → `send-client watch --quarantine-dir ... --dest-dir ...` で検疫・復号・SHA-256 検証・L3 受領証自動発行 → TS 側で 3 層 PQC 受領証一括検証
3. **Live Crypto Posture 監査**: 両リレーの `/internal/admin/crypto-posture` を突合し、`classical_ratio === 0` かつ `pqc_events > 0` を検証

## 2. ブラウザ Web UI を交えた対話的 PoC（Docker Compose）

```bash
cd deploy/poc-interorg
cp .env.example .env
docker compose up --build
```

- **Org A リレー（Rust）**: `http://127.0.0.1:8781/api/delivery/v1`
- **Org B リレー + Web UI（Node）**: `http://127.0.0.1:8782/app/`

ブラウザで `http://127.0.0.1:8782/app/` を開いて鍵を生成（設定で PQC を有効化）し、相手側（CLI `send-client`）とファイルを送受信した後、メッセージの **`🧾 証跡`** ボタンから 3 層 PQC 受領証を検証し、**「3層証跡バンドル JSON を保存」** したファイルを CLI でオフライン再検証できます：

```bash
target/debug/send-client receipt-verify sorane-receipt-*.json --profile gov-pqc-2027 --require-all-layers
```

クラウド実環境（Cloudflare Workers + R2 / Rust Relay + S3）への移行手順は [`docs/operations/interorg-poc-guide-ja.md`](../../docs/operations/interorg-poc-guide-ja.md) を参照してください。
