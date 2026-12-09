# OAuth 保護された Send MCP over HTTP 設計仕様

> English source: [`docs/design/mcp-http.md`](mcp-http.md)

## 1. 概要

Send の MCP HTTP アダプターは MCP リビジョン `2026-07-28`（Streamable HTTP）を提供し、**OAuth Protected Resource Metadata（RFC 9728）** を公開する。
`Authorization: Bearer <token>` ヘッダーで受け取った Audience 束縛済みアクセストークンを、構成された認可サーバーに対して **RFC 7662 トークンイントロスペクション** で検証する。

アダプターは検証済みの `sub`（Subject）および `client_id` をローカルの Send エージェントプロファイルへ対応付け、**Send Profile E 委任（Delegation）** と OAuth スコープの双方により利用可能なツールおよび操作権限を決定する。

### OAuth × Profile E 二重減衰（Double Attenuation）
PR #132 以降、MCP HTTP アダプターでは OAuth トークンが許可するスコープ集合と、Profile E 委任証明（`AgentDelegationGrant`）が許可するスコープ集合の **積集合（Intersection）** のみを有効権限とする二重減衰モデルを強制する（Lean 4 [`Delegation.lean`](../formal/delivery/DeliverySpec/Delegation.lean) の `oauth_profile_e_double_attenuation` で形式証明済み）。これにより、OAuth 認可サーバー側またはプリンシパル委任側のいずれかが権限を絞った場合でも、決して権限昇格が起きない。

## 2. ビルドと認可サーバー設定

1. `npm run build` でプロジェクトをビルドする。
2. 既存の OAuth 2.1 認可サーバーにて、リソース URL を `aud`（Audience）、`send:mcp` をスコープとするアクセストークンを発行するよう設定する。
3. 認可サーバーのイントロスペクションエンドポイントが、リソースサーバークライアントに対して `active`、`sub`、`client_id`、`aud`、`exp`、`scope` を返却するよう構成する。
4. Send CLI を使い、対応するエージェントプロファイルと Profile E 委任を作成する。

## 3. リソース構成例

```json
{
  "resource": "https://agent.example/mcp",
  "authorizationServer": "https://auth.example",
  "introspectionEndpoint": "https://auth.example/oauth/introspect",
  "introspectionClientId": "send-resource",
  "baseDir": "/srv/send/profiles",
  "grants": [
    {
      "subject": "operations-agent",
      "clientId": "operations-client",
      "profile": "operations",
      "fileRoot": "/srv/send/exchange/operations"
    }
  ]
}
```

## 4. デプロイとセキュリティ運用

- プロファイルディレクトリおよびファイル交換ディレクトリは、サービス実行アカウントのみがアクセスできるようパーミッションを制限する。
- 各プロファイルには、プロファイルディレクトリ外に専用の交換ディレクトリ（`fileRoot`）を割り当てる。
- 環境変数 `SEND_MCP_INTROSPECTION_SECRET` を設定し、`node deploy/container/mcp-agent.mjs /path/to/config.json` で起動する。
- ループバックリスナーを HTTPS リバースプロキシ経由で設定済みのリソース URL に公開し、リソースパス本体および `/.well-known/oauth-protected-resource/mcp` の双方を転送する。
- リバースプロキシでは MCP バージョンヘッダーおよびメソッドヘッダーを透過転送し、**`Authorization` ヘッダーはプロキシログに出力しない**こと。

## 5. トランスポート補足

- HTTP アダプターは単一 JSON レスポンスを返却する。
- ローカルクライアントは、パッケージ済みの stdio トランスポート（`npm run send:mcp`）を通じて、最新のリクエストメタデータ形式または 2025 ハンドシェイク形式のいずれでも接続できる。
