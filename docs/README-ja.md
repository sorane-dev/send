# Sorane Send

[English](../README.md) · **日本語**

Sorane Send は、分散文書配信の暗号アジリティーを検証する working prototype です。本番品質には達していません。公開デモや評価環境には合成データとテスト鍵を使ってください。

署名付き Manifest と COSE 封筒を使い、X-Wing を優先する宛先鍵の選択、P-256 へのフォールバック、異なる実装間での送受信を評価します。通常の署名は ES256 で、TypeScript では実験用の SLH-DSA と FN-DSA も扱います。

- [英語の開発手順・検証済みの範囲](../README.md#validation-status)
- [文書配信プロトコル](design/distributed-document-delivery-ja.md)
- [KVS バックエンド・Immutable コンテナ・Confidential Computing](design/kvs-stateless-containers-ja.md)
- [利用者別 S3 と大容量転送](design/custom-s3-storage-ja.md)
- [DID 名前解決](design/did-name-resolution-ja.md)
- [DID 管理モデル・Pairwise Spam 対策・Social Graph](design/did-management-and-social-graph-ja.md)
- [エージェント委任と MCP](design/agent-delegation-and-mcp-ja.md)
- [Lean モデル](formal/delivery/README-ja.md)
- [SBOM・CBOM・来歴証明](security/slsa-sbom-cbom-ja.md)

模擬 S3 では TypeScript・Go・Rust 間の 6 MiB 転送を照合しました。実ストレージでの 5 GB・10 GB 転送、実機での送受信、実負荷での障害復旧、独立したセキュリティーレビューは今後の検証対象です。
