# PQC 対応 組織間ファイル交換ロードマップ & 実証ステータス

> **ステータス**: Priority A & Priority B Implemented（2026-12-19）
> **関連ドキュメント**: [g-BizID / 法人番号・組織属性連携 設計書](gbiz-org-identity.md) / [暗号アジリティとファイアードリル設計書](crypto-agility-and-fire-drill-ja.md) / [DS-5x1 適合表](../security/ds-5x1-conformance.md) / [SBOM / CBOM 整備ガイド](../security/slsa-sbom-cbom-ja.md) / [ガバクラ PQC TLS 配備・診断ガイド](../operations/govcloud-pqc-tls-deployment.md)

---

## 1. 位置づけとオープンソース参照実装原則

本書は、`soraneSend` におけるデジタル社会推進標準ガイドライン案（DS-5x1 / DS-5x2）および暗号アジリティ・サンドボックス向けの設計到達点と残課題を整理した参照ドキュメントである。特定の製品や調達の推奨を示すものではなく、他実装が同一基準で検証できるよう公開仕様・黒箱適合性試験・CBOM 検査基準を提供する。

---

## 2. 実装到達点サマリ（main 基盤 + Priority A / Priority B）

| トラック | 実装・検証済み機能 | 主な実装・検証箇所 |
| :--- | :--- | :--- |
| **暗号アジリティ・DS-5x1 外部プロファイル** | `ML-DSA-65`/`87`, `X-Wing`, `ML-KEM-1024`, `Camellia-256-GCM`, `ChaCha20-Poly1305`, `SLH-DSA`, `AgilityPolicy` に加え、DS-5x1 4状態外部プロファイル（`gov-pqc-2027`、`fallback: deny`、`external_idp_verify`）を TS・Rust 双方で接続 | [`docs/schemas/crypto-profile-gov-pqc-2027.json`](../schemas/crypto-profile-gov-pqc-2027.json), [`protocol/ds5x1-profile.ts`](../../protocol/ds5x1-profile.ts), [`crates/send-crypto/src/ds5x1_profile.rs`](../../crates/send-crypto/src/ds5x1_profile.rs) |
| **CBOM `CA-INV-02` 完全拡張＆受入れ検査** | CycloneDX 1.6 の決定論的生成（38 アルゴリズム・8 プロトコル・5 鍵資材・4 同梱 PQC ライブラリ）に DS-5x1 `CA-INV-02 (1)〜(7)` 全プロパティを付与し、オフライン受入れ検査 CLI・差分比較を実装 | [`scripts/generate-bom.mjs`](../../scripts/generate-bom.mjs), [`scripts/check-cbom-acceptance.mjs`](../../scripts/check-cbom-acceptance.mjs), [`test/cbom-acceptance.test.mjs`](../../test/cbom-acceptance.test.mjs) |
| **ゼロ知識ライブ暗号監査 & CBOM 突合** | 平文・個人情報を残さない暗号姿勢テレメトリ、TS/Rust `GET /api/delivery/v1/admin/crypto-posture`（JSON / JSONL）、JSONL vs `cbom.cdx.json` 照合 CLI (`audit:reconcile`)。あわせて `ML-DSA-87` `did:jwk` 長 (~4.7KB) 向けに認証 `DID` 上限を 8192 文字へ拡張 | [`worker/crypto-audit.ts`](../../worker/crypto-audit.ts), [`crates/send-relay-core/src/audit.rs`](../../crates/send-relay-core/src/audit.rs), [`scripts/check-live-crypto-audit.mjs`](../../scripts/check-live-crypto-audit.mjs) |
| **DS-5x2 §11.4.4 黒箱適合性試験 CLI** | 任意の HTTP リレーに対し `BB-01`〜`BB-08`（フォールバック拒否・巻き戻し 409・鍵継承・`/auth/session`・ML-DSA COSE & VC 受領証・Blob ACL・無権限 `corp:jp` 拒否）を検証する `npm run conformance:blackbox` | [`scripts/check-conformance-blackbox.mjs`](../../scripts/check-conformance-blackbox.mjs), [`test/conformance-and-audit.test.mjs`](../../test/conformance-and-audit.test.mjs) |
| **g-BizID 階層・権限境界 & 組織運用 CLI** | `corp:jp:<13桁>#<dept>` 正規化、`entry` 拒否 / `member` 代表窓口拒否 / `prime` 許可（TS Worker・Rust Relay）、`.well-known` 複数部署解決、Rust CLI `well-known-init`・`resolve-org`・`watch --quarantine-dir` | [`protocol/alias-normalization.ts`](../../protocol/alias-normalization.ts), [`protocol/findability.ts`](../../protocol/findability.ts), [`crates/send-client/src/main.rs`](../../crates/send-client/src/main.rs), [`test/gbiz-org-identity.test.mjs`](../../test/gbiz-org-identity.test.mjs) |
| **B5: 庁内ネットワーク経路診断 & ガバクラ例** | `ML-DSA-65` `/auth/session`・Manifest・Blob `PUT/GET/DELETE` パススルーを検証する `send-client doctor` および TLS 1.3 + `X25519MLKEM768` Nginx 設定・手順書 | [`crates/send-client/src/lib.rs`](../../crates/send-client/src/lib.rs), [`docs/operations/govcloud-pqc-tls-deployment.md`](../operations/govcloud-pqc-tls-deployment.md), [`deploy/govcloud/nginx-pqc-tls.conf`](../../deploy/govcloud/nginx-pqc-tls.conf) |
| **B6: NIST ACVP クロスランタイム検証** | FIPS 203 (`ML-KEM-1024`) / `X-Wing` / FIPS 204 (`ML-DSA-65`, `ML-DSA-87`) の決定論的ベクトルを TS (`@noble/post-quantum`) と Rust (`ml-kem` / `ml-dsa`) 双方でビット一致検証 | [`test/fixtures/acvp-pqc-vectors.json`](../test/fixtures/acvp-pqc-vectors.json), [`test/acvp-pqc-vectors.test.mjs`](../../test/acvp-pqc-vectors.test.mjs), [`crates/send-crypto/tests/acvp_pqc_vectors.rs`](../../crates/send-crypto/tests/acvp_pqc_vectors.rs) |
| **B7: `CA-KEY-08` RFC 3161/PQC TSA & Stage 2** | DER 形式 `TimeStampReq` 生成・`ML-DSA` PQC タイムスタンプ証跡の付与/検証（TS/Rust）、C2PA 付き OOXML / SD-JWT VC / mdoc CBOR 検査ヘルパ | [`protocol/delivery-receipt.ts`](../../protocol/delivery-receipt.ts), [`crates/send-crypto/src/receipt.rs`](../../crates/send-crypto/src/receipt.rs), [`protocol/sandbox-artifacts.ts`](../../protocol/sandbox-artifacts.ts), [`test/sandbox-stage2-timestamp-artifacts.test.mjs`](../../test/sandbox-stage2-timestamp-artifacts.test.mjs) |

---

## 3. 今後の外部実機・環境依存課題

- **庁内実ネットワーク環境 PoC (`CA-DES-06`)**: 実プロキシ / WAF / TLS インスペクション装置配下でのハイブリッド TLS（`X25519MLKEM768`）と `send-client doctor` 実行確認
- **g-BizID 本番 / 検証 IdP テナント接続**: 実 IdP クライアント登録情報による認可コードフロー結合確認
- **商用・公的 RFC 3161 TSA 連携**: 本実装の PQC COSE タイムスタンプ基盤および DER `TimeStampReq` を外部認証局 TSA エンドポイントへ接続する運用試験
- **Lean 4 再検証**: 本作業環境には `lake` が未導入であるため `.lean` ファイルは未編集であり、CI 環境の `lake build` で 17 モジュールの通過を確認する
