# OpenID4VC（OpenID4VCI / OpenID4VP / HAIP 1.0）適合性試験結果

> English source: [`docs/conformance/openid4vc.md`](openid4vc.md)

2026年12月6日〜7日にかけて、公式 **OIDF Conformance Suite 5.3.5**（リビジョン `246b2c1`）をローカル実行し、合成資格情報と使い捨て証明書を用いて soraneSend の OpenID4VCI / OpenID4VP / HAIP 1.0 適合性を検証した。

## 1. 試験プラン別結果一覧

| Send の役割 | OIDF プランとバリアント | ローカル Plan ID | Suite 結果 |
| :--- | :--- | :--- | :--- |
| OpenID4VCI 1.0 Final / HAIP 1.0 Wallet | `oid4vci-1_0-wallet-haip-test-plan`, `mdoc`, `wallet_initiated` | `ittJVUXQ9H9iB` | 全 23 モジュール `FINISHED/PASSED`（FAPI 11 モジュール含む） |
| OpenID4VP 1.0 Final / HAIP 1.0 Verifier | `oid4vp-1final-verifier-haip-test-plan`, `iso_mdl`, `direct_post.jwt` | `c1Df5ErNQJIZW` | 7 `FINISHED`（3 `PASSED`、4 `REVIEW`・ブラウザー証跡添付） |
| OpenID4VCI 1.0 Final / HAIP 1.0 Wallet | `mdoc`, `wallet_initiated`, `eu.europa.ec.eudi.pid.mdoc.1.jwt.keyattest` | `2deqFQPDiPqgr` | 全 23 モジュール `FINISHED/PASSED`（バッチ発行・暗号化発行含む） |
| OpenID4VCI 1.0 Final / HAIP 1.0 Wallet | `oid4vci-1_0-wallet-haip-test-plan`, `mdoc`, `issuer_initiated`, `by_reference` | `0taIJaI8tW8YL` | 全 23 モジュール `FINISHED/PASSED` |
| OpenID4VCI 1.0 Final / HAIP 1.0 Wallet | `oid4vci-1_0-wallet-haip-test-plan`, `mdoc`, `issuer_initiated`, `by_value` | `fMsJJK39ketrS` | 全 23 モジュール `FINISHED/PASSED` |
| OpenID4VP 1.0 Final / HAIP 1.0 Wallet | `oid4vp-1final-wallet-haip-test-plan`, `iso_mdl`, `eudi_pid`, `direct_post.jwt` | `GlhjokSpsHs1s` | 18 `FINISHED`（8 `PASSED`、10 `REVIEW`） |
| OpenID4VP 1.0 Final / HAIP 1.0 Verifier | `oid4vp-1final-verifier-haip-test-plan`, `sd_jwt_vc`, `direct_post.jwt` | `1gts78kumfHy2` | 14 `FINISHED`（9 `PASSED`、5 `REVIEW`・ブラウザー証跡添付） |

（※上記すべてのプランで **FAILURE / WARNING は 0 件**。）

## 2. 検証範囲の要約

- **OpenID4VCI Wallet**: 即時発行・遅延発行・バッチ発行・暗号化発行・Client Attestation チャレンジ・発行通知・FAPI 拒否系を網羅。受領した mdoc を暗号化 Vault から読み込み元のホルダー鍵への束縛を検証し、別 Chrome 実行（`U31TynxIGrnzA`）でコールバック再利用拒否も確認した。
- **OpenID4VP mdoc Verifier**: 不正な `SessionTranscript`、失効済みステータスリストエントリ、失効済み識別子リストエントリをすべて拒否。正常系 4 モジュールは開始ブラウザーで `Presentation verified` を表示し、別ブラウザーからのアクセスを HTTP 403、リターンコード再利用を HTTP 400 で拒否した。`mdlDS` 証明書拡張の検証も確認済み。
- **OpenID4VP SD-JWT VC Verifier**: 不正な資格情報型、失効ステータス、不正な発行者／ホルダー署名、不正な `sd_hash` / `aud` / `nonce`、期限切れ・未来タイムスタンプの KB-JWT をすべて拒否。
- **再現手順**: Wallet は [`deploy/oid4vci-wallet/README.md`](../../deploy/oid4vci-wallet/README.md)、Verifier は [`docs/design/oid4vp-mdoc-dc-api.md`](../design/oid4vp-mdoc-dc-api.md#oidf-suite-での再現) を参照。EUDI 年齢確認・DC API・非連結性実験の詳細は [EUDI プライバシー検証記録](eudi-privacy-ja.md) を参照。
