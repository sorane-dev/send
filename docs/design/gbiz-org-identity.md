# g-BizID / 法人番号・組織属性連携 設計書

> **ステータス**: Implemented Baseline（2026-12-19）
> **関連ドキュメント**: [PQC 対応 組織間ファイル交換ロードマップ & ADR](pqc-inter-org-roadmap.md) / [Distributed Document Delivery 設計書](distributed-document-delivery-ja.md) / [DID 名前解決＆表記揺らぎ正規化設計書](did-name-resolution-ja.md) / [DS-5x1 適合表](../security/ds-5x1-conformance.md)

---

## 1. 目的と位置づけ

`.well-known/sorane-send.json` / WebFinger による組織同定を土台として、独自ドメインや公開 Web サーバを持たない民間事業者・地方自治体・委託先とも安全に相互認証しファイル交換できるよう、**g-BizID（OIDC）および法人番号（`corp:jp:<13桁>` / `corp:jp:<13桁>#<dept>`）・法人属性 VC（SD-JWT VC / OID4VP）** を同一の `did:jwk` / `KeyHash` モデル上に接続する。

- **Identity ≠ Alias 原則の維持**: 通信主体とエンドツーエンド暗号鍵の本体は引き続き不変の `did:jwk`（`KeyHash`）に置き、g-BizID・VC は `AliasBindingRecord` に検証済み属性（`idp_verified` / `vc_attested`）を付与する拡張層として位置づける。
- **複数部署モデル**: 組織ドメイン（`resolveOrganizationWellKnown` in [`protocol/findability.ts`](../../protocol/findability.ts)）および法人番号（`parseCorporateAliasKey` / `formatCorporateAliasKey` in [`protocol/alias-normalization.ts`](../../protocol/alias-normalization.ts), [`crates/send-relay-core/src/directory.rs`](../../crates/send-relay-core/src/directory.rs)）の双方で部署別窓口（`#dept`）を正規化・検証する。

---

## 2. 法人・部署アドレス体系と権限モデル

| エイリアス形式 | 用途 | 登録・更新許可主体 | Trust Level |
| :--- | :--- | :--- | :--- |
| `corp:jp:<13桁>` | 法人代表窓口（チェックディジット検証済み13桁） | **g-BizID プライム**（`account_type = "prime"`）または公的法人 VC | `idp_verified` / `vc_attested` |
| `corp:jp:<13桁>#<dept>` | 法人配下の部署・業務窓口（`<dept>`: `^[a-z0-9][a-z0-9_-]{0,62}$`） | **g-BizID プライム**または **g-BizID メンバー** | `idp_verified` / `vc_attested` |

### セキュリティ境界
1. **エントリーアカウント拒否**: `gbizid_account_type` / `account_type = "entry"` は法人バインディングを `403 gbizid_entry_not_allowed` で拒否する（TS Worker [`worker/delivery-relay.ts`](../../worker/delivery-relay.ts) および Rust [`crates/send-relay-bin/src/router.rs`](../../crates/send-relay-bin/src/router.rs)）。
2. **代表窓口へのメンバー昇格防止**: `account_type = "member"` が部署サフィックスなしの代表窓口 `corp:jp:<13桁>` を登録しようとした場合は `403 gbizid_member_requires_department` で拒否する。
3. **AuthZEN / 組織認可・法人番号クレーム突合**: OIDC ID Token の `corporate_number` を検査数字検証付きで正規化し、`oidcOrganizationAliasOwners` / AuthZEN による組織権限および法人番号一致を検証する（不一致・無権限時は `403`）。
4. **暗号アジリティ分離（`gov-pqc-2027` との整合）**: [`docs/schemas/crypto-profile-gov-pqc-2027.json`](../schemas/crypto-profile-gov-pqc-2027.json) の `external_idp_verify` に外部 IdP トークン検証（`RS256` / `ES256`）を隔離し、内部 `did:jwk` / `COSE_Sign1` / `EndpointManifest` への古典フォールバック混入を許さない。
