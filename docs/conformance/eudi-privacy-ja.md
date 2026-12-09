# EUDI 年齢確認および非連結（Unlinkable）提示の適合性・検証記録

> English source: [`docs/conformance/eudi-privacy.md`](eudi-privacy.md)

Send HTTPS Verifier は EU PID mdoc および EU Proof of Age（年齢証明）アテステーション向けの年齢限定プロファイルを備えている。また、Send Wallet CLI は保持する mdoc に対して発行者の再利用ポリシー（Reuse Policy）を適用し、Longfellow プロファイルおよび合成 BBS CLI は同一の年齢条件をゼロ知識／選択開示で証明する。

## 1. EU 年齢確認プロファイル

`npm ci` と `npm run build` でビルドした後、[HTTPS Verifier](../design/oid4vp-mdoc-dc-api.md#5-oid4vp-10-final--haip-10-の-https-verifier) に以下の追加環境変数を設定する。

| 設定 | 値 |
| :--- | :--- |
| `OID4VP_PURPOSE` | PID（`eu.europa.ec.eudi.pid.1`）は `eudi_age_over_18`、Proof of Age（`eu.europa.ec.av.1`）は `eudi_proof_of_age`。 |
| `OID4VP_RESPONSE_MODE` | リダイレクト方式は `direct_post.jwt`、ブラウザー内経路は `dc_api.jwt`。 |
| `OID4VP_SIGNING_KEY` / `OID4VP_SIGNING_CHAIN` | PKCS#8 PEM 形式の RP アクセス秘密鍵と、リーフ先頭（ルート除く）の WRPAC PEM チェーン。 |
| `OID4VP_REGISTRATION_CERTIFICATE` | RP のコンパクト JWT 登録証明書パス。Send は `format: registration_cert` の `verifier_info` として同梱する。 |
| `OID4VP_IACA_ROOTS` | 信頼リストからエクスポートした承認済み発行者 IACA ルート証明書の PEM バンドル。 |
| `OID4VP_STATUS_ORIGINS` | 発行者ステータスリストの取得を許可する HTTPS オリジン一覧。 |

`POST /sessions` は管理者トークンを必要とし、呼び出し元アプリは検証を開始する同一ブラウザーへセッション Cookie を渡す。DC API では `presentation_uri` を開き、リダイレクト方式では `authorization_request` を Wallet へ渡す。DC API ページは署名付きリクエストを使用し、暗号化レスポンスをブラウザーオリジン・nonce・暗号鍵に束縛する。Verifier は要求した真偽値年齢フラグが `true` の場合のみ受理し、判定結果をブラウザーへ返す。

## 2. Wallet 再利用ポリシー（ETSI TS 119 472-3 / ARF Annex 2）

mdoc Wallet は選択した発行者構成の `credential_metadata.credential_reuse_policy` を読み込み、`arf_annex_ii` に対して発行者の優先設定に従い **Method A（`once_only`）** または **Method B（`limited-time`）** を適用する。

- **Method A（`once_only`）**: レスポンス署名前に永続ローカル台帳へ mdoc を原子的予約する。リトライや並列 Wallet プロセスも同一台帳を共有する。
- **Method B（`limited-time`）**: 証明書に署名された有効期間を強制し、残余期間が設定しきい値に達すると更新プロンプトを表示する。
- 更新プロンプト後は通常の発行 CLI で Vault を補充する。発行者が到達不能かつ選択バッチ内の有効証明書をすべて使い切った場合、`--offline-fallback` 付きで提示 CLI を再実行すると既使用証明書の提示が可能になる（承認前にブラウザー上で連結可能性のリスクを明示表示する）。
- 仕様根拠: [ETSI TS 119 472-3 V1.1.1 §4.2.4](https://www.etsi.org/deliver/etsi_ts/119400_119499/11947203/01.01.01_60/ts_11947203v010101p.pdf#page=12)。

## 3. Longfellow ZKP 検証プロファイル

[Longfellow v0.9 リファレンス Verifier](https://github.com/longfellow-zk/longfellow-zk/tree/v0.9/reference/verifier-service)（上流リビジョン `fe83ec6c4efa5f98bc2439c8b06e5eccd153aca0` をピン留め）を、承認済み年齢発行者の CA ルートおよび v7 単一属性サーキットとともにループバック上で起動する（`-port 127.0.0.1:8888 -cacerts <roots> -circuit_dir <circuits> -vical_url ''`）。

`OID4VP_PURPOSE=eudi_proof_of_age`、`OID4VP_RESPONSE_MODE=dc_api.jwt`、`OID4VP_LONGFELLOW_URL=http://127.0.0.1:8888/zkverify` を設定すると、Send は `mso_mdoc_zk` を要求し、サーキット・証明タイムスタンプ・発行証明書チェーン・厳密な開示クレームを検証したうえで、自身の `SessionTranscript` に対する ZKP 検証をリファレンス Verifier へ委譲する。

暗号統合テストの再現コマンド：

```sh
clang++ -std=c++20 -I "$LF_INSTALL/include" test/fixtures/longfellow-prover.cc \
  "$LF_INSTALL/lib/libmdoc_static.a" -lcrypto -lzstd -o /tmp/send-longfellow-prover

SEND_TEST_LONGFELLOW_SERVER=/path/to/upstream/server \
SEND_TEST_LONGFELLOW_PROVER=/tmp/send-longfellow-prover \
SEND_TEST_LONGFELLOW_CIRCUIT=/path/to/circuits/8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121 \
  node --test --test-name-pattern='Longfellow v7' test/agent-oid4vp-mdoc.test.mjs
```

## 4. 合成 BBS 年齢証明（W3C Data Integrity `bbs-2023`）

BBS CLI は非公開の合成参照値と署名済み年齢ステートメントを含む W3C Data Integrity `bbs-2023` 資格情報を発行する（ホルダー識別子は含まない）。チャレンジは各証明を HTTPS RP オリジン・新規 nonce・有効期限に束縛し、CLI Verifier は発行者 Multikey をピン留めしローカル JSON-LD コンテキストを使用して受理後にチャレンジファイルを使用済みとしてマークする。

```sh
umask 077
node deploy/bbs-age/cli.mjs keygen https://issuer.example issuer-private.json issuer-public.json
node deploy/bbs-age/cli.mjs issue issuer-private.json credential.json

node deploy/bbs-age/cli.mjs challenge https://rp-one.example challenge-a.json
node deploy/bbs-age/cli.mjs challenge https://rp-two.example challenge-b.json

node deploy/bbs-age/cli.mjs derive https://rp-one.example credential.json issuer-public.json challenge-a.json proof-a.json
node deploy/bbs-age/cli.mjs derive https://rp-two.example credential.json issuer-public.json challenge-b.json proof-b.json

node deploy/bbs-age/cli.mjs verify https://rp-one.example proof-a.json issuer-public.json challenge-a.json
node deploy/bbs-age/cli.mjs verify https://rp-two.example proof-b.json issuer-public.json challenge-b.json
```

（※本プロファイルは実験用の合成資格情報向けベースライン BBS であり、EUDI PID 資格情報フォーマットとは独立している。）

## 5. 検証エビデンス

| 試験項目 | 結果 |
| :--- | :--- |
| 合成発行者による HTTPS DC API 経由の EU PID | OpenID4VP 1.0 トランスクリプトベクターに一致。`age_over_18=true` のみ受理し、`false`・生年月日開示・別オリジン・リプレイを拒否。 |
| ARF ポリシーと Vault 再利用制御 | 発行者優先方式の選択、並列・再オープン Vault を跨ぐ原子的予約、バッチ枯渇・明示的オフラインフォールバック・期限付き再利用を検証。 |
| 実 Longfellow v0.9 Prover / Verifier | 同一の合成 EU Proof of Age mdoc から 2 つの異なる証明を生成して受理。別セッション向けに暗号化された証明は拒否。 |
| BBS 合成発行・導出・検証 | 2 つの RP オリジンが同一資格情報から異なる証明を受理。別チャレンジ・別 RP・リプレイ・期限切れチャレンジを拒否し、W3C 公開導出証明ベクターも検証。 |
| OIDF 5.3.5 Verifier 回帰テスト | mdoc プラン `nljabwEtUuhZi`: `PASSED` 3 / `REVIEW` 4。SD-JWT VC プラン `3Pab94UaqrMu7`: `PASSED` 9 / `REVIEW` 5（全 REVIEW にスクリーンショット添付）。 |
| OIDF 5.3.5 Wallet 回帰テスト | mdoc 発行プラン `JrJGMQ8lGSY5e`: **23 `PASSED`**（失敗・警告ゼロ）。 |
