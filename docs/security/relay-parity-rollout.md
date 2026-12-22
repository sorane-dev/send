# リレー更新と復旧の確認手順

## リリース前の互換性確認

- Node と Rust の直接登録 `/accounts/bind-oidc` で RS256 と ES256 を扱う。発行者ごとに `VC_TRUSTED_ISSUER_JWKS` を指定し、対象の issuer、audience、署名方式、kid、nonce、期限を実 IdP と照合する。複数の署名鍵が対象になる期間は必ず kid を付ける。SD-JWT VC 検証は両ランタイムとも ES256・RS256・ML-DSA-65・ML-DSA-87（kid 照合付き）を扱う。Rust リレーは閉域・再現性のため静的にピン留めした `VC_TRUSTED_ISSUER_JWKS` のみを参照する（TS リレーの `VC_TRUSTED_ISSUERS` による動的 JWKS 取得を使う場合も、本番互換運用では `VC_TRUSTED_ISSUER_JWKS` を併用する）。SSF の署名鍵は `DELIVERY_SSF_RECEIVER` で別に設定する。
- g-BizID の法人窓口は `corp:jp:<法人番号>`、部署は末尾に `#<部署ID>` を付ける。既存の `gbizid:<法人番号>`、所有者未確認、旧レコードで issuer または内部の oidc_subject が欠けているものを抽出する。旧レコードでは無効化イベントとの照合を保証できない。公開を止めた状態で所有者と部署権限を再確認し、再登録して旧名の参照を解除する。法人番号から個人の sub を推定しない。
- `.well-known/sorane-send.json` は署名必須。署名対象は schema、did、key_hash、relays、departments の順に UTF-8 JSON として符号化し、空の一覧と proof を除く。部署 ID は小文字 ASCII の英数字で開始し、以降は英数字とハイフン、下線で全長 63 文字まで。配布前に[共通例](../../test/fixtures/organization-well-known.json)と照合する。ドメインと組織の関係は運用側で別途確認する。
- 受領証の proof.created と validFrom は同一表記、verificationMethod は発行者 DID に `#root` を付ける。`/inbox/ack` での新規受領証受付は稼働中の `agilityPolicy`（`gov-pqc-2027` では ES256 拒否）と subject 必須項目を強制する。独自拡張がある既存証跡は原本を保存したまま事前検証する。組み込みの COSE 時刻証跡を追加する TS 関数 `attachPqcTimestampToReceipt` には再署名用の issuerPrivateJwk と issuerPublicJwk も必要になった。発行者鍵を持たない検証者は次の分離証跡を使う。

## RFC 3161 分離証跡

Node と [OpenSSL 3 の ts](https://docs.openssl.org/3.5/man1/openssl-ts/) を用意する。必要なら OPENSSL_BIN に実行ファイルの絶対パスを指定する。
署名済み受領証の発行者 DID と信頼する TSA の CA 証明書は管理者が別経路で確認しておく。

```sh
npm run build
node scripts/receipt-timestamp.mjs --receipt receipt.json --issuer "$ISSUER_DID" \
  --ca tsa-ca.pem --evidence receipt.tsr.json --url "$TSA_HTTPS_URL"
node scripts/receipt-timestamp.mjs --receipt receipt.json --issuer "$ISSUER_DID" \
  --ca tsa-ca.pem --evidence receipt.tsr.json
```

最初のコマンドは受領証の署名確認後、原本バイト列の SHA-384 ダイジェストと nonce を含む要求を HTTPS で送る。
[RFC 3161](https://www.rfc-editor.org/rfc/rfc3161.html) 応答を要求と原本の双方に照合し、検証に成功した場合に要求と応答を新規ファイルに保存する。
URL を省くとオフラインで再検証する。改行や空白も保持する。ローカル試験は一時 CA と RSA 署名の TSA を用いた。
外部 TSA の認証方式、許可ポリシー OID、失効情報、長期保存時の更新、PQC 署名対応は契約先ごとに検証する。この CLI は自動発行経路には組み込んでいない。

## COSE 時刻証跡の検証

検証者は、信頼する TSA の DID を別経路で取得し、TS の `verifyPqcTimestampToken` と
`verifyReceiptTimestampEvidence` の引数に渡す（Rust は `verify_pqc_timestamp_token_with_policy` / `verify_receipt_timestamp_evidence` に `Some(&tsa_did)` と任意の `AgilityPolicy` を渡す）。
省略した場合は検証に失敗する。証跡内の DID をそのまま信頼先に指定しない。
受領証の発行者も期待する DID と照合し、`gen_time` が受領証の `validFrom` 以降であること、および `gov-pqc-2027` 等の厳格ポリシー下では `sha-256` / `ES256` へのダウングレードを拒否することを確認する。時刻は UTC の Z 表記で、秒の小数部は最大 3 桁とする。
COSE 証跡の相互検証では RFC 3161 要求の DER バイト列も照合する。
外部 TSA が発行する CMS 応答の検証には上記の分離証跡 CLI を使う。

## 切替リハーサル

```sh
npm run build:site
cargo build --locked -p send-relay-bin -p send-client
cargo build --locked -p send-crypto --example timestamp_interop
node --test test/interop/relay-parity.mjs test/interop/timestamp.mjs test/receipt-timestamp.test.mjs
```

ローカルで Node と Rust をそれぞれプロファイル名と JSON 設定で起動する。RS256 と ES256 の模擬 IdP、無効化、SQLite の別ファイルへの復元、同時刻・旧イベント拒否、新しいイベントでの再有効化を確認する。ML-DSA-65 から ML-DSA-87 へ設定を切り替え、設定を戻したときの発行者 DID を照合する。

実環境では次の順に確認する。

1. 書き込みを止め、DB、blob、外部 KMS の鍵バージョン、発行者 DID、ポリシー、SSF の最終受信状態を記録する。秘密鍵をログに残さない。隔離環境に復元し、過去の受領証を旧公開鍵で検証する。
2. 実 IdP で prime の法人登録、member の認可済み部署登録、entry・種別不明・権限外の拒否を確認する。署名鍵の更新、SSF の無効化と再有効化を確認する。
3. 新鍵の DID を信頼先に配布してから切り替える。新規受領証と過去分の検証、組織窓口、隔離環境での診断と監査集計を照合する。異常時は書き込みを止めて旧バージョンと許可済みの鍵設定を戻す。禁止済みの鍵を再有効化しない。
4. DB 復元が必要な場合は、保存後の受領証、配送状態、無効化イベントを突合して再適用し、無効なアカウントが再公開されていないことを確認してから再開する。


## 並行配送と復旧の判定

両 relay で 8 件を並行送信し、最初の受領確認後にプロセスを強制終了する。
SQLite の復元後、同じ受領確認を再送して結果を照合し、残り 7 件を並行処理する。
この試験は少数の競合と再起動を対象とする。実運用の転送量、復旧時間、復旧可能な時点は別途測定する。

監査の比較では同じ操作列、保存先、集計期間を指定する。組み込みプロファイルは名前で、
JSON 指定は `custom` として記録するため、後者は設定の版を運用記録にも残す。
SQLite と Worker の保持上限は直近 2,000 件かつ 30 日以内で、期限切れの行は次回の書き込み時に削除する。
ステートレス KVS 構成の集計はプロセス再起動で失われる。
書き込み失敗時も配送処理は継続するため、エラーログを監視し、欠落期間を報告から除く。
