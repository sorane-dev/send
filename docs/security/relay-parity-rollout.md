# リレー更新と復旧の確認手順

## リリース前の互換性確認

- Node と Rust の直接登録 `/accounts/bind-oidc` で RS256 と ES256 を扱う。発行者ごとに `VC_TRUSTED_ISSUER_JWKS` を指定し、対象の issuer、audience、署名方式、kid、nonce、期限を実 IdP と照合する。複数の署名鍵が対象になる期間は必ず kid を付ける。SSF の署名鍵は `DELIVERY_SSF_RECEIVER` で別に設定する。
- g-BizID の法人窓口は `corp:jp:<法人番号>`、部署は末尾に `#<部署ID>` を付ける。既存の `gbizid:<法人番号>`、所有者未確認、旧レコードで issuer または内部の oidc_subject が欠けているものを抽出する。旧レコードでは無効化イベントとの照合を保証できない。公開を止めた状態で所有者と部署権限を再確認し、再登録して旧名の参照を解除する。法人番号から個人の sub を推定しない。
- `.well-known/sorane-send.json` は署名必須。署名対象は schema、did、key_hash、relays、departments の順に UTF-8 JSON として符号化し、空の一覧と proof を除く。部署 ID は小文字 ASCII の英数字で開始し、以降は英数字とハイフン、下線で全長 63 文字まで。配布前に[共通例](../../test/fixtures/organization-well-known.json)と照合する。ドメインと組織の関係は運用側で別途確認する。
- 受領証の proof.created と validFrom は同一表記、verificationMethod は発行者 DID に `#root` を付ける。独自拡張がある既存証跡は原本を保存したまま事前検証する。組み込みの COSE 時刻証跡を追加する TS 関数 `attachPqcTimestampToReceipt` には再署名用の issuerPrivateJwk と issuerPublicJwk も必要になった。発行者鍵を持たない検証者は次の分離証跡を使う。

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

## 切替リハーサル

```sh
npm run build:site
cargo build --locked -p send-relay-bin -p send-client
node --test test/interop/relay-parity.mjs test/receipt-timestamp.test.mjs
```

ローカルで Node と Rust をそれぞれプロファイル名と JSON 設定で起動する。RS256 と ES256 の模擬 IdP、無効化、SQLite の別ファイルへの復元、同時刻・旧イベント拒否、新しいイベントでの再有効化を確認する。ML-DSA-65 から ML-DSA-87 へ設定を切り替え、設定を戻したときの発行者 DID を照合する。

実環境では次の順に確認する。

1. 書き込みを止め、DB、blob、外部 KMS の鍵バージョン、発行者 DID、ポリシー、SSF の最終受信状態を記録する。秘密鍵をログに残さない。隔離環境に復元し、過去の受領証を旧公開鍵で検証する。
2. 実 IdP で prime の法人登録、member の認可済み部署登録、entry・種別不明・権限外の拒否を確認する。署名鍵の更新、SSF の無効化と再有効化を確認する。
3. 新鍵の DID を信頼先に配布してから切り替える。新規受領証と過去分の検証、組織窓口、隔離環境での診断と監査集計を照合する。異常時は書き込みを止めて旧バージョンと許可済みの鍵設定を戻す。禁止済みの鍵を再有効化しない。
4. DB 復元が必要な場合は、保存後の受領証、配送状態、無効化イベントを突合して再適用し、無効なアカウントが再公開されていないことを確認してから再開する。
