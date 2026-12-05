# soraneSend Android / Kotlin SDK

Kotlin-first SDK for soraneSend (`:send-core` + `:send-android`) backed by a minimal Rust FFI (`crates/send-crypto-ffi`) via UniFFI for X-Wing (ML-KEM-768 + X25519), COSE_Sign1/COSE_Encrypt, chunked AES-256-GCM, and VC receipts.

This SDK and the internal-test app are part of the soraneSend cryptographic
agility working prototype. Use synthetic documents and test credentials on an
evaluation relay. [Validation status](../../README.md#validation-status)

## In-app guide

Open **AI** between **トーク (Chats)** and **ウォレット (Wallet)**. Enter a question
or choose an example to search the bundled Japanese help. The guide accepts
Japanese and common English keywords. Questions and results stay in app memory,
and the guide has no access to chat messages or Wallet data.

## File transfers

The app's Send tab offers file selection and S3 bucket management. The Inbox
lets recipients save an attachment after verification. The Kotlin SDK accepts
a known-size `InputStream` in `SendClient.sendFile` and exposes
`downloadBlobTo` for an `OutputStream`. Write to a temporary destination and
publish the result after the method succeeds.

Use a Node or Cloudflare Worker relay for per-account S3 configuration. The SDK
exposes `storageBuckets`, `registerStorageBucket`, `setDefaultStorageBucket`,
and `disableStorageBucket`. [Storage specification](../../docs/design/custom-s3-storage.md)

## Architecture

- **`crates/send-crypto-ffi`**: Thin UniFFI wrapper over `send-crypto` and `send-types` (pure Rust, no network/DB dependencies) exposing COSE/X-Wing, chunked AES-256-GCM, OID4VP/mdoc verification, and Profile E delegation/HITL crypto.
- **`sdk/android/send-core`**: Kotlin/JVM library implementing HTTP transport (OkHttp), Coroutines API (`SendClient`), 3-tier DID & 2-primitive (`Invite` / `Knock`) × 3-axis Social Graph (`SocialGraph`, `ContactVault` 5-state sync lattice), Profile E delegation & HITL approval (`AgentDelegationBridge`), OID4VP/PKIX (`Oid4vpModels`, `X5ChainVerifier`), SSRF guard (`SsrfGuard`), and `TofuVault`.
- **`sdk/android/send-android`**: Android Library module integrating `EncryptedSharedPreferences` / Android Keystore (`AndroidSendStorage`), NFC physical ID/passport reading, Passkey PRF vault, and JNA `.aar`.

## Reading physical identity documents

On an NFC-enabled Android device, open the **ウォレット (Wallet)** tab, tap **追加 (Add)**, select the document, and enter the access information shown below. Tap **スキャン開始 (Start scan)** and hold the document against the phone's NFC antenna until the card-face preview appears. Cryptographic keys, DIDs, KeyHash, Relay URL, and Trusted IACA Root PEM are kept out of the main Chats/Wallet views and isolated under **設定 ＞ 開発者・暗号詳細**.

| Document | Access information | Fields shown |
| --- | --- | --- |
| Physical My Number Card | Four-digit 券面事項入力補助用暗証番号 (or 14-digit 照合番号B for portrait; plus 4-digit PIN when opting in to EF0001 Individual Number) | Name, date of birth, address, sex, optional portrait, and optional 12-digit Individual Number (opt-in only) |
| Japanese IC driving licence | Four-digit 暗証番号1 (plus 暗証番号2 for portrait), or the explicit option for a licence issued without PINs | Name, date of birth, address, expiry and optional portrait from the common file (DF1/EF01) |
| TD3 electronic passport | The 44 characters of the lower MRZ line on the photo page, including every `<` | Name, date of birth, expiry, sex and nationality from DG1. Dates use the MRZ's YYMMDD format. |

The driving-licence option supports the standalone Japanese IC licence. It shows `?` for external glyphs and reads the common file at issue. Changes recorded in separate files and driving-licence data on a マイナ免許証 are outside this reader's scope. [National Police Agency IC licence specification](https://www.npa.go.jp/laws/notification/koutuu/menkyo/menkyo20240719_145.pdf)

To read the face image together with the basic fields in one NFC session, select **顔写真を読み取る**.

- **Physical My Number Card** uses 照合番号B (14 digits) for basic attributes and the card-front portrait. Reading the 12-digit Individual Number (`EF0001`) is **opt-in only** for statutory submission workflows and requires the 4-digit 券面事項入力補助用暗証番号. [Digital Agency card access controls](https://www.digital.go.jp/assets/contents/node/basic_page/field_ref_resources/3f10dd8b-8c2a-4585-9cdc-674ad2112731/643944ee/20251010_policies_mynumber_private-business_outline_01.pdf#page=5)
- **Japanese IC driving licence** uses the two four-digit PINs for the text and photo reads. For a card issued without PINs, select the existing no-PIN option. The reader confirms the card's public PIN setting before using either default code. [National Police Agency IC licence specification](https://www.npa.go.jp/laws/notification/koutuu/menkyo/menkyo20240719_145.pdf)

Portraits use JPEG 2000 and are decoded locally with JP2ForAndroid. Card access attempts are limited to one submission per key during each foreground NFC read. [JP2ForAndroid](https://github.com/ThalesGroup/JP2ForAndroid)

For passports the reader uses MRZ-based PACE when supported and BAC for legacy chips without EF.CardAccess. The Android NFC transport calls the Rust reader via UniFFI, using the MIT-licensed passauf library for PACE, BAC, and secure messaging. The reader checks DG1 access fields against the printed MRZ and enables BAC only when the chip explicitly reports EF.CardAccess absent. This build supports PACE GM and IM on passauf-supported domain parameters. The source snapshot and its build changes are recorded in crates/vendor/passauf/SORANE.md. License notices for passauf and its added Rust dependencies are bundled with the app. [ICAO Doc 9303](https://www.icao.int/publications/doc-series/doc-9303) · [Pinned passauf source](https://github.com/aveao/passauf/tree/7aef94fc8c9d2929c834586db61c98088aed3a1c)

The app displays unlocked card faces in a screenshot-protected (`FLAG_SECURE`) dialog and clears decrypted data from memory on dismissal or when the activity moves to the background (`ON_PAUSE`). Reading the chip does not verify the issuer's signature, establish the holder's identity, or produce a verifiable credential.

### Saving card visuals and selective disclosure with a passkey

After reading a card, tap **Passkey暗号化して保存**. On first use, create and verify a PRF-capable passkey when prompted. Saved documents appear as locked card silhouettes in the **ウォレット** tab; tapping a card authenticates via Passkey to reveal the stylized card face (with front/back flip and masked-by-default Individual Number reveal for My Number Card) or selectively disclose user-checked fields inside a chat thread.

Local storage eligibility follows a hybrid policy (`PhysicalCardImportPolicy`):

- **IC driving licence** and **electronic passport**: open for local encrypted import to all users.
- **Physical My Number Card**: local saving is enabled automatically when the device lacks Android 12+ / StrongBox (e.g. limited-function mode / 機能限定版), when the card holder is under 15, when the card's 4-digit input-support PIN is disabled or locked (e.g. face-auth My Number Card), or when explicitly opting in to store the 12-digit Individual Number for statutory submission scenarios not covered by カード代替電磁的記録. Otherwise, the app recommends Android My Number Card (カード代替電磁的記録) and requires explicit confirmation before saving locally.

The Android app evaluates a vault-specific WebAuthn PRF input and derives an AES-256-GCM key using HKDF-SHA-256 (`SPV1`/`SPV2`/`SPV3`, backward compatible). Each write uses a fresh KDF salt and GCM nonce. The app persists only the encrypted vault file, envelope parameters, passkey credential ID, and a non-PII card-type index in its private no-backup directory. It does not persist PRF output, keys, or PINs, and only sends user-checked claims in E2EE thread messages upon explicit selective disclosure. Losing access to the passkey prevents recovery of the saved cards. [WebAuthn PRF](https://www.w3.org/TR/webauthn-3/#prf-extension)

The passkey RP ID is `send.sorane.dev`. In the site build environment set `SEND_ANDROID_SIGNING_CERT_SHA256` to the colon-delimited SHA-256 fingerprint of the certificate signing the distributed APK. Multiple trusted fingerprints can be listed with commas. Then `npm run build:site` generates `dist/.well-known/assetlinks.json` for `dev.sorane.send`. For Play-distributed builds, use the app signing certificate from Play. Use only trusted signing keys on the production domain. After deploying, check that the association URL returns HTTP 200 and JSON. Photo saving requires both the association and a credential provider that returns a 32-byte PRF result. [Android Digital Asset Links prerequisites](https://developer.android.com/identity/credential-manager/prerequisites)

### Saving passport chip data

With **旅券データをローカル控えとして保存** selected, the reader collects the original DG1, DG2,
EF.SOD, and the other LDS1 groups listed by EF.SOD, including DG14 and DG15 when
present. DG3 and DG4 have separate biometric access requirements and are excluded.
It checks each acquired data group's digest against EF.SOD. Issuer validation
requires verifying the CMS signature and building a trusted CSCA certificate
chain. The reader retains the original bytes for that purpose.

Tap **Passkey暗号化して保存** to store one passport in the same passkey-protected
local vault. The encrypted payload preserves a versioned CBOR map with `version`,
`sod` and `data_groups` keyed by integer DG number. Open or delete the record from
the unlocked Wallet. If the saved passport fails its data-group integrity checks,
the Wallet keeps other cards accessible and offers to rescan or delete the
passport record.
The passport record stores chip evidence for future credential issuance. The
APTITUDE PhotoID mdoc profile requires an issuer-signed Mobile Security Object
and a wallet device key binding. [APTITUDE DTC profile](https://aptitude-consortium.github.io/aptitude-eudi-wallet-specs/v202609.8/rulebook/wp3/dtc-rulebook/)

## Regenerating Kotlin UniFFI Bindings

```bash
cargo build -p send-crypto-ffi
cargo run -p send-crypto-ffi --bin uniffi-bindgen generate \
  --library target/debug/libsend_crypto_ffi.so \
  --language kotlin \
  --out-dir sdk/android/send-core/src/main/kotlin
```

## Building Android Native Libraries (`.so`)

Install `cargo-ndk` and Android Rust targets:

```bash
cargo install cargo-ndk
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
```

Build `jniLibs` into `send-android`:

```bash
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o sdk/android/send-android/src/main/jniLibs \
  build --release -p send-crypto-ffi
```

## Running Tests

```bash
cargo test -p send-crypto-ffi
cargo build -p send-crypto-ffi
cd sdk/android && gradle :send-core:test
```

Run the physical document tests with `gradle :send-android:testDebugUnitTest`. These exercise scripted card responses on the JVM. Reading the three physical document types requires NFC-capable Android hardware.

## Google Play beta

The Play listing name is **soraneSend**, the package is `dev.sorane.send`, and the default listing language is Japanese (`ja-JP`). Select Japan as the country for closed testing and use email lists or Google Groups for invited testers. Internal testing does not enforce country restrictions. [Google Play testing tracks](https://support.google.com/googleplay/android-developer/answer/9845334)

The release App Bundle targets Android 16 (API 36), supports ARM64, ARMv7 and x86-64 and uses the HTTPS public evaluation relay by default. Build the three Rust libraries as shown above, then supply the paths to the dedicated PKCS#12 upload key and its password file. Keep both outside source control. The key alias is `soranesend-upload`.

```bash
export SEND_ANDROID_UPLOAD_KEYSTORE=/absolute/path/to/soranesend-upload.p12
export SEND_ANDROID_UPLOAD_PASSWORD_FILE=/absolute/path/to/upload-password
gradle :send-android:testDebugUnitTest :app:bundleRelease \
  -PsendVersionCode=10 -PsendVersionName=0.1.0-beta.10
bundletool dump config --bundle=app/build/outputs/bundle/release/app-release.aab
```

The signed bundle is `app/build/outputs/bundle/release/app-release.aab`. Increase the version code for each subsequent Play upload. Check for `PAGE_ALIGNMENT_16K` in BundleConfig and 16 KB ELF load alignment for all 64-bit shared libraries. [Android 16 target requirement](https://developer.android.com/google/play/requirements/target-sdk) · [16 KB page sizes](https://developer.android.com/guide/practices/page-sizes)

The privacy policy is generated at `/android/privacy/` by the site build. Use `https://send.sorane.dev/android/privacy/` in Play Console once it is publicly reachable. For Play-installed builds, use the **Play app signing certificate** SHA-256 fingerprint in `SEND_ANDROID_SIGNING_CERT_SHA256`. The upload certificate signs the App Bundle before it is sent to Play. Once the association endpoint is deployed, check real passkey enrollment, encrypted portrait save and reopen on a Play-installed build.

### Internal releases from GitHub Actions

Run [Android internal release](../../.github/workflows/android-play-release.yml)
on `main`. Enter the next unused Android version code and the release name.
Enable **Publish** to publish to the existing internal testing track. With
**Publish** cleared, the workflow tests, signs, and validates the AAB and checks
read access to the internal track without uploading or publishing a release.

```bash
gh workflow run android-play-release.yml --ref main \
  -f version_code=11 -f version_name=0.1.0-beta.11 -f publish=true
```

Set up the `play-internal` GitHub environment once:

| Setting | Value |
| --- | --- |
| Secret `PLAY_UPLOAD_KEYSTORE_BASE64` | Base64 of the registered Play upload PKCS#12 |
| Secret `PLAY_UPLOAD_KEYSTORE_PASSWORD` | Password for the upload keystore |
| Variable `PLAY_WORKLOAD_IDENTITY_PROVIDER` | Full Google Cloud Workload Identity Provider resource name |
| Variable `PLAY_SERVICE_ACCOUNT` | Email of the service account dedicated to publishing Send internal releases |

Enable the Google Play Developer API and IAM Service Account Credentials API
in the Google Cloud project used for releases. Configure a GitHub OIDC Workload
Identity Provider constrained to the immutable GitHub repository ID
`1480345737`, the `main` ref, this workflow, and the `play-internal` environment.
Grant the mapped identity `roles/iam.workloadIdentityUser` on the release
service account. In Play Console, grant that service account **View app
information** and **Release apps to testing tracks** for `dev.sorane.send`.
[Google Play API setup](https://developers.google.com/android-publisher/getting_started) ·
[GitHub Actions federation](https://github.com/google-github-actions/auth#indirect-wif)

The workflow checks the manifest and signature and retains the SHA-256
checksum and source commit as a run artifact. The signed AAB stays on the
runner for upload to Play. The publish step resolves the
existing internal track, checks the digest reported by Play, and reports
distribution only when Play returns the published state. If Play has accepted
an edit but is still processing the release, check its status before retrying.

### English listing draft

The [brand PNG](branding/sorane-send-512.png) and [editable logo](branding/sorane-send.svg) use a rounded blue tile. The Android adaptive launcher icon places the envelope over a solid blue background that fills the launcher mask. Use the [full-square Play icon](branding/play-icon-512.png) for the store listing. Google Play applies its own corner radius to that listing asset.

**Short description**

Evaluate encrypted document delivery and on-device NFC document reading.

**Full description**

soraneSend is a working prototype for cryptographic agility. Use test keys and
synthetic files to evaluate encrypted messaging, verified attachment downloads,
and per-account S3 storage. Use evaluation credentials for the NFC data-handling
flow. The app reads supported Japanese My Number Cards, standalone IC driving
licences, and electronic passports on NFC-capable devices. Selected portraits
or passport chip data can be encrypted and saved on the device using a passkey.
The app does not send data read from identity documents to the delivery relay.

### Japanese listing draft

**Short description**

暗号化文書の送受信とIC書類の端末内読み取りを評価する試作アプリ。

**Full description**

soraneSend は、暗号アジリティーを検証する working prototype です。文書配信の評価には合成ファイルとテスト鍵を使ってください。NFC 対応端末では、物理マイナンバーカード、従来の IC 運転免許証、IC パスポートを読み取れます。マイナンバーカードと運転免許証の顔写真は、利用者が選んだ場合にパスキーを使って端末内に暗号化保存できます。旅券のICチップから読み取った顔写真や発行者署名などの旅券データも、利用者が選んだ場合に端末内に暗号化保存できます。読み取った書類情報は、文書配信用のリレーへ送信されません。

## OID4VP / Multipaz Wallet Interoperability (W3C Digital Credentials API)

The `:app` sample includes end-to-end OID4VP wiring (`Send` tab request builder, `CredentialManager` `GetDigitalCredentialOption` presenter, and `Inbox` `Verify mdoc` verifier) backed by `crates/send-crypto/src/mdoc.rs`.

- **Origin & `client_id`**: Copy the app's `android:apk-key-hash:...` origin from the **Identity** tab when testing `openid4vp-v1-unsigned` requests so `OpenID4VPHandover` matches the OS-verified caller origin.
- **Trusted IACA Root**: Paste the Wallet's test IACA root certificate PEM into **Identity → Trusted IACA Root PEM** before verifying `oid4vp.response`.
- See [docs/design/oid4vp-mdoc-dc-api.md](../../docs/design/oid4vp-mdoc-dc-api.md) for `jwkThumbprint`, `StatutoryBasis`, and platform limitations.
