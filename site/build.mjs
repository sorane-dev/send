// SPDX-License-Identifier: MIT OR Apache-2.0
import { copyFile, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';

const root = new URL('../', import.meta.url);
const repository = 'https://github.com/sorane-dev/send';
const schemas = 'docs/schemas/';
const openapi = JSON.parse(await readFile(new URL(schemas + 'delivery-relay-v1.openapi.json', root), 'utf8'));
const base = openapi.servers[0].url;
const localBase = 'http://localhost:8080' + base;
const escape = (text) => String(text).replaceAll('&', '&amp;').replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;').replaceAll('"', '&quot;');

function page(title, description, content, current = '') {
  const nav = (path, label) => `<a href="${path}"${current === path ? ' aria-current="page"' : ''}>${label}</a>`;
  return `<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="${escape(description)}">
  <title>${escape(title)}</title>
  <link rel="stylesheet" href="/assets/site.css">
</head>
<body>
  <a class="skip" href="#main">本文へ移動</a>
  <header class="site-head"><div class="shell header-inner">
    <a class="brand" href="/"><span class="mark" aria-hidden="true">S</span> Sorane Send</a>
    <nav aria-label="メインメニュー">
      ${nav('/app/', 'Web クライアント')}
      ${nav('/developers/', '開発者ガイド')}
      ${nav('/developers/phase4/', 'Phase 4 統合ガイド')}
      ${nav('/developers/reference/', 'API リファレンス')}
      <a href="${repository}">GitHub</a>
    </nav>
  </div></header>
  ${content}
  <footer class="site-foot"><div class="shell footer-inner">
    <small>Sorane Send</small>
    <nav aria-label="関連資料">
      <a href="${repository}/blob/main/docs/design/distributed-document-delivery.md">プロトコル設計</a>
      <a href="${repository}/blob/main/docs/formal/delivery/README.md">Lean 4 形式検証</a>
      <a href="${repository}#origin-and-license">ライセンス</a>
    </nav>
  </div></footer>
</body>
</html>
`;
}

const home = page('Sorane Send — 暗号化した文書を、宛先へ。', 'Sorane Send は暗号化した文書・大容量データ・リアルタイム通知・WebRTC シグナリングを届ける分散型の配信基盤です。', `
  <main id="main">
    <section class="hero"><div class="shell hero-inner">
      <div>
        <h1>暗号化した文書を、<br>宛先へ。</h1>
        <p class="intro">Sorane Send は、COSE Sign-then-Encrypt（PQC X-Wing）による文書・大容量データ・WebSocket リアルタイム通知・WebRTC シグナリングに使える分散型配信基盤です。構成に応じて、外部の本人確認と連携できます。</p>
        <div class="actions">
          <a class="button" href="/developers/">開発者ガイド</a>
          <a class="button secondary" href="/developers/phase4/">Phase 4 統合ガイド</a>
          <a class="button secondary" href="${repository}">GitHub</a>
        </div>
      </div>
      <figure class="flow">
        <figcaption>文書・データが届くまで</figcaption>
        <ol>
          <li><strong>送信側</strong><span>宛先の鍵で COSE 暗号化（512 KiB 超は S3 直接 PUT）</span></li>
          <li class="relay"><strong>Send リレー</strong><span>ゼロ知識で封筒・着信通知・証跡 VC を処理</span></li>
          <li><strong>受信側</strong><span>手元の鍵で復号し、受領証明 VC を返却</span></li>
        </ol>
      </figure>
    </div></section>
    <section class="section"><div class="shell">
      <h2>アプリに分散配信を組み込む</h2>
      <div class="columns">
        <article><h3>Core + Optional Profiles</h3><p>最小構成の COSE 配送・S3 Presign から始め、Directory・WebSocket/WebRTC・eDelivery VC・OID4VP を必要な層だけ組み込めます。</p></article>
        <article><h3>512 KiB ワンショット &amp; GB 級 S3</h3><p>512 KiB 以下は生バイナリ COSE で 1 発送信、大容量は Worker 非経由の S3 Presign / 2 パス定数メモリ Multipart で安全に配送します。</p></article>
        <article><h3>Push / Pull 両対応 &amp; OID4VP</h3><p>決まった窓口への Push と、送信者 S3 から本人確認（OID4VP）後に渡す Pull 配布の両方を同一プロトコルで扱えます。</p></article>
      </div>
    </div></section>
    <section class="section endpoint"><div class="shell">
      <div><h2>開発を始める</h2><p><a href="/developers/">ローカルリレーで合成文書の送受信を試す</a> · <a href="/developers/phase4/">他プロジェクト向け Phase 4 統合ガイド</a></p></div>
      <p><a href="/developers/reference/">API リファレンス</a></p>
    </div></section>
  </main>`, '/');

const guide = page('開発者ガイド | Sorane Send', '合成データで Sorane Send の送受信と受領確認を試します。', `
  <main id="main" class="shell">
    <header class="doc-head">
      <h1>開発者ガイド</h1>
      <p>Node.js 22 でローカルリレーを起動し、合成文書を送信して受領確認まで実行します。他プロジェクトからの本格的な組み込み（Web・モバイル・S3 Presign/Pull・WebSocket/WebRTC・OID4VCI/OID4VP）は <a href="/developers/phase4/">Phase 4 統合ガイド</a> を参照してください。</p>
    </header>
    <div class="doc">
      <section>
        <h2>ローカルリレーを起動する</h2>
        <pre><code>git clone ${repository}.git
cd send
npm ci
npm run build
npm start</code></pre>
        <p>リレーは既定で <code>http://localhost:8080</code> を使います。</p>
      </section>
      <section>
        <h2>サンプル文書を送受信する</h2>
        <p>別のターミナルで、同じリポジトリから実行します。</p>
        <pre><code>node examples/quickstart.mjs</code></pre>
        <ol class="steps">
          <li>受信者の署名付き Manifest を登録し、取得して検証します。</li>
          <li>文書を暗号化し、リレー経由で受信者の Inbox に届けます。</li>
          <li>受信者の鍵で Inbox を取得し、文書を復号して受領を通知します。</li>
        </ol>
        <p><a href="${repository}/blob/main/examples/quickstart.mjs">サンプルコードを読む</a></p>
      </section>
      <section>
        <h2>アプリから接続する</h2>
        <p>本番リレーのベース URL は <code>https://send.sorane.dev${base}</code>、ローカルリレーは <code>${localBase}</code> です。接続先はアプリの設定か、宛先の署名付き Manifest で指定します。</p>
        <p>Inbox・Blob 取得や受領確認では鍵の所有証明（<code>GET /challenge</code> → <code>COSE_Sign1</code> 署名、大容量 PQC 署名は <code>POST /auth/session</code> で短命 Bearer トークン交換）が必要です。</p>
        <p><a href="/developers/phase4/">Phase 4 統合ガイド（他プロジェクト向け実装仕様）へ</a> · <a href="/developers/reference/">API リファレンスへ</a></p>
      </section>
      <section>
        <h2>リレーを運用する</h2>
        <p>Cloudflare Workers（DO SQLite + R2）、SQLite コンテナ（ガバメントクラウド対応）、Firebase（Firestore）の 3 アダプタが同一契約で動作します。</p>
        <p><a href="${repository}#local-development">起動方法と永続化の設定</a></p>
      </section>
    </div>
  </main>`, '/developers/');

const phase4Guide = page('Phase 4 統合ガイド | Sorane Send', 'Sorane Send の配信、通知、受領証、本人確認を外部システムに組み込むためのガイド。', `
  <main id="main" class="shell">
    <header class="doc-head">
      <h1>Phase 4 統合ガイド（他プロジェクト向け実装仕様）</h1>
      <p>Web / モバイル / 業務システム / ウォレットなど他プロジェクトが Sorane Send をクライアント・ゲートウェイとして実装するためのプロトコル契約と実装の範囲を説明します。以下の API は TypeScript リレーを基準とします。S3 署名 URL、外部通知、本人確認の利用可否は配備設定に依存します。</p>
      <p><a href="/developers/spec/delivery-protocol-v2.schema.json">Protocol JSON Schema</a> · <a href="/developers/spec/delivery-relay-v1.openapi.json">Relay OpenAPI 3.1</a> · <a href="${repository}/blob/main/docs/formal/delivery/README.md">Lean 4 形式検証スイート</a></p>
    </header>
    <div class="doc">
      <section>
        <h2>1. Core と Optional Profiles（段階導入の指針）</h2>
        <p>外部プロジェクトはまず <strong>Core</strong> のみ実装して相互運用でき、要件に応じて Profile A〜D を独立に追加できます。</p>
        <table>
          <thead><tr><th>層</th><th>対象機能</th><th>主なエンドポイント / ペイロード</th></tr></thead>
          <tbody>
            <tr><td><strong>Core（必須）</strong></td><td>鍵ベース DID（<code>did:jwk</code>）・署名付き Manifest・COSE Sign-then-Encrypt（PQC X-Wing / 512 KiB ワンショット）・Inbox・S3 Presign/Multipart Blob（Push / Pull）</td><td><code>/challenge</code>, <code>/auth/session</code>, <code>/manifests/*</code>, <code>/submit</code>, <code>/inbox</code>, <code>/inbox/ack</code>, <code>/blobs/*</code></td></tr>
            <tr><td><strong>Profile A: Directory</strong></td><td>公開・テナント限定 Blind エイリアス解決・OIDC/VC バインディング・TOFU Vault</td><td><code>/aliases/bind</code>, <code>/aliases/resolve</code>（旧 <code>/accounts/*</code> は非推奨）</td></tr>
            <tr><td><strong>Profile B: Realtime &amp; Signaling</strong></td><td>DO WebSocket Hibernation 生バイナリ COSE・SSE フォールバック・Web Push / CloudEvents Webhook・WebRTC シグナリング</td><td><code>/inbox/stream</code>, <code>/inbox/ephemeral</code>, <code>/notifications/subscriptions</code>, <code>webrtc.*</code></td></tr>
            <tr><td><strong>Profile C: eDelivery &amp; Workflow</strong></td><td>3 層送達証跡 VC（受付・引渡・受領）および審査ステータス遷移を伴う行政・業務スレッド専用 API</td><td><code>/receipts/:envelope_id</code>, <code>/threads*</code></td></tr>
            <tr><td><strong>Profile D: Identity Authz</strong></td><td>OID4VCI（VC 交付）および OID4VP（本人確認済みユーザー限定の Pull データアクセス・Push 窓口書込認可）</td><td><code>oid4vci.*</code>, <code>oid4vp.*</code>, <code>submission_policy.require_oid4vp</code>, <code>x-delivery-oid4vp</code></td></tr>
            <tr><td><strong>Profile E: Agent Delegation &amp; Audit</strong></td><td>AI エージェント代理権限 VC（スコープ縮小・Manifest <code>seq++</code> 即時失効）・Passkey HITL 承認副署・<code>ActorClaim</code>・改ざん検知監査チェーン v2・MCP/CLI/Skills</td><td><code>/auth/session</code> (delegated), <code>AgentDelegationCredential</code>, <code>ApprovalAttestation</code>, <code>agent.approval.*</code></td></tr>
          </tbody>
        </table>
      </section>

      <section>
        <h2>2. 3 段階ペイロード配信と Push / Pull 両対応（Core）</h2>
        <p>封筒とバイナリはサイズと用途に応じて 3 段階で自動切替します（<code>deliverPayloadAdaptive</code> / <code>uploadEncryptedBlobChunksViaMultipart</code> / <code>downloadBlobFromRef</code>）。</p>
        <table>
          <thead><tr><th>圧縮後サイズ</th><th>推奨経路</th><th>暗号・フォーマット仕様</th></tr></thead>
          <tbody>
            <tr><td><code>&lt;= 512 KiB</code></td><td><strong>COSE ワンショット</strong>（<code>POST /submit</code> または WS バイナリフレーム）</td><td>HTTP バイナリ送信は <code>Content-Type: application/cose</code> + <code>x-delivery-recipient-bucket</code>（Base64URL 膨張ゼロ）。JSON <code>sdd1:</code> 送信時はリレーが <code>SHA-256(cose_bytes) === envelope_id</code> を強制検証（不一致は <code>400 envelope_hash_mismatch</code>）。QR/Dead Drop 縮退時は <code>&lt;= 64 KiB</code>。</td></tr>
            <tr><td><code>&gt; 512 KiB</code> かつ <code>&lt; 10 MiB</code></td><td><strong>単発 S3 Presigned PUT</strong>（<code>POST /blobs/presign-upload</code>）</td><td>12-byte <code>blob_iv</code> による単一 <code>AES-256-GCM</code>。Worker を経由せず S3/R2 へ直接 PUT し、封筒には <code>BlobRef</code> のみ格納。</td></tr>
            <tr><td><code>&gt;= 10 MiB</code></td><td><strong>2 パス定数メモリ Multipart + チャンク AEAD</strong>（<code>/blobs/multipart/*</code>）</td><td>固定チャンク（5 MiB〜16 MiB）ごとに IV = <code>blob_iv_prefix(8B) || chunk_index(4B BE)</code>、AAD = <code>CBOR(["sorane.blob.chunk.v1", doc_id, chunk_index, is_last])</code> で暗号化。<code>Blob</code> / <code>File</code> またはストリームファクトリを渡すと Pass 1 で <code>blob_id</code> 算出、Pass 2 で最大 <code>concurrency</code>（既定 3）並列 PUT → <code>part_number</code> 昇順ソートして <code>complete</code>。</td></tr>
          </tbody>
        </table>

        <h3>受信者ホスト型（Push）と送信者ホスト型（Pull / <code>blob_url</code>）</h3>
        <ul>
          <li><strong>受信者ホスト型（Push / 窓口受付）</strong>: 受信者 Manifest のリレーに対し <code>POST /blobs/presign-upload</code>（<code>recipients</code> に受信者バケット配列を明示）で直接 PUT。受信側は <code>GET /blobs/:id/presign-download</code>（または鍵署名付きフォールバック <code>GET /blobs/:id</code>）で取得し、<code>POST /inbox/ack</code> 時に参照カウント 0 で自動削除。</li>
          <li><strong>送信者ホスト型（Pull / データセット配布）</strong>: 送信者が自前 S3 等に暗号化 Blob を置き、<code>BlobRef</code> に <code>hosting_mode: "sender_hosted"</code> と短命 HTTPS <code>blob_url</code> を入れて COSE 封筒で伝達。受信クライアントは <code>downloadBlobFromRef</code> を使用し、未確認送信者からの自動フェッチを遮断（<code>BlobQuarantinedError</code>）・<code>https:</code> かつ非プライベート IP 検証・<code>SHA-256 === blob_id</code> 照合を行う。送信者側の削除は受信者から返る <code>RecipientReceiptCredential</code> 確認後＋ S3 ライフサイクル TTL で実施。</li>
        </ul>
        <pre><code>import {
  deliverPayloadAdaptive,
  downloadBlobFromRef,
  uploadEncryptedBlobChunksViaMultipart,
} from '@sorane-dev/send/protocol/delivery-client.js';

// 1) ブラウザ File / Blob を 2 パス定数メモリ・3 並列で Multipart アップロード
const blobRef = await uploadEncryptedBlobChunksViaMultipart(
  relay,
  fileBlob, // Blob / File または () =&gt; AsyncIterable&lt;Uint8Array&gt;
  { docId: 'dataset-2026', filename: fileBlob.name, mimeType: fileBlob.type, totalPlainBytesEstimate: fileBlob.size },
  { auth: senderAuth, recipientBuckets: [recipientBucket], concurrency: 3 },
);

// 2) 受信側：Push / Pull を透過的に取得（未確認送信者の blob_url はネットワーク未アクセスで検疫拒否）
const encryptedBytes = await downloadBlobFromRef(relays, opened.payload.blob_ref, {
  auth: recipientAuth,
  policy: { quarantine_unknown_senders: true, min_trust_level: 'idp_verified' },
  senderTrustLevel: resolvedSender.trust_level,
});</code></pre>
      </section>

      <section>
        <h2>3. リアルタイム着信・WebSocket（DO Hibernation）・WebRTC シグナリング（Profile B）</h2>
        <h3>WebSocket 接続とバイナリフレーム規約（<code>GET /api/delivery/v1/inbox/stream</code>）</h3>
        <ol class="steps">
          <li><code>Upgrade: websocket</code> で接続します。<strong>URL クエリへのトークン付与（<code>?access_token=</code> / <code>?token=</code>）は厳格禁止</strong>（<code>400 ws_query_token_forbidden</code>）。</li>
          <li>ブラウザ等カスタムヘッダを送れないクライアントは、接続直後の初回テキストフレームでチャレンジ署名を送信します：
            <pre><code>{"type":"auth","did":"did:jwk:...","nonce":"&lt;GET /challenge&gt;","sig":"&lt;base64url COSE_Sign1&gt;"}</code></pre>
          </li>
          <li>リレーから <code>{"type":"auth_ok","bucket":"&lt;64hex&gt;"}</code> を受領後、バイナリフレーム <code>[32-byte recipient_bucket || raw COSE_Encrypt bytes (&lt;= 512 KiB)]</code> を送受信します。</li>
          <li>WebSocket 非対応ノード（Firebase Functions 等）では自動的に SSE（<code>text/event-stream</code>）または HTTP <code>POST /api/delivery/v1/inbox/ephemeral</code> へフォールバックします。</li>
        </ol>

        <h3>WebRTC 通話・P2P シグナリング（<code>webrtc.*</code>）</h3>
        <ul>
          <li><strong>端緒（<code>webrtc.offer</code>）</strong>: 相手がアプリを閉じていても確実に鳴動させるため、<code>POST /submit</code>＋ Web Push（VAPID）で配送。SDP 内の DTLS フィンガープリントごと COSE 署名＆External AAD（<code>call_id</code> 含む）で保護するため、リレーによる通話 MITM は不可能。</li>
          <li><strong>後続交換（<code>webrtc.answer</code> / <code>webrtc.ice</code> / <code>webrtc.bye</code>）</strong>: 30 日保存の Inbox へ溜めず、WebSocket バイナリフレームまたは <code>POST /inbox/ephemeral</code> で非永続中継。<code>DeliveryPayload.expires_at</code>（例: 発行から 60 秒）で古いシグナリング・リプレイを破棄。</li>
          <li><strong>IP 秘匿モード</strong>: ペアワイズ DID 等で通信元 IP を隠したい場合は、クライアント側で <code>RTCPeerConnection({ iceTransportPolicy: 'relay', iceServers: [...] })</code> を選択。</li>
        </ul>

        <h3>受信箱のページング</h3>
        <p><code>GET /inbox</code> は時刻と封筒 ID の順で最大 8 件を返します。同じ <code>since</code> とレスポンスの <code>next_cursor</code> を <code>cursor</code> に渡し、ページごとに認証します。Worker のチャレンジ発行と封筒投入が受付予算を超えると <code>429 rate_limit_exceeded</code> を返します。受信箱は 256 件が上限です。</p>
        <h3>Web Push / CloudEvents Webhook 通知購読</h3>
        <ul>
          <li><code>POST /api/delivery/v1/notifications/subscriptions</code> に <code>channel: "web_push" | "webhook" | "email_gateway"</code> を登録。</li>
          <li>全チャネルの宛先は運用者が <code>DELIVERY_NOTIFICATION_HOSTS</code> に指定した HTTPS ホストに限定します。登録時と送信時に確認し、リダイレクトは拒否します。未設定時は外部通知を送信しません。購読上限は 1 バケットあたり 8 件です。</li>
          <li>メール通知が必要な場合はリレー本体に SMTP を置かず、CloudEvents Webhook を購読する外部ゲートウェイとして実装します。</li>
        </ul>
      </section>

      <section>
        <h2>4. eDelivery 3 層証跡 VC と業務スレッド（Profile C）</h2>
        <ol class="steps">
          <li><strong>送信受付証明 VC（<code>SubmissionReceiptCredential</code>）</strong>: <code>POST /submit</code> が <code>SHA-256(cose_bytes) === envelope_id</code> を検証・受理した時点でリレーが署名発行。</li>
          <li><strong>引渡証明 VC（<code>RelayDeliveryReceiptCredential</code>）</strong>: <code>POST /inbox/ack</code> で認証済み受信箱から実際に削除した封筒だけにリレーが署名発行。</li>
          <li><strong>受領証明 VC（<code>RecipientReceiptCredential</code>）</strong>: 受信者が平文復号・<code>doc_sha256</code> 検証後に署名し、<code>POST /inbox/ack</code> の <code>recipient_receipt</code> として添付。送信者・受信者は <code>GET /receipts/:envelope_id</code> で 3 層一式を取得・検証可能。</li>
        </ol>
        <p>Worker の発行者 DID は <code>GET /receipt-issuer</code> で確認できます。検証者は信頼する配備設定から DID をピン留めし、<code>verifyDeliveryReceiptCredential(vc, expectedIssuerDid)</code> を使います。</p>
        <p>双方向スレッド（<code>/threads*</code>）は審査ステータス遷移（<code>submitted → needs_clarification → escalated → resubmitted → accepted</code>）が必要な行政・業務手続き専用です。通常の短文チャットは Inbox / WebSocket（<code>DeliveryPayload.kind: "chat.message"</code>）を利用してください。</p>
      </section>

      <section>
        <h2>5. OID4VCI / OID4VP 本人確認＆認可フロー（Profile D — Phase 4 中核）</h2>
        <p>デジタル認証アプリ・g-Biz ID・属性 VC 等と組み合わせ、<strong>本人確認済みの相手だけにデータアクセスや S3 書き込みを認可</strong>します。</p>

        <h3>5.1 OID4VCI（VC 交付）</h3>
        <p>外部発行者は、標準 OID4VCI エンドポイント、または COSE 封筒（<code>DeliveryPayload.kind: "oid4vci.offer" | "oid4vci.credential"</code>）経由で、ユーザーの <code>did:jwk</code>（<code>cnf.jwk</code> バインド）に紐づく SD-JWT VC / mDOC を交付します。</p>

        <h3>5.2 Pull 型データアクセス認可（送信者ホスト S3 のオンデマンド共有）</h3>
        <ol class="steps">
          <li>要求者がデータセットを要求し、送信者が <code>oid4vp.request</code>（<code>verifierDid</code>, 使い捨て <code>nonce</code>, <code>expiresAtSec</code>, <code>acceptedVcTypes</code>）を COSE / WebSocket で送信。</li>
          <li>要求者はウォレットから <code>vp_token</code>（<code>kb+jwt</code> に <code>nonce</code>・<code>aud == verifierDid</code>・<code>cnf.jwk == requesterDid</code> を含む）を <code>oid4vp.response</code> として返送。</li>
          <li>外部検証器で発行者と署名を確認し、送信側はその結果を <code>verifyOid4vpPullResponse</code> に渡して <code>nonce</code> 未使用性・<code>aud</code> 一致（Cross-Verifier Replay 防止）・<code>cnf</code> 鍵バインド・有効期限・VC 種別を検証し、適格者のみに <code>BlobRef</code>（短命 <code>blob_url</code> + <code>blob_key</code>）を COSE 封筒で返却。</li>
        </ol>

        <h3>5.3 Push 型窓口アップロード認可（受信者 S3 への書込制限）</h3>
        <ol class="steps">
          <li>窓口側が <code>EndpointManifest.submission_policy</code> に <code>{ require_oid4vp: true, min_trust_level: "vc_attested", accepted_vc_types: ["..."] }</code> を設定して署名・登録。</li>
          <li>TypeScript リレーの <code>POST /submit</code>、<code>POST /blobs/presign-upload</code>、<code>POST /blobs/multipart/initiate</code>、<code>PUT /blobs/:blob_id</code> に <code>x-delivery-oid4vp</code> で SD-JWT と <code>kb+jwt</code> を提示します。宛先は <code>recipients</code> または <code>x-delivery-recipients</code> で指定し、リレー発行の nonce は操作ごとに取得します。</li>
          <li>提示の欠落は <code>403 oid4vp_required</code> です。信頼済み発行者、保持者鍵、オーディエンス、nonce、有効期限、指定済みの VC 種別のいずれかの検証に失敗すると <code>401 oid4vp_verification_failed</code> になります。</li>
          <li>Rust リレーは、発行者付き VC の検証を実装するまで、OID4VP 必須の配送を <code>403 oid4vp_verifier_unavailable</code> で拒否します。予約済み・検証済みエイリアスも利用できません。</li>
        </ol>
        <pre><code>import { verifyOid4vpPullResponse } from '@sorane-dev/send/protocol/delivery-client.js';

// Pull 型認可チェック（Lean 定理 oid4vp_no_replay / oid4vp_no_cross_verifier_replay / oid4vp_requires_key_binding に準拠）
const check = verifyOid4vpPullResponse(
  {
    verifierDid: providerDid,
    nonce: issuedNonce,
    expiresAtSec: Math.floor(Date.now() / 1000) + 120,
    acceptedVcTypes: ['jp.go.digital.IdentityCredential'],
  },
  {
    requesterDid: callerDid,
    cnfDid: verifiedVp.cnfDid,
    audDid: verifiedVp.aud,
    nonce: verifiedVp.nonce,
    vcType: verifiedVp.vct,
    sigValid: verifiedVp.signatureValid,
  },
  { seenNonces },
);
if (!check.ok) throw new Error('OID4VP authorization failed: ' + check.reason);</code></pre>
      </section>

      <section>
        <h2>6. 実装・運用セキュリティの確認項目</h2>
        <div class="callout">
          <p><strong>以下の条件は、各実装が提供する機能に適用されます。</strong></p>
        </div>
        <ol class="steps">
          <li><strong>HNDL 耐性の維持</strong>: 宛先 Manifest に <code>X-Wing</code> 鍵がある場合は <code>X-Wing</code> にのみ CEK をラップし、古典 <code>P-256</code> 鍵と混在させない。</li>
          <li><strong>TOFU &amp; 単調増加 <code>seq</code></strong>: 再解決時はピン留め済み <code>did</code> の無断変更・<code>manifest.seq</code> 巻き戻し・同一 <code>seq</code> での別署名を拒否（ルート鍵移行は双方向署名付き <code>KeySuccessionCert</code> のみ許可）。</li>
          <li><strong>封筒ハッシュ一致検証</strong>: リレーは <code>POST /submit</code> 受理・<code>SubmissionReceiptCredential</code> 署名前に必ず <code>SHA-256(cose_bytes) === envelope_id</code> を検証する。</li>
          <li><strong>Blob 読取認可と SSRF 防御</strong>: フォールバック <code>GET /blobs/:id</code> も <code>presign-download</code> と同じ <code>owner</code> / <code>recipients</code> 鍵認可を強制。外部通知は許可済み HTTPS ホストに限定。Pull の <code>blob_url</code> はクライアント側で URL を検査し、宛先のポリシーに従って未知の送信者を検疫します。</li>
          <li><strong>WebSocket 認証境界</strong>: クエリ文字列トークンは拒否し、初回フレーム認証のみ許可。内部転送ヘッダ（<code>x-ws-auth</code> 等）はエッジ入口で必ず削除してから設定。</li>
          <li><strong>OID4VP 検証</strong>: <code>nonce</code> の使い捨て消費に加え、必ず <code>aud == verifier_did</code> と <code>cnf.jwk == requester_did</code> および <code>expires_at</code> を検証。</li>
        </ol>
      </section>
    </div>
  </main>`, '/developers/phase4/');

const operations = Object.entries(openapi.paths).flatMap(([path, methods]) =>
  Object.entries(methods).map(([method, operation]) => ({
    method: method.toUpperCase(),
    path,
    operation,
    id: method + path.replaceAll('/', '-').replaceAll(/[{}]/g, ''),
  })));
const listing = operations.map(({ method, path, id }) =>
  `<li><a href="#${id}"><code>${method} ${escape(path)}</code></a></li>`).join('');
const entries = operations.map(({ method, path, operation, id }) => {
  const responses = Object.entries(operation.responses).map(([status, response]) =>
    `<li><code>${escape(status)}</code> <span lang="en">${escape(response.description)}</span></li>`).join('');
  const auth = operation.security?.flatMap(Object.keys).join(' / ');
  const deprecatedBadge = operation.deprecated ? ' <small>(非推奨・互換用)</small>' : '';
  return `<article class="operation" id="${id}">
    <h2><span class="method">${method}</span><code>${escape(path)}</code>${deprecatedBadge}</h2>
    <p lang="en">${escape(operation.summary)}</p>
    ${auth ? `<p>認証 <code>${escape(auth)}</code></p>` : ''}
    <details><summary>レスポンス</summary><ul>${responses}</ul></details>
    <details><summary>OpenAPI 定義</summary><pre><code>${escape(JSON.stringify(operation, null, 2))}</code></pre></details>
  </article>`;
}).join('');
const reference = page('API リファレンス | Sorane Send', 'Sorane Send の API エンドポイントと OpenAPI 定義。', `
  <main id="main" class="shell">
    <header class="doc-head">
      <h1>API リファレンス</h1>
      <p>本番ベース URL <code>https://send.sorane.dev${base}</code> · ローカルリレー <code>${localBase}</code></p>
      <p><a href="/developers/spec/delivery-relay-v1.openapi.json">OpenAPI JSON</a> · <a href="/developers/spec/delivery-protocol-v2.schema.json">プロトコル JSON Schema</a> · <a href="/developers/phase4/">Phase 4 統合ガイド</a></p>
      <p>エラー応答の <code>error</code> に機械可読なエラーコードが入ります。COSE ワンショット上限は生バイナリ <code>512 KiB</code>（JSON <code>sdd1:</code> 文字列 <code>700 KiB</code>）、S3 Presigned PUT は最大 <code>5 GiB</code>（<code>10 MiB</code> 以上は Multipart + チャンク AEAD 推奨）、フォールバック <code>PUT /blobs/:id</code> は <code>25 MiB</code> までです。超過時は <code>413</code>、保存枠超過時は <code>507</code>、通知購読数上限（8 件）超過時は <code>429</code> が返ります。</p>
    </header>
    <div class="doc ref-grid">
      <nav class="ref-nav" aria-label="エンドポイント一覧"><ul>${listing}</ul></nav>
      <div>${entries}</div>
    </div>
  </main>`, '/developers/reference/');

const notFound = page('ページが見つかりません | Sorane Send', '指定されたページはありません。', `
  <main id="main" class="shell doc-head">
    <h1>ページが見つかりません</h1>
    <p><a href="/">トップに戻る</a></p>
  </main>`);

const androidPrivacy = page('プライバシーポリシー | soraneSend', 'soraneSend Android 版のデータの取り扱い。', `
  <main id="main" class="shell">
    <header class="doc-head">
      <h1>soraneSend プライバシーポリシー</h1>
      <p>Sorane が提供する Android アプリ soraneSend のデータの取り扱いを説明します。</p>
    </header>
    <div class="doc">
      <h2>IC書類の読み取りと保存</h2>
      <p>利用者が開始したときだけ、NFC で本人確認書類の IC チップを読み取ります。書類に応じて、氏名、生年月日、住所、性別、国籍、有効期限、顔写真を画面に表示します。カード情報と照合に用いた入力はリレーへ送信しません。個人番号（マイナンバー）のファイルは読み取りません。</p>
      <p>旅券の保存用読み取りでは、顔写真、旅券番号、発行者の電子署名など、旅券のICチップに記録されたデータを取得します。指紋と虹彩のデータグループは対象外です。利用者が保存を選んだカードの顔写真と旅券データは、パスキーのPRFに基づく鍵で暗号化して端末内に保存します。保存済みデータはアプリ内で削除できます。アプリのデータを消去した場合も削除されます。パスキーの管理や同期には、利用者が選んだ認証情報プロバイダーの取り扱いが適用されます。</p>
      <h2>文書配信</h2>
      <p>文書・メッセージ・受領通知を送信すると、暗号化データと配信に必要な識別子・通信情報が、設定したリレーと宛先のシステムに送られます。標準リレーは受領確認時に配信データを削除し、受領確認がない配信データは標準で30日間保持します。宛先のリレーや利用者が設定した別のリレーには、その運営者の取り扱いが適用されます。</p>
      <p>公開を選んだ暗号鍵・宛先情報や、登録した別名と表示名は、宛先の検索に利用されます。標準リレーへの接続には、サービス運用のため通信メタデータが記録される場合があります。</p>
      <h2>お問い合わせ</h2>
      <p>プライバシーや公開情報の削除に関するお問い合わせは、<a href="${repository}/issues/new">soraneSend の問い合わせ窓口</a>へお寄せください。投稿欄は公開されています。顔写真、書類番号、暗証番号、文書本文などは投稿しないでください。</p>
    </div>
  </main>`);

async function output(path, write) {
  const target = new URL('dist/' + path, root);
  await mkdir(new URL(dirname(path) + '/', new URL('dist/', root)), { recursive: true });
  await write(target);
}

const appFiles = await readdir(new URL('site/app/', root));
const protocolFiles = (await readdir(new URL('protocol/', root))).filter((f) => f.endsWith('.js'));
const vendorFiles = (await readdir(new URL('protocol/vendor/', root))).filter((f) => f.endsWith('.mjs'));
const signerConfig = process.env.SEND_ANDROID_SIGNING_CERT_SHA256?.trim();
const androidSigners = signerConfig ? [...new Set(signerConfig.split(',').map((value) => value.trim().toUpperCase()))] : [];
if (androidSigners.some((value) => !/^[A-F0-9]{2}(?::[A-F0-9]{2}){31}$/.test(value))) {
  throw new Error('SEND_ANDROID_SIGNING_CERT_SHA256 must list comma-separated SHA-256 certificate fingerprints');
}

const assetLinksPath = '.well-known/assetlinks.json';
const assetLinks = androidSigners.length ? output(assetLinksPath, (target) => writeFile(target, JSON.stringify([{
  relation: ['delegate_permission/common.get_login_creds'],
  target: { namespace: 'android_app', package_name: 'dev.sorane.send', sha256_cert_fingerprints: androidSigners },
}], null, 2) + '\n')) : rm(new URL('dist/' + assetLinksPath, root), { force: true });

await Promise.all([
  assetLinks,
  ...Object.entries({
    'index.html': home,
    'developers/index.html': guide,
    'developers/phase4/index.html': phase4Guide,
    'developers/reference/index.html': reference,
    '404.html': notFound,
    'android/privacy/index.html': androidPrivacy,
    '_headers': '/*\n' +
      '  X-Content-Type-Options: nosniff\n  Referrer-Policy: strict-origin-when-cross-origin\n' +
      '/\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/index.html\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/404.html\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/developers/*\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/android/privacy/*\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/assets/*\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/app/*\n' +
      "  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' https: http:; img-src 'self' data: blob:; manifest-src 'self'; worker-src 'self'; base-uri 'none'; frame-ancestors 'none'\n",
  }).map(([path, html]) => output(path, (target) => writeFile(target, html))),
  ...appFiles.map((f) => output('app/' + f, (target) => copyFile(new URL('site/app/' + f, root), target))),
  ...protocolFiles.map((f) => output('app/protocol/' + f, (target) => copyFile(new URL('protocol/' + f, root), target))),
  ...vendorFiles.map((f) => output('app/protocol/vendor/' + f, (target) => copyFile(new URL('protocol/vendor/' + f, root), target))),
  output('assets/site.css', (target) => copyFile(new URL('site/site.css', root), target)),
  output('developers/spec/delivery-relay-v1.openapi.json', (target) => writeFile(target, JSON.stringify({
    ...openapi, servers: [{ url: localBase, description: 'Local SQLite relay' }],
  }, null, 2) + '\n')),
  output('developers/spec/delivery-protocol-v2.schema.json', (target) =>
    copyFile(new URL(schemas + 'delivery-protocol-v2.schema.json', root), target)),
]);
