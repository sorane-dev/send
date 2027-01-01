// SPDX-License-Identifier: MIT OR Apache-2.0
import { createHash } from 'node:crypto';
import { copyFile, cp, mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseLegalIntakeConfig } from '../protocol/legal-intake.js';
import { fetchMarkWasmAssets } from '../scripts/fetch-mark-wasm.mjs';
import { legalIntakeSection } from './legal-intake.mjs';

const root = new URL('../', import.meta.url);
const repository = 'https://github.com/sorane-dev/send';
const schemas = 'docs/schemas/';
const validationStatus = `${repository}#validation-status`;
const evaluationNotice = `<p class="evaluation">公開評価サービスです。合成データとテスト鍵をご利用ください。<a href="${validationStatus}">検証範囲</a></p>`;
const noticeEn = `<p class="evaluation">This public evaluation service is for synthetic data and test keys. <a href="${validationStatus}">Validation status</a></p>`;
const openapi = JSON.parse(await readFile(new URL(schemas + 'delivery-relay-v1.openapi.json', root), 'utf8'));
const base = openapi.servers[0].url;
const productionOrigin = 'https://send.sorane.dev';
const siteOrigin = process.env.SEND_SITE_ORIGIN || productionOrigin;
const configuredOrigin = new URL(siteOrigin);
if (configuredOrigin.protocol !== 'https:' || configuredOrigin.origin !== siteOrigin) {
  throw new Error('SEND_SITE_ORIGIN must be an HTTPS origin without a trailing slash');
}
const evaluationBase = siteOrigin + base;
const localBase = 'http://localhost:8080' + base;
const legalIntake = process.env.SEND_LEGAL_INTAKE
  ? parseLegalIntakeConfig(JSON.parse(process.env.SEND_LEGAL_INTAKE)) : null;
const legalFormPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
  + "connect-src " + (legalIntake ? new URL(legalIntake.relay).origin : "'none'")
  + "; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
const apiCatalogPath = '/.well-known/api-catalog';
const apiCatalogProfile = 'https://www.rfc-editor.org/info/rfc9727';
const openapiPath = '/developers/spec/delivery-relay-v1.openapi.json';
const protocolSchemaPath = '/developers/spec/delivery-protocol-v2.schema.json';
const quickstartSource = `${repository}/blob/main/examples/quickstart.mjs`;
const apiCatalog = {
  linkset: [{
    anchor: evaluationBase,
    'service-desc': [{ href: siteOrigin + openapiPath, type: 'application/json' }],
    'service-doc': [{ href: siteOrigin + '/developers/', hreflang: ['en'] },
      { href: siteOrigin + '/ja/developers/', hreflang: ['ja'] }],
    'service-meta': [{ href: siteOrigin + protocolSchemaPath, type: 'application/schema+json' }],
  }],
};
const llms = `# soraneSend

> An evaluation service for encrypted document and message delivery. Use synthetic data and test keys.

- [API catalog](${siteOrigin}${apiCatalogPath}): discover the relay API, developer guides, and protocol schema.
- [OpenAPI](${siteOrigin}${openapiPath}): request and response contracts for the public evaluation and local relays.
- [Developer quickstart](${siteOrigin}/developers/): run a local relay, deliver a document, and acknowledge receipt.
- [開発者ガイド](${siteOrigin}/ja/developers/): 合成文書で送受信と受領確認を試す。
- [Runnable JavaScript example](${quickstartSource})
- [Send COSE A2A extension](${siteOrigin}/developers/spec/send-cose-a2a-v1.md): encrypted synthetic employment intake.
- [Electronic Application Suite](${siteOrigin}/developers/e-application/): municipal BCP, HR/My Number, B2B vendor screening, and Bunsen Mincho IVS font rendering.
- [電子申請スイートガイド](${siteOrigin}/ja/developers/e-application/): 自治体災害BCP・企業人事/マイナンバー・B2B取引先審査と文選明朝プレビュー。
- [Agent delegation and MCP](${repository}/blob/main/docs/design/agent-delegation-and-mcp.md): set up a scoped agent.
`;
const escape = (text) => String(text).replaceAll('&', '&amp;').replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;').replaceAll('"', '&quot;');

const siteCssIntegrity = 'sha384-' + createHash('sha384')
  .update(await readFile(new URL('site/site.css', root)))
  .digest('base64');
const spotCssIntegrity = 'sha384-' + createHash('sha384')
  .update(await readFile(new URL('site/spot/spot.css', root)))
  .digest('base64');
const spotJsIntegrity = 'sha384-' + createHash('sha384')
  .update(await readFile(new URL('site/spot/spot.js', root)))
  .digest('base64');

function page(title, description, content, current = '/', locale = 'ja') {
  const route = (path) => locale === 'ja' && path !== '/app/' && path !== '/lab/' ? '/ja' + path : path;
  const nav = (path, label) => `<a href="${route(path)}"${current === path ? ' aria-current="page"' : ''}>${label}</a>`;
  const ja = locale === 'ja';
  if (ja) {
    content = content.replace(/href="(\/(?:|developers\/|developers\/phase4\/|developers\/e-application\/|developers\/reference\/|android\/privacy\/|legal\/terms\/|legal\/privacy\/|legal\/abuse\/))"/g,
      (_, path) => `href="${route(path)}"`);
  }
  return `<!doctype html>
<html lang="${locale}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="${escape(description)}">
  <title>${escape(title)}</title>
  <link rel="api-catalog" href="${apiCatalogPath}">
  <link rel="icon" href="/assets/sorane-send.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/assets/site.css" integrity="${siteCssIntegrity}" crossorigin="anonymous">
</head>
<body>
  <a class="skip" href="#main">${ja ? '本文へ移動' : 'Skip to content'}</a>
  <header class="site-head"><div class="shell header-inner">
    <a class="brand" href="${route('/')}"><img class="mark" src="/assets/sorane-send.svg" alt="" width="36" height="36"> soraneSend</a>
    <nav aria-label="${ja ? 'メインメニュー' : 'Main navigation'}">
      ${nav('/app/', ja ? 'Web アプリ' : 'Web app')}
      ${nav('/developers/', ja ? '開発者ガイド' : 'Developer guide')}
      ${nav('/developers/phase4/', ja ? '統合ガイド' : 'Integration guide')}
      ${nav('/developers/reference/', ja ? 'API リファレンス' : 'API reference')}
      <a href="${ja ? current : '/ja' + current}" lang="${ja ? 'en' : 'ja'}" hreflang="${ja ? 'en' : 'ja'}">${ja ? 'English' : '日本語'}</a>
      <a href="${repository}">GitHub</a>
    </nav>
  </div></header>
  ${content}
  <footer class="site-foot"><div class="shell footer-inner">
    <small>soraneSend</small>
    <nav aria-label="${ja ? '関連資料' : 'Related documentation'}">
      <a href="/lab/">${ja ? '実験版（Lab）' : 'Lab prototype'}</a>
      <a href="${repository}/blob/main/docs/design/distributed-document-delivery${ja ? '-ja' : ''}.md">${ja ? 'プロトコル設計' : 'Protocol design'}</a>
      <a href="${repository}/blob/main/docs/manual/user-manual-ja.md">${ja ? '取扱説明書' : 'User manual (JA)'}</a>
      <a href="${repository}/blob/main/docs/design/did-management-and-social-graph${ja ? '-ja' : ''}.md">${ja ? 'DID・Social Graph 設計' : 'DID &amp; Social Graph'}</a>
      <a href="${repository}/blob/main/docs/formal/delivery/README${ja ? '-ja' : ''}.md">${ja ? 'Lean 4 形式検証' : 'Lean 4 models'}</a>
      <a href="${route('/legal/terms/')}">${ja ? '利用規約' : 'Terms of Service'}</a>
      <a href="${route('/legal/privacy/')}">${ja ? 'プライバシーポリシー' : 'Privacy Policy'}</a>
      <a href="${route('/legal/abuse/')}">${ja ? '法務・権利侵害窓口' : 'Legal &amp; Abuse'}</a>
      <a href="${route('/android/privacy/')}">${ja ? 'Android プライバシーポリシー' : 'Android privacy policy'}</a>
      <a href="${repository}#origin-and-license">${ja ? 'ライセンス' : 'License'}</a>
    </nav>
  </div></footer>
</body>
</html>
`;
}

function landing(locale, copy) {
  const design = (name) => `${repository}/blob/main/docs/design/${name}${locale === 'ja' ? '-ja' : ''}.md`;
  return page(copy.title, copy.description, `
  <main id="main">
    <section class="hero"><div class="shell hero-inner">
      <div>
        <h1>${copy.heading}</h1>
        <p class="intro">${copy.description}</p>
        <div class="actions">
          <a class="button" href="/app/">${copy.open}</a>
          <a class="button secondary" href="/developers/">${copy.guide}</a>
        </div>
        <p class="start-note">${copy.startNote}</p>
        ${locale === 'ja' ? evaluationNotice : noticeEn}
      </div>
      <figure class="flow">
        <figcaption>${copy.flowTitle}</figcaption>
        <ol>
          ${copy.flow.map(([title, detail]) => `<li><strong>${title}</strong><span>${detail}</span></li>`).join('')}
        </ol>
      </figure>
    </div></section>
    <section class="section"><div class="shell">
      <h2>${copy.featuresTitle}</h2>
      <div class="columns">
        ${copy.features.map(([title, detail]) => `<article><h3>${title}</h3><p>${detail}</p></article>`).join('')}
      </div>
    </div></section>
    <section class="section endpoint"><div class="shell">
      <h2>${copy.integrationTitle}</h2>
      <p>${copy.integration}</p>
      <ul class="doc-links">
        <li><a href="/lab/">${locale === 'ja' ? 'フル機能の実験版（Lab）' : 'Full protocol workbench (Lab)'}</a></li>
        <li><a href="/developers/phase4/">${copy.integrationGuide}</a></li>
        <li><a href="/developers/e-application/">${locale === 'ja' ? '電子申請スイート・文選明朝ガイド' : 'E-Application Suite &amp; Bunsen Mincho'}</a></li>
        <li><a href="/developers/reference/">${copy.api}</a></li>
        <li><a href="${design('distributed-document-delivery')}">${copy.protocol}</a></li>
        <li><a href="${design('ai-assistant-and-byoai')}">${copy.ai}</a></li>
      </ul>
    </div></section>
  </main>`, '/', locale);
}

const home = landing('ja', {
  title: 'soraneSend | 暗号化 受付フォーム・被災者台帳',
  heading: 'サーバーに中身が見えない、暗号化 受付フォーム・被災者台帳。',
  description: 'soraneSend は、アカウント登録なしで始められるエンドツーエンド暗号化の受付・申請フォームです。オフライン QR による避難所受付や書類回収にも対応し、回答は主催者の端末だけで復号されます。',
  open: 'Web アプリを開く',
  startNote: 'アカウント登録は不要です。テンプレートから受付を作成し、発行された URL や QR を配るだけで始められます。',
  guide: '開発者ガイド',
  flowTitle: '受付の作成から回答の復号まで',
  flow: [
    ['1. 受付を作る', '避難所・被災者台帳、申請・書類提出、かんたん受付から用途を選び、数秒で作成します。'],
    ['2. URL・QR を配る', '回答者はアカウント不要で入力・ファイル添付できます。圏外でも回答 QR で提出できます。'],
    ['3. 端末だけで復号・管理', '届いた回答は主催者の端末だけで復号され、一覧管理・配給打刻・CSV 出力を行えます。'],
  ],
  featuresTitle: 'Web アプリでできること',
  features: [
    ['避難所・被災者台帳', '入所受付・世帯管理・安否公開区分・要配慮事項に加え、スマホ非所持者の代理登録、紙 QR 避難者証、配給重複防止、本部向け集計に対応します。'],
    ['申請・書類提出フォーム', '申請内容と添付ファイル（PDF・写真など）を暗号化して回収し、審査ステータス管理や不備の差戻しリンク発行を行えます。'],
    ['オフライン QR・暗号化バックアップ', '通信が不安定な現場でも QR で受付・取り込みができ、端末データ全体はパスキーや暗号化バックアップで引き継げます。'],
  ],
  integrationTitle: 'プロトコル実装・実験版（Lab）',
  integration: 'チャット・証明書ウォレット・AI ガイド・PQC 移行監査などの全機能は実験版（Lab）に残しています。外部システムからは署名付き Manifest・COSE 封筒・リレー API を利用できます。',
  integrationGuide: '統合ガイド',
  api: 'API リファレンス',
  protocol: '文書配信の設計',
  ai: 'AI アシスタントの設計',
});

const guide = page('開発者ガイド | soraneSend', '合成データで soraneSend の送受信と受領確認を試します。', `
  <main id="main" class="shell">
    <header class="doc-head">
      <h1>開発者ガイド</h1>
      <p>Node.js 26 LTS でローカルリレーを起動し、合成文書を送信して受領確認まで実行します。外部プロジェクトでの組み込み評価（3 層 DID・Social Graph・S3 Presign/Pull・WebSocket/WebRTC・OID4VCI/OID4VP・Profile E 委任）は <a href="/developers/phase4/">統合ガイド</a> を参照してください。</p>
    </header>
    <div class="doc">
      ${evaluationNotice}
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
        <p><a href="${quickstartSource}">サンプルコードを読む</a></p>
      </section>
      <section>
        <h2>アプリから接続する</h2>
        <p>公開評価用リレーのベース URL は <code>${evaluationBase}</code>、ローカルリレーは <code>${localBase}</code> です。接続先はアプリの設定か、宛先の署名付き Manifest で指定します。</p>
        <p>Inbox・Blob 取得や受領確認では鍵の所有証明（<code>GET /challenge</code> → <code>COSE_Sign1</code> 署名、大容量 PQC 署名や Profile E 委任セッションは <code>POST /auth/session</code> で短命 Bearer トークン交換）が必要です。</p>
        <p><a href="/developers/phase4/">統合ガイド（外部プロジェクト向け実装仕様）へ</a> · <a href="/developers/reference/">API リファレンスへ</a> · <a href="${apiCatalogPath}">API カタログ</a></p>
      </section>
      <section>
        <h2>リレーを運用する</h2>
        <p>Cloudflare Workers、Node コンテナ、Rust リレーを評価できます。Google Cloud 向けには、Cloud Run 上のリレーで Firestore を使う構成を用意しています。通知や本人確認の対応範囲は、アダプターと配備設定によって異なります。</p>
        <p><a href="${repository}#local-development">起動方法と永続化の設定</a></p>
      </section>
    </div>
  </main>`, '/developers/');

const phase4Guide = page('統合ガイド | soraneSend', 'soraneSend の 3 層 DID・Social Graph・配信・通知・受領証・本人確認・代理委任を外部システムに組み込むためのガイド。', `
  <main id="main" class="shell">
    <header class="doc-head">
      <h1>統合ガイド（外部プロジェクト向け実装仕様）</h1>
      <p>Web / モバイル / 業務システム / ウォレット / AI エージェントが soraneSend をクライアント・ゲートウェイとして実装するためのプロトコル契約と実装の範囲を説明します。以下の API は TypeScript リレーを基準とします。S3 署名 URL、外部通知、本人確認の利用可否は配備設定に依存します。</p>
      <p><a href="/developers/spec/delivery-protocol-v2.schema.json">Protocol JSON Schema</a> · <a href="/developers/spec/delivery-relay-v1.openapi.json">Relay OpenAPI 3.1</a> · <a href="${repository}/blob/main/docs/design/did-management-and-social-graph-ja.md">DID・Social Graph 設計</a> · <a href="${repository}/blob/main/docs/formal/delivery/README-ja.md">Lean 4 形式検証スイート</a></p>
    </header>
    <div class="doc">
      ${evaluationNotice}
      <section>
        <h2>1. Core・Social Graph・Optional Profiles（段階導入の指針）</h2>
        <p>外部プロジェクトはまず <strong>Core</strong> のみ実装して相互運用でき、要件に応じて <strong>Social Graph</strong> および <strong>Profile A〜E</strong> を独立に追加できます。</p>
        <table>
          <thead><tr><th>層</th><th>対象機能</th><th>主なエンドポイント / ペイロード</th></tr></thead>
          <tbody>
            <tr><td><strong>Core（必須）</strong></td><td>鍵ベース DID（<code>did:jwk</code>）・署名付き Manifest・COSE Sign-then-Encrypt（PQC X-Wing / 512 KiB ワンショット）・Inbox・S3 Presign/Multipart Blob（Push / Pull）</td><td><code>/challenge</code>, <code>/auth/session</code>, <code>/manifests/*</code>, <code>/submit</code>, <code>/inbox</code>, <code>/inbox/ack</code>, <code>/blobs/*</code></td></tr>
            <tr><td><strong>Social Graph</strong></td><td>3 層 DID（Public Anchor / Pairwise / Thread）・<code>Invite</code> / <code>Knock</code> × 3 軸確立・Pairwise スパム対策・<code>ContactVault</code> 5 状態同期 Lattice・通知秘匿ティア</td><td><code>ChannelInvitation</code>, <code>channel.knock</code>, <code>channel.accept</code>, <code>channel.invite-upgrade</code>, <code>EndorsementAttestation</code></td></tr>
            <tr><td><strong>Profile A: Directory</strong></td><td>公開・テナント限定 Blind エイリアス解決・OIDC/VC バインディング・TOFU Vault</td><td><code>/aliases/bind</code>, <code>/aliases/resolve</code>（旧 <code>/accounts/*</code> は非推奨）</td></tr>
            <tr><td><strong>Profile B: Realtime &amp; Signaling</strong></td><td>DO WebSocket Hibernation 生バイナリ COSE・SSE フォールバック・Web Push / CloudEvents Webhook・WebRTC シグナリング</td><td><code>/inbox/stream</code>, <code>/inbox/ephemeral</code>, <code>/notifications/subscriptions</code>, <code>webrtc.*</code></td></tr>
            <tr><td><strong>Profile C: eDelivery &amp; Workflow</strong></td><td>3 層送達証跡 VC（受付・引渡・受領）および審査ステータス遷移を伴う行政・業務スレッド専用 API</td><td><code>/receipts/:envelope_id</code>, <code>/threads*</code></td></tr>
            <tr><td><strong>Profile D: Identity Authz</strong></td><td>OID4VCI（VC 交付）および OID4VP（本人確認済みユーザー限定の Pull データアクセス・Push 窓口書込認可）</td><td><code>oid4vci.*</code>, <code>oid4vp.*</code>, <code>submission_policy.require_oid4vp</code>, <code>x-delivery-oid4vp</code></td></tr>
            <tr><td><strong>Profile E: Agent Delegation &amp; Audit</strong></td><td>AI・士業・家族向け代理委任 VC（<code>channel:establish</code> 統合・スコープ縮小・Manifest <code>seq++</code> 即時失効）・Passkey HITL 承認副署・<code>ActorClaim</code>・改ざん検知監査チェーン v2・MCP/CLI/Skills</td><td><code>/auth/session</code> (delegated), <code>AgentDelegationCredential</code>, <code>ApprovalAttestation</code>, <code>agent.approval.*</code></td></tr>
          </tbody>
        </table>
      </section>

      <section>
        <h2>1.5 3 層 DID と 2 プリミティブ × 3 軸の Social Graph</h2>
        <p>すべての識別子に <code>did:jwk</code> を共通利用しつつ、公開範囲とライフサイクルを <strong>Public / Anchor DID</strong>（公開入口・信頼アンカー）、<strong>Pairwise Relationship DID</strong>（継続 1 対 1・スパム対策ケイパビリティー）、<strong>Thread / Ephemeral DID</strong>（案件・収集単位）の 3 層に分けて運用します。</p>
        <ul>
          <li><strong>軸 1 — 確立プリミティブ</strong>: 有効期限・使用回数付きの <code>Invite</code>（<code>max_uses &gt; 1</code> の掲示 QR 等は <code>channel.invite-upgrade</code> で応答者ごとの Pairwise DID へ昇格）と、公開 Anchor の <code>submission_policy</code> を通過して専用チャネルへ昇格する <code>Knock</code> の 2 プリミティブに集約します。</li>
          <li><strong>軸 2 — 信頼ブートストラップ</strong>: OOB、Anchor 署名、第三者紹介（<code>EndorsementAttestation</code>・<code>vc_attested</code> への格上げ禁止）、Profile E 代理委任（<code>channel:establish</code> + <code>allowed_target_anchors</code> + <code>role: "principal"</code> 鍵の必須バインド）、OID4VP / 属性 VC を直交に組み合わせます。</li>
          <li><strong>軸 3 — 運用パラメータ &amp; <code>ContactVault</code></strong>: <code>kind</code>（<code>relationship</code> | <code>thread</code>）、<code>key_scope</code>（<code>personal</code> | <code>org_duty</code> | <code>role_restricted</code>）、<code>privacy_tier</code>（<code>standard</code> | <code>high</code>、高秘匿では Push エンドポイント共有禁止）で制御し、端末間は 5 状態 Join-Semilattice（<code>revoked &gt; archived &gt; active &gt; pending_verification &gt; invited</code>）と直交 LWW ミュートで収束させます。</li>
        </ul>
        <p><a href="${repository}/blob/main/docs/design/did-management-and-social-graph-ja.md">DID 管理・Pairwise スパム対策・Social Graph 設計書を読む</a></p>
      </section>

      <section>
        <h2>2. 3 段階ペイロード配信と Push / Pull 両対応（Core）</h2>
        <p>封筒とバイナリはサイズと用途に応じて 3 段階で自動切替します（<code>sealAndDeliverDocumentAuto</code> / <code>uploadEncryptedBlobChunksViaMultipart</code> / <code>downloadBlobToWritable</code>）。</p>
        <table>
          <thead><tr><th>圧縮後サイズ</th><th>推奨経路</th><th>暗号・フォーマット仕様</th></tr></thead>
          <tbody>
            <tr><td><code>&lt;= 512 KiB</code></td><td><strong>COSE ワンショット</strong>（<code>POST /submit</code> または WS バイナリフレーム）</td><td>HTTP バイナリ送信は <code>Content-Type: application/cose</code> + <code>x-delivery-recipient-bucket</code>（Base64URL 膨張ゼロ）。JSON <code>sdd1:</code> 送信時はリレーが <code>SHA-256(cose_bytes) === envelope_id</code> を強制検証（不一致は <code>400 envelope_hash_mismatch</code>）。QR/Dead Drop 縮退時は <code>&lt;= 64 KiB</code>。</td></tr>
            <tr><td><code>&gt; 512 KiB</code> かつ <code>&lt; 10 MiB</code></td><td><strong>単発 S3 Presigned PUT</strong>（<code>POST /blobs/presign-upload</code>）</td><td>12-byte <code>blob_iv</code> による単一 <code>AES-256-GCM</code>。Worker を経由せず S3/R2 へ直接 PUT し、封筒には <code>BlobRef</code> のみ格納。</td></tr>
            <tr><td><code>&gt;= 10 MiB</code></td><td><strong>ストリーミング Multipart + チャンク AEAD</strong>（<code>/blobs/multipart/*</code>）</td><td>固定チャンク（既定 5 MiB。入力サイズに応じて拡大）ごとに IV = <code>blob_iv_prefix(8B) || chunk_index(4B BE)</code>、AAD = <code>CBOR(["sorane.blob.chunk.v1", doc_id, chunk_index, is_last])</code> で暗号化。<code>Blob</code> / <code>File</code> またはサイズ付きストリームを一回読み、最大 <code>concurrency</code>（既定 3）並列で PUT。暗号文の SHA-256 を封筒に保存。</td></tr>
          </tbody>
        </table>

        <p>利用者別 S3 を有効にした場合、共有ストレージの平文上限は 10 MB、カスタムバケットの既定は 5 GB です。検証済みバケットに 10 GB を許可できます。保存先を指定した送信ではサイズにかかわらずマルチパートを使います。<a href="${repository}/blob/main/docs/design/custom-s3-storage.md">設定とプロバイダーの検証範囲</a></p>
        <h3>受信者ホスト型（Push）と送信者ホスト型（Pull / <code>blob_url</code>）</h3>
        <ul>
          <li><strong>受信者ホスト型（Push / 窓口受付）</strong>: 受信者 Manifest のリレーに対し <code>POST /blobs/presign-upload</code>（<code>recipients</code> に受信者バケット配列を明示）で直接 PUT。受信側は <code>GET /blobs/:id/presign-download</code>（または鍵署名付きフォールバック <code>GET /blobs/:id</code>）で取得し、<code>POST /inbox/ack</code> 時に参照カウント 0 で自動削除。</li>
          <li><strong>送信者ホスト型（Pull / データセット配布）</strong>: 送信者が自前 S3 等に暗号化 Blob を置き、<code>BlobRef</code> に <code>hosting_mode: "sender_hosted"</code> と短命 HTTPS <code>blob_url</code> を入れて COSE 封筒で伝達。受信クライアントは <code>downloadBlobToWritable</code> を使用し、未確認送信者からの自動フェッチを遮断（<code>BlobQuarantinedError</code>）・<code>https:</code> かつ非プライベート IP 検証・暗号文ハッシュ照合を行う。送信者側の削除は受信者から返る <code>RecipientReceiptCredential</code> 確認後＋ S3 ライフサイクル TTL で実施。</li>
        </ul>
        <pre><code>import {
  sealAndDeliverDocumentAuto,
  downloadBlobToWritable,
} from '@sorane-dev/send/protocol/delivery-client.js';

await sealAndDeliverDocumentAuto({
  senderPrivateJwk, senderPublicJwk, recipientManifest, docId,
  filename: file.name, mimeType: file.type || 'application/octet-stream',
  source: file, // または source: file.stream(), size: file.size
});

await downloadBlobToWritable(relays, opened.payload.blob_ref, opened.docId, destination, {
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
          <li>WebSocket を利用できない場合、対応するクライアントは SSE（<code>text/event-stream</code>）または HTTP <code>POST /api/delivery/v1/inbox/ephemeral</code> を使用できます。</li>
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
        <h2>5. OID4VCI / OID4VP 本人確認＆認可フロー（Profile D）</h2>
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
const reference = page('API リファレンス | soraneSend', 'soraneSend の API エンドポイントと OpenAPI 定義。', `
  <main id="main" class="shell">
    <header class="doc-head">
      <h1>API リファレンス</h1>
      ${evaluationNotice}
      <p>公開評価用リレーのベース URL <code>${evaluationBase}</code> · ローカルリレー <code>${localBase}</code></p>
      <p><a href="/developers/spec/delivery-relay-v1.openapi.json">OpenAPI JSON</a> · <a href="/developers/spec/delivery-protocol-v2.schema.json">プロトコル JSON Schema</a> · <a href="/developers/phase4/">統合ガイド</a></p>
      <p>エラー応答の <code>error</code> に機械可読なエラーコードが入ります。COSE ワンショット上限は生バイナリ <code>512 KiB</code>（JSON <code>sdd1:</code> 文字列 <code>700 KiB</code>）、S3 Presigned PUT は最大 <code>5 GiB</code>（<code>10 MiB</code> 以上は Multipart + チャンク AEAD 推奨）、フォールバック <code>PUT /blobs/:id</code> は <code>25 MiB</code> までです。超過時は <code>413</code>、保存枠超過時は <code>507</code>、通知購読数上限（8 件）超過時は <code>429</code> が返ります。</p>
    </header>
    <div class="doc ref-grid">
      <nav class="ref-nav" aria-label="エンドポイント一覧"><ul>${listing}</ul></nav>
      <div>${entries}</div>
    </div>
  </main>`, '/developers/reference/');

const notFound = page('ページが見つかりません | soraneSend', '指定されたページはありません。', `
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
      <p>利用者が開始したときだけ、NFC で本人確認書類の IC チップを読み取ります。書類に応じて、氏名、生年月日、住所、性別、国籍、有効期限、顔写真を画面に表示します。物理マイナンバーカードでは、利用者が入力した4桁の券面事項入力補助用暗証番号を用いて券面情報と個人番号（<code>EF0001</code>）を読み取り、表面の顔写真取得のため端末内部で照合番号Aとして使用します。個人番号は初期状態でマスク表示され、カード情報・個人番号・暗証番号は端末内にとどめ、リレーへ送信しません。個人番号の提出は、利用目的を明示した手続きで利用者が明示的に承認した場合にのみ許可されます。</p>
      <p>旅券の保存用読み取りでは、顔写真、旅券番号、発行者の電子署名など、旅券のICチップに記録されたデータを取得します。指紋と虹彩のデータグループは対象外です。利用者が保存を選んだカードの顔写真と旅券データは、パスキーのPRFに基づく鍵で暗号化して端末内に保存します。保存済みデータはアプリ内で削除できます。アプリのデータを消去した場合も削除されます。パスキーの管理や同期には、利用者が選んだ認証情報プロバイダーの取り扱いが適用されます。</p>
      <h2>ローカルガイドと任意ナレッジパック</h2>
      <p>アプリ内蔵の AI ガイドは、同梱されたヘルプをオフラインで検索します。利用者が任意の Govbot FAQ ナレッジパックのダウンロードまたは更新を明示的に操作した場合にのみ、HTTPS で <code>faq.sorane.dev</code> に接続し、SHA-256 ダイジェストを検証したうえで端末内に保存します。入力した質問は端末内にとどまり、<code>faq.sorane.dev</code> やリレーへ送信されません。保存済みパックはいつでもアプリ内から削除できます。</p>
      <h2>文書配信</h2>
      <p>文書・メッセージ・受領通知を送信すると、暗号化データと配信に必要な識別子・通信情報が、設定したリレーと宛先のシステムに送られます。標準リレーは受領確認済みの封筒を受信箱から削除し、受領確認がない封筒は原則として30日間保持します。共有添付は全宛先の受領確認後に削除対象となります。宛先のリレーや利用者が設定した別のリレーには、その運営者の取り扱いが適用されます。</p>
      <p>公開を選んだ暗号鍵・宛先情報や、登録した別名と表示名は、宛先の検索に利用されます。標準リレーへの接続には、サービス運用のため通信メタデータが記録される場合があります。</p>
      <p>利用者がカスタム S3 バケットを登録すると、署名 URL を発行するために接続先リレーへアクセス資格情報を送信します。リレーは保存した資格情報を暗号化します。添付ファイルの暗号文は選択したストレージとクライアントの間で転送され、ストレージには運営者の取り扱いが適用されます。</p>
      <h2>法令対応・外部送信・削除申出および開示請求</h2>
      <p>情報流通プラットフォーム対処法（旧プロバイダ責任制限法）に基づく権利侵害情報の送信防止措置（削除申出）・発信者情報開示請求、個人情報保護法に基づく保有個人データの開示・削除請求、および不正利用（マルウェア・なりすまし等）の通報は、公開の GitHub Issue ではなく<strong>非公開の<a href="/legal/abuse/">法務フォーム</a></strong>またはアプリ内の暗号学的通報機能（<code>POST /api/delivery/v1/abuse/report</code>）をご利用ください。</p>
      <p>電気通信事業法の外部送信規律に基づき、利用者が設定したリレー、通知エンドポイント（Web Push / Webhook）、カスタム S3 ストレージ、利用者が明示的に連携した認証プロバイダ（GitHub / OIDC IdP）、および利用者が任意のナレッジパック取得・更新を操作した際の <code>faq.sorane.dev</code> へ、配信・認証・パック取得に必要な範囲の情報のみを送信します。リレーはエンドツーエンド暗号化（E2EE）された本文・添付ファイルを復号・ウイルス検査できないため、受信側での確認・セキュリティ対策を行ってください。</p>
      <p>一般的な不具合報告や技術的な質問には <a href="${repository}/issues/new">GitHub Issues</a> を利用できますが、公開欄のため個人情報・顔写真・書類番号・暗証番号・文書本文・法的申出書面は絶対に投稿しないでください。</p>
    </div>
  </main>`, '/android/privacy/');

const english = (title, description, content, path = '/') => page(title, description, content, path, 'en');
const protocolDesign = `${repository}/blob/main/docs/design/distributed-document-delivery.md`;
const socialGraphDesign = `${repository}/blob/main/docs/design/did-management-and-social-graph.md`;
const storageDesign = `${repository}/blob/main/docs/design/custom-s3-storage.md`;
const schemasEn = `<p><a href="/developers/spec/delivery-relay-v1.openapi.json">OpenAPI</a> · <a href="/developers/spec/delivery-protocol-v2.schema.json">Protocol JSON Schema</a> · <a href="${protocolDesign}">Protocol design</a> · <a href="${socialGraphDesign}">DID &amp; Social Graph</a></p>`;

const homeEn = landing('en', {
  title: 'soraneSend | Encrypted intake forms & evacuee ledger',
  heading: 'Encrypted intake forms and disaster ledgers the server cannot read',
  description: 'soraneSend is a zero-account, end-to-end encrypted intake and application tool with offline QR support. Only the organizer’s device can decrypt responses.',
  open: 'Open the web app',
  startNote: 'No sign-up required. Pick a template, share the link or printable QR, and decrypt submissions on your device.',
  guide: 'Developer guide',
  flowTitle: 'From setup to local decryption',
  flow: [
    ['1. Create an intake', 'Start from a disaster evacuee ledger, application/document submission, or simple survey template in seconds.'],
    ['2. Share link or QR', 'Respondents answer and attach files without an account—even offline via encrypted response QR codes.'],
    ['3. Decrypt on your device', 'Review entries, print PII-free paper QR passes, track supplies or corrections, and export CSV safely.'],
  ],
  featuresTitle: 'What you can do in the web app',
  features: [
    ['Disaster evacuee ledger', 'Manage shelter intake, households, safety disclosure consent, proxy registration with PII-free paper QR passes, supply check-ins, and HQ summary reports.'],
    ['Applications & document intake', 'Collect encrypted forms and file attachments (PDF/photos), manage review statuses, and issue resubmission links for corrections.'],
    ['Offline QR & encrypted backup', 'Keep operating when connectivity drops via camera QR scanning, and transfer your vault with passkey or encrypted backup files.'],
  ],
  integrationTitle: 'Protocol integration & Lab prototype',
  integration: 'Full experimental capabilities (chat, credential wallet, AI guide, PQC audit) remain available in the Lab workbench. External systems can integrate via signed manifests, COSE envelopes, and the relay API.',
  integrationGuide: 'Integration guide',
  api: 'API reference',
  protocol: 'Document delivery design',
  ai: 'AI assistant design',
});

const guideEn = english('Developer Guide | soraneSend', 'Run a local relay and send a synthetic document.', `
  <main id="main" class="shell">
    <header class="doc-head"><h1>Developer Guide</h1><p>Send a synthetic document through a local relay and verify receipt.</p>${noticeEn}</header>
    <div class="doc">
      <section><h2>Start a relay</h2><p>Use Node.js 26 LTS.</p><pre><code>git clone ${repository}.git
cd send
npm ci
npm run build
npm start</code></pre><p>The relay listens on <code>${localBase}</code>. Run <code>npm run dev:worker</code> to evaluate the Cloudflare adapter locally.</p></section>
      <section><h2>Deliver a test document</h2><pre><code>node examples/quickstart.mjs</code></pre><p>The example registers and verifies a manifest, seals a document, opens it as the recipient, and acknowledges delivery.</p><p><a href="${quickstartSource}">Read the runnable example</a></p></section>
      <section><h2>Connect a client</h2><p>The public evaluation endpoint is <code>${evaluationBase}</code>. Select the endpoint in the app or use the one in a verified recipient manifest. The relay uses key challenges for inbox and blob operations. Large signatures and delegated agent sessions use <code>POST /auth/session</code>.</p>
      <p>See the <a href="/developers/phase4/">integration guide</a> for the 3-tier DID Social Graph, storage, authorization, notifications, receipts, and Profile E delegation. <a href="${apiCatalogPath}">API catalog</a></p></section>
      <section><h2>Choose an adapter</h2><p>Evaluate the Cloudflare Worker, Node container, or Rust relay. The Google Cloud deployment runs a relay on Cloud Run with Firestore. Optional features depend on the adapter and deployment configuration.</p><p><a href="${repository}#local-development">Configuration and SDKs</a></p></section>
    </div>
  </main>`, '/developers/');

const phase4En = english('Integration Guide | soraneSend', 'Integrate an evaluation client or relay with soraneSend.', `
  <main id="main" class="shell">
    <header class="doc-head"><h1>Integration Guide</h1><p>Protocol contracts for Web, mobile, service, wallet, and AI agent clients.</p>${noticeEn}${schemasEn}</header>
    <div class="doc">
      <section><h2>1. Core, Social Graph &amp; Optional Profiles (A–E)</h2>
      <p>Clients interoperate starting from <strong>Core</strong> and adopt <strong>Social Graph</strong> and <strong>Profiles A–E</strong> independently:</p>
      <table>
        <thead><tr><th>Layer</th><th>Capabilities</th><th>Key endpoints / constructs</th></tr></thead>
        <tbody>
          <tr><td><strong>Core</strong></td><td><code>did:jwk</code>, signed <code>EndpointManifest</code>, COSE Sign-then-Encrypt (X-Wing preferred), Inbox, Push/Pull S3 Presign &amp; Multipart</td><td><code>/challenge</code>, <code>/auth/session</code>, <code>/manifests/*</code>, <code>/submit</code>, <code>/inbox</code>, <code>/inbox/ack</code>, <code>/blobs/*</code></td></tr>
          <tr><td><strong>Social Graph</strong></td><td>3-tier DIDs (Public Anchor / Pairwise / Thread), <code>Invite</code> / <code>Knock</code> × 3 axes, Pairwise anti-spam, <code>ContactVault</code> 5-state sync lattice</td><td><code>ChannelInvitation</code>, <code>channel.knock</code>, <code>channel.accept</code>, <code>channel.invite-upgrade</code>, <code>EndorsementAttestation</code></td></tr>
          <tr><td><strong>Profile A: Directory</strong></td><td>Public &amp; tenant-scoped blind alias resolution, OIDC/VC binding, TOFU vault</td><td><code>/aliases/bind</code>, <code>/aliases/resolve</code></td></tr>
          <tr><td><strong>Profile B: Realtime</strong></td><td>Binary COSE WebSocket (DO Hibernation), SSE fallback, Web Push / CloudEvents webhooks, WebRTC signaling</td><td><code>/inbox/stream</code>, <code>/inbox/ephemeral</code>, <code>/notifications/subscriptions</code>, <code>webrtc.*</code></td></tr>
          <tr><td><strong>Profile C: eDelivery</strong></td><td>3-layer receipt VCs (submission, relay delivery, recipient verification) &amp; review threads</td><td><code>/receipts/:envelope_id</code>, <code>/threads*</code></td></tr>
          <tr><td><strong>Profile D: Identity Authz</strong></td><td>OID4VCI issuance &amp; OID4VP (SD-JWT VC / ISO 18013-5 mdoc) for Pull datasets &amp; Push intake</td><td><code>oid4vci.*</code>, <code>oid4vp.*</code>, <code>submission_policy.require_oid4vp</code>, <code>x-delivery-oid4vp</code></td></tr>
          <tr><td><strong>Profile E: Delegation &amp; Audit</strong></td><td>Scoped <code>AgentDelegationCredential</code> (including <code>channel:establish</code>), <code>seq++</code> revocation, Passkey HITL <code>ApprovalAttestation</code>, audit chain v2</td><td><code>/auth/session</code> (delegated), <code>agent.approval.*</code>, CLI / MCP / Skills</td></tr>
        </tbody>
      </table></section>

      <section><h2>2. Three-tier DID &amp; 2-primitive × 3-axis Social Graph</h2>
      <p>Use uniform <code>did:jwk</code> across three lifecycle tiers: <strong>Public / Anchor DID</strong> (intake entry point &amp; trust anchor), <strong>Pairwise Relationship DID</strong> (persistent 1-to-1 capability bucket), and <strong>Thread / Ephemeral DID</strong> (per-case / per-collection channel).</p>
      <ul>
        <li><strong>Axis 1 — Establishment Primitive</strong>: bounded <code>Invite</code> (<code>ChannelInvitation</code> with expiry and <code>max_uses</code>; <code>max_uses &gt; 1</code> upgrades each responder onto a distinct Pairwise DID via <code>channel.invite-upgrade</code>) or <code>Knock</code> (public Anchor <code>submission_policy</code> → authenticated channel upgrade).</li>
        <li><strong>Axis 2 — Trust Bootstrap</strong>: OOB, Anchor signature, third-party <code>EndorsementAttestation</code> (never escalates to <code>vc_attested</code>), unified Profile E delegation proof (<code>channel:establish</code> + <code>allowed_target_anchors</code> + mandatory active <code>role: "principal"</code> key), or OID4VP / attribute VC.</li>
        <li><strong>Axis 3 — Operational Parameters &amp; <code>ContactVault</code></strong>: <code>kind</code> (<code>relationship</code> | <code>thread</code>), <code>key_scope</code> (<code>personal</code> | <code>org_duty</code> | <code>role_restricted</code>), and <code>privacy_tier</code> (<code>standard</code> | <code>high</code>; shared Push forbidden on <code>high</code>). Multi-device vault sync uses a 5-state Join-Semilattice (<code>revoked &gt; archived &gt; active &gt; pending_verification &gt; invited</code>) plus orthogonal LWW mute.</li>
      </ul>
      <p><a href="${socialGraphDesign}">Read the DID Management &amp; Social Graph design</a></p></section>

      <section><h2>3. Identity and envelope delivery (Core)</h2><p>Resolve the recipient, verify the signed manifest and trust binding, and select the preferred supported encryption algorithm. Use X-Wing when available and wrap only to keys of the selected algorithm. Bind the document and recipient in the COSE envelope.</p><p>Submit with <code>application/cose</code> and <code>x-delivery-recipient-bucket</code>, or use the JSON COSE wrapper. The relay verifies the envelope ID. Authenticate inbox and acknowledgement operations with a challenge proof or a scoped session.</p></section>
      <section><h2>4. Streaming files and per-account storage</h2><p>The automatic TypeScript client attempts an inline envelope within the 512 KiB binary budget, can offload eligible files through a single signed PUT, and uses multipart for large streams or a selected storage profile. Multipart reserves a random <code>blob_id</code>, encrypts each part once, and places <code>cipher_sha256</code> and <code>plain_sha256</code> in the signed <code>blob_ref</code>. Submit through the relay that issued the reservation.</p>
      <p>With per-account storage enabled, the shared plaintext limit is 10 MB and the default custom limit is 5 GB. Operators can enable 10 GB for a bucket they have verified. Browser access requires CORS support and an exposed <code>ETag</code>. <a href="${storageDesign}">Setup and validation scope</a></p>
      <pre><code>await sealAndDeliverDocumentAuto({
  senderPrivateJwk, senderPublicJwk, recipientManifest, docId,
  filename: file.name, mimeType: file.type || 'application/octet-stream',
  source: file, // or source: file.stream(), size: file.size
  storageBucketId: 'default',
});
await downloadBlobToWritable(relays, opened.payload.blob_ref, opened.docId, destination, {
  auth: recipientAuth,
});</code></pre>
      <p>Stage writer output until verification succeeds. For sender-hosted Pull, apply trust and quarantine policy before contacting the HTTPS URL. Validate the destination and both hashes.</p></section>
      <section><h2>5. Realtime, evidence, identity, and delegation</h2><ul>
      <li>Authenticate inbox streaming with the adapter's supported transport. Browser WebSocket clients send the proof in the initial frame. Keep tokens out of query strings.</li>
      <li>Use the relay's configured notification allowlist. Relay delivery and submission receipts attest to relay actions. A recipient receipt attests to recipient verification.</li>
      <li>Configure trusted issuers before evaluating OID4VP. Test nonce, holder binding, replay prevention, and policy rejection with test credentials. Issuance and some Pull decisions stay with external components.</li>
      <li>Agent and proxy sessions require explicit delegated scopes and the latest principal manifest. Apply a Passkey HITL countersignature when the grant requires human approval, and keep an active <code>role: "principal"</code> key bound on proxy-established channels.</li>
      </ul><p><a href="${protocolDesign}">Protocol profiles and adapter boundaries</a></p></section>
    </div>
  </main>`, '/developers/phase4/');

const entriesEn = entries.replaceAll('(非推奨・互換用)', '(deprecated)')
  .replaceAll('認証 ', 'Authentication ')
  .replaceAll('レスポンス', 'Responses')
  .replaceAll('OpenAPI 定義', 'OpenAPI operation');

const referenceEn = english('API Reference | soraneSend', 'soraneSend relay endpoints and OpenAPI definitions.', `
  <main id="main" class="shell">
    <header class="doc-head"><h1>API Reference</h1>${noticeEn}
      <p>Public evaluation relay <code>${evaluationBase}</code> · Local relay <code>${localBase}</code></p>${schemasEn}
      <p>Error responses include a machine-readable <code>error</code>. Adapter configuration and provider limits apply to blob operations. See <a href="${storageDesign}">storage limits</a> for per-account settings.</p>
    </header>
    <div class="doc ref-grid"><nav class="ref-nav" aria-label="Relay endpoints"><ul>${listing}</ul></nav><div>${entriesEn}</div></div>
  </main>`, '/developers/reference/');

const notFoundEn = english('Page not found | soraneSend', 'The requested page was not found.', `
  <main id="main" class="shell doc-head"><h1>Page not found</h1><p><a href="/">Go to the homepage</a></p></main>`);

const androidPrivacyEn = english('Privacy Policy | soraneSend', 'How the soraneSend Android app handles data.', `
  <main id="main" class="shell">
    <header class="doc-head"><h1>soraneSend Privacy Policy</h1><p>How the soraneSend Android app provided by Sorane handles data.</p></header>
    <div class="doc">
      <h2>Reading and storing identity documents</h2>
      <p>The app reads identity-document chips using NFC only when you start a scan. Depending on the document, fields displayed may include the name, date of birth, address, sex, nationality, expiry date, and portrait. For a physical Japanese My Number Card, the app uses the four-digit input-support PIN you enter to read the card attributes and Individual Number (<code>EF0001</code>), and uses that number internally as verification code A to read the front portrait. The Individual Number is masked by default; card data, the Individual Number, and PINs stay on the device and are never sent to the relay. Submission of the Individual Number is permitted only when you explicitly approve a procedure with a stated purpose summary.</p>
      <p>When saving passport data, the app reads chip data such as the portrait, passport number, and issuer's digital signature. It excludes fingerprint and iris data groups. If you choose to save a portrait or passport data, the app encrypts it on the device with a key derived from a passkey PRF. You can delete it from the app, and clearing the app's data also removes it. Your credential provider handles passkey management and synchronization under its own policies.</p>
      <h2>Local guide and optional knowledge packs</h2>
      <p>The built-in AI guide searches bundled help offline. Only when you explicitly request downloading or updating the optional Govbot FAQ knowledge pack does the app connect over HTTPS to <code>faq.sorane.dev</code>, verify the pack's SHA-256 digest, and store it locally on your device. Questions remain on the device and are never sent to <code>faq.sorane.dev</code> or any relay. You can delete downloaded packs in the app at any time.</p>
      <h2>Document delivery</h2>
      <p>Sending a document, message, or receipt passes encrypted data and the identifiers and network information needed for delivery to the configured relay and destination system. The default relay removes acknowledged envelopes from the inbox and ordinarily retains unacknowledged envelopes for 30 days. Shared attachments are eligible for deletion after all recipients acknowledge them. Other relays are subject to their operators' policies.</p>
      <p>Discovery uses the public keys and destination details you choose to publish, as well as registered aliases and display names. The default relay may log network metadata to operate the service.</p>
      <p>When you register a custom S3 bucket, its access credentials are sent to the configured relay so it can sign upload and download requests. The relay encrypts stored credentials. Encrypted attachment content is transferred to and from the selected storage provider, whose policies apply.</p>
      <h2>Legal requests, takedowns, and abuse reports</h2>
      <p>For statutory takedown or sender-identification disclosure requests (including under the Japanese Information Distribution Platform Act), personal-data access/erasure requests (APPI), or abuse/malware reports, do <strong>not</strong> use public GitHub Issues. Use the confidential <a href="/legal/abuse/">legal request form</a> or submit a cryptographically verifiable report via <code>POST /api/delivery/v1/abuse/report</code>.</p>
      <p>Because soraneSend uses end-to-end encryption (E2EE), relays cannot decrypt or virus-scan attachments. Recipients should inspect attachment warnings and use local endpoint security tools.</p>
      <p>For non-confidential software bugs, you may use <a href="${repository}/issues/new">GitHub Issues</a>; never post portraits, document numbers, PINs, document contents, or legal notices there.</p>
    </div>
  </main>`, '/android/privacy/');

const legalTerms = page('soraneSend — 利用規約（ドラフト）', 'soraneSend リレーおよびクライアント利用規約（弁護士レビュー用ドラフト）', `
  <main id="main" class="prose">
    <div class="shell">
      <h1>soraneSend 利用規約（ドラフト）</h1>
      <p><strong>注記:</strong> 本ページは法務レビュー用のドラフトです。本番運用開始前に顧問弁護士の確認を経て確定されます。</p>
      <h2>1. 適用範囲と E2EE アーキテクチャ</h2>
      <p>soraneSend は、エンドツーエンド暗号化（E2EE）を用いた文書・メッセージ配送プロトコルおよびリレーサービスです。公開リレーは暗号化されたエンベロープのみを中継し、メッセージ本文や添付ファイルの内容を復号・閲覧・ウイルススキャンすることは技術的にできません。受信ファイルの安全性検証（拡張子・MIME 検証およびローカル AV スキャン）は利用者の責任で行ってください。</p>
      <h2>2. 禁止事項</h2>
      <ul>
        <li>マルウェア・ランサムウェア・フィッシング・不正アクセスを目的としたコンテンツの送信</li>
        <li>児童性的虐待記録物（CSAM）その他法令で禁止される違法コンテンツの流通</li>
        <li>第三者の著作権・商標権・プライバシー・名誉その他の権利を侵害する行為</li>
        <li>なりすまし、スパム送信、リレーへの過負荷攻撃その他サービス運営を妨害する行為</li>
      </ul>
      <h2>3. 利用停止・テイクダウンおよびリピートインフリンジャー方針</h2>
      <p>有効な法令上の要請、裁判所命令、DMCA 通知、または暗号学的に検証可能な通報（<code>POST /api/delivery/v1/abuse/report</code>）を受領した場合、運営者は対象アカウントまたはエンベロープの配送停止（HTTP <code>451 Unavailable For Legal Reasons</code>）および証拠保全（Legal Hold）を行うことがあります。著作権侵害等の違反を繰り返す利用者（リピートインフリンジャー：原則 3 回の有効なストライク）については、アカウントを恒久的に利用停止します。</p>
      <h2>4. 理由説明および異議申立（EU DSA / DMCA）</h2>
      <p>停止・制限措置を行った場合、運営者は理由説明書（Statement of Reasons）を記録し、対象者からの異議申立（DMCA Counter-Notice を含む）を非公開窓口 <a href="/legal/abuse/">法務フォーム</a>で受け付けます。</p>
    </div>
  </main>`, '/legal/terms/', 'ja');

const legalTermsEn = page('soraneSend — Terms of Service (Draft)', 'Terms of Service for soraneSend relay and clients (draft pending legal review)', `
  <main id="main" class="prose">
    <div class="shell">
      <h1>soraneSend Terms of Service (Draft)</h1>
      <p><strong>Notice:</strong> This document is a pre-launch draft pending final review by legal counsel.</p>
      <h2>1. Scope &amp; End-to-End Encryption (E2EE)</h2>
      <p>soraneSend provides an end-to-end encrypted document and message delivery protocol and relay service. Relays forward ciphertext only and cannot decrypt, inspect, or virus-scan message payloads or attachments. Recipients remain responsible for reviewing client-side safety warnings and running local endpoint antivirus checks.</p>
      <h2>2. Prohibited Conduct</h2>
      <ul>
        <li>Distributing malware, ransomware, phishing lures, or exploits.</li>
        <li>Distributing child sexual abuse material (CSAM) or other unlawful content.</li>
        <li>Infringing third-party copyrights, trademarks, privacy, or other legal rights.</li>
        <li>Impersonation, spam, abuse of relay capacity, or interference with service integrity.</li>
      </ul>
      <h2>3. Enforcement, Takedowns &amp; Repeat-Infringer Policy</h2>
      <p>Upon receiving a valid statutory order, DMCA notice, or cryptographically verifiable abuse report (<code>POST /api/delivery/v1/abuse/report</code>), the operator may suspend delivery (HTTP <code>451 Unavailable For Legal Reasons</code>) and apply a Legal Hold. Accounts that repeatedly infringe third-party rights (repeat infringers; default threshold: 3 confirmed strikes) are subject to permanent termination.</p>
      <h2>4. Statement of Reasons &amp; Redress (EU DSA / DMCA)</h2>
      <p>Enforcement actions record a Statement of Reasons. Affected users may submit appeals or DMCA Counter-Notices through the <a href="/legal/abuse/">legal request form</a>.</p>
    </div>
  </main>`, '/legal/terms/', 'en');

const legalPrivacy = page('soraneSend — プライバシーポリシー（ドラフト）', 'soraneSend サービス共通プライバシーポリシー（APPI / GDPR 対応ドラフト）', `
  <main id="main" class="prose">
    <div class="shell">
      <h1>soraneSend プライバシーポリシー（ドラフト）</h1>
      <p><strong>注記:</strong> 本ページは法務レビュー用のドラフトです。Android アプリ固有の権限詳細は <a href="/android/privacy/">Android プライバシーポリシー</a> もご参照ください。</p>
      <h2>1. 取得する情報とデータ最小化</h2>
      <ul>
        <li><strong>公開鍵マニフェスト・エイリアス:</strong> 配送先解決のために利用者が自ら公開した公開鍵・表示名・エイリアス。</li>
        <li><strong>暗号化エンベロープ:</strong> 受信者による ACK 後または最長 30 日で自動削除されます（Legal Hold 対象を除く）。</li>
        <li><strong>アクセス監査ログ（Write-Only 暗号化）:</strong> 法令に基づく発信者情報開示請求等への対応のため、送信・公開操作時の接続元 IP と UTC タイムスタンプを <strong>P-256 ECIES 公開鍵で Write-Only 暗号化</strong> して保存します。リレー本体は秘密鍵を保持せず、通常運用中に平文の接続元情報を閲覧できません。ログは原則 90 日で自動消去されます。</li>
      </ul>
      <h2>2. 利用者の権利（個人情報保護法・GDPR 自己開示 / 削除）</h2>
      <p>利用者は Web アプリ設定画面または認証済み API（<code>GET /api/delivery/v1/self/export</code> / <code>DELETE /api/delivery/v1/self</code>）により、リレー上に保持されている自身のマニフェスト・通知購読・未受領エンベロープをいつでもエクスポートまたは即時削除できます。ただし、法令に基づく有効な Legal Hold 期間中は削除が保留（HTTP <code>423 Locked</code>）されます。</p>
      <h2>3. お問い合わせ窓口</h2>
      <p>保有個人データの開示・訂正・利用停止・削除に関するお問い合わせは <a href="/legal/abuse/">法務フォーム</a>からご連絡ください。</p>
    </div>
  </main>`, '/legal/privacy/', 'ja');

const legalPrivacyEn = page('soraneSend — Privacy Policy (Draft)', 'Service-wide Privacy Policy for soraneSend (APPI / GDPR draft)', `
  <main id="main" class="prose">
    <div class="shell">
      <h1>soraneSend Privacy Policy (Draft)</h1>
      <p><strong>Notice:</strong> This document is a pre-launch draft pending final legal review. For Android-specific device permissions, see the <a href="/android/privacy/">Android Privacy Policy</a>.</p>
      <h2>1. Data Minimization &amp; Retention</h2>
      <ul>
        <li><strong>Public Key Manifests &amp; Aliases:</strong> Public keys, display names, and aliases you choose to publish for discovery.</li>
        <li><strong>Encrypted Envelopes:</strong> Deleted upon recipient acknowledgment or automatically after 30 days (unless subject to an active Legal Hold).</li>
        <li><strong>Write-Only Encrypted Access Audit Logs:</strong> To comply with statutory disclosure orders, connection metadata (source IP and UTC millisecond timestamp) is sealed at write time with an offline <strong>P-256 ECIES public key</strong>. The relay runtime holds no decryption key and cannot read plaintext network logs. Records expire automatically after 90 days by default.</li>
      </ul>
      <h2>2. Your Rights (APPI / GDPR Self-Service Export &amp; Erasure)</h2>
      <p>You may export or erase your published manifest, push subscriptions, and pending envelopes at any time via the Web app Settings or authenticated endpoints (<code>GET /api/delivery/v1/self/export</code> and <code>DELETE /api/delivery/v1/self</code>). Erasure is deferred (HTTP <code>423 Locked</code>) only while an active statutory Legal Hold applies.</p>
      <h2>3. Contact</h2>
      <p>For privacy inquiries or data-subject requests, use the <a href="/legal/abuse/">legal request form</a>.</p>
    </div>
  </main>`, '/legal/privacy/', 'en');

const legalAbuse = page('soraneSend — 法務・権利侵害・通報窓口', '情報流通プラットフォーム対処法・著作権侵害通知・CSAM・脆弱性報告の非公開窓口', `
  <main id="main" class="prose">
    <div class="shell">
      <h1>法務・権利侵害・不正利用通報窓口</h1>
      <p>権利侵害・違法コンテンツ・マルウェア・発信者情報開示請求その他の法的通知は、公開の GitHub Issue ではなく以下の<strong>非公開専用窓口</strong>へご連絡ください。本窓口は <code>send.sorane.dev</code> 上で提供される公開評価用リレーを対象としており、第三者が独自に運用するセルフホストリレーについては各運用者へお問い合わせください。</p>
      ${legalIntakeSection('ja', legalIntake, escape)}
      <p>セキュリティ脆弱性の報告は <a href="/.well-known/security.txt">セキュリティ窓口</a>をご利用ください。</p>
      <h2>1. アプリ内からの暗号学的通報（Message Franking）</h2>
      <p>受信した不審メッセージ・マルウェアについては、Web アプリの受信メッセージ横にある「Report」ボタン、または <code>POST /api/delivery/v1/abuse/report</code> から署名付き通報を送信できます。送信者署名・リレー受領証明を検証することで、E2EE を維持したまま改ざん不能な証拠として審査します。</p>
      <h2>2. 発信者情報開示請求・消去禁止命令（情報流通プラットフォーム対処法）</h2>
      <p>裁判所命令または正当な開示・保全要請の際は、対象アカウントの <code>key_hash</code> または <code>envelope_id</code>、対象日時（UTC）、事件番号および法的根拠を<a href="#legal-intake">法務フォーム</a>に記入してください。</p>
      <h2>3. 著作権侵害通知 / 異議申立</h2>
      <p>著作権侵害に関する削除申出（DMCA 等に準拠した通知を含む）および異議申立（Counter-Notice）は、<a href="#legal-intake">法務フォーム</a>で受け付けます。</p>
      <h2>4. CSAM（児童性的虐待記録物）ゼロトレランス</h2>
      <p>CSAM に関する通報を受領した場合、対象アカウント・エンベロープに対し自動的に 90 日間の証拠保全（Legal Hold）を適用し、直ちに停止措置を行うとともに、適用法令に基づき管轄当局等へ速やかに通報します。</p>
    </div>
  </main>`, '/legal/abuse/', 'ja');

const legalAbuseEn = page('soraneSend — Legal & Abuse Notice', 'Confidential legal, statutory disclosure, copyright notice, CSAM, and security reporting desk', `
  <main id="main" class="prose">
    <div class="shell">
      <h1>Legal &amp; Abuse Reporting Desk</h1>
      <p>Do <strong>not</strong> submit legal notices, personal data, or abuse evidence to public GitHub Issues. Use our confidential channels below. This desk covers the public evaluation relay hosted at <code>send.sorane.dev</code>; independent self-hosted relay operators are responsible for their own compliance and notices.</p>
      ${legalIntakeSection('en', legalIntake, escape)}
      <p>To report a vulnerability, use the <a href="/.well-known/security.txt">security contact</a>.</p>
      <h2>1. Cryptographically Verified Abuse Reports (Message Franking)</h2>
      <p>Recipients can report abusive or malicious messages directly via the Web app's per-message <em>Report</em> button or <code>POST /api/delivery/v1/abuse/report</code>. Reports carry cryptographic proofs without weakening general E2EE confidentiality.</p>
      <h2>2. Statutory Disclosure Orders &amp; Legal Holds</h2>
      <p>Law enforcement and statutory disclosure requests (including under Japan's Information Distribution Platform Act) should include the target <code>key_hash</code> or <code>envelope_id</code>, UTC timestamp range, case reference, and legal authority, submitted through the <a href="#legal-intake">legal request form</a>.</p>
      <h2>3. Copyright Infringement Notices &amp; Counter-Notices</h2>
      <p>Copyright takedown notices and counter-notices may be submitted through the <a href="#legal-intake">legal request form</a>.</p>
      <h2>4. CSAM Zero-Tolerance</h2>
      <p>Verified CSAM reports automatically trigger a 90-day Legal Hold, immediate account suspension, and reporting to competent authorities in accordance with applicable law.</p>
    </div>
  </main>`, '/legal/abuse/', 'en');

async function output(path, write) {
  const target = new URL('dist/' + path, root);
  await mkdir(new URL(dirname(path) + '/', new URL('dist/', root)), { recursive: true });
  await write(target);
}

const appFiles = (await readdir(new URL('site/app/', root), { withFileTypes: true }))
  .filter((entry) => entry.isFile())
  .map((entry) => entry.name);
const guideFiles = (await readdir(new URL('site/guide/', root), { withFileTypes: true }))
  .filter((entry) => entry.isFile())
  .map((entry) => entry.name);
const labFiles = (await readdir(new URL('site/lab/', root), { withFileTypes: true }))
  .filter((entry) => entry.isFile())
  .map((entry) => entry.name);
const autoFetchMarkWasm =
  process.env.WORKERS_CI === '1'
  || process.env.CF_PAGES === '1'
  || process.env.SORANE_AUTO_FETCH_MARK_WASM === '1';
if (autoFetchMarkWasm) {
  const stagedCore = new URL('site/app/wasm/mark/core/sorane_mark_bg.wasm', root);
  const stagedDiagrams = new URL('site/app/wasm/mark/diagrams/sorane_mark_bg.wasm', root);
  const hasCore = await stat(stagedCore).then((s) => s.isFile()).catch(() => false);
  const hasDiagrams = await stat(stagedDiagrams).then((s) => s.isFile()).catch(() => false);
  if (!hasCore || !hasDiagrams) {
    console.log('[build:site] fetching pinned @sorane/mark Wasm (core + diagrams)...');
    await fetchMarkWasmAssets({
      outDir: fileURLToPath(new URL('site/app/wasm/', root)),
      fromDir: '',
      govXmlOnly: false,
      markOnly: true,
      diagrams: true,
      allMarkFences: false,
      ifMissing: true,
    });
  }
}
const hasStagedWasm = await stat(new URL('site/app/wasm/', root)).then((s) => s.isDirectory()).catch(() => false);
const spotFiles = (await readdir(new URL('site/spot/', root))).filter((file) => file !== 'sw.js');
const onlineFormHtml = (await readFile(new URL('site/spot/index.html', root), 'utf8'))
  .replace('帳票に回答する | soraneSpot', 'フォームに回答する | soraneSend')
  .replace('</title>', '</title>\n  <meta name="robots" content="noindex">')
  .replace('href="./spot.css"', `href="/spot/spot.css" integrity="${spotCssIntegrity}" crossorigin="anonymous"`)
  .replace('src="./spot.js"', `src="/spot/spot.js" integrity="${spotJsIntegrity}" crossorigin="anonymous"`)
  .replace('class="brand" href="./"', 'class="brand" href="/app/"')
  .replace('> soraneSpot</a>', '> soraneSend</a>');

const protocolFiles = (await readdir(new URL('protocol/', root))).filter((f) => f.endsWith('.js'));
if (protocolFiles.length === 0) {
  throw new Error('Compiled protocol/*.js files not found. Run `npm run build` before `site/build.mjs`.');
}
const vendorFiles = (await readdir(new URL('protocol/vendor/', root))).filter((f) => f.endsWith('.mjs'));
// Google Play app signing certificate for the distributed dev.sorane.send APK.
const playAppSigningFingerprint = '8B:35:88:69:17:E3:6C:96:7E:CD:63:4D:AF:DB:C6:ED:E6:CB:5A:08:BE:31:6E:93:99:28:16:64:16:B9:AB:AD';
const signerConfig = process.env.SEND_ANDROID_SIGNING_CERT_SHA256?.trim() || playAppSigningFingerprint;
const androidSigners = [...new Set(signerConfig.split(',').map((value) => value.trim().toUpperCase()))];
if (androidSigners.some((value) => !/^[A-F0-9]{2}(?::[A-F0-9]{2}){31}$/.test(value))) {
  throw new Error('SEND_ANDROID_SIGNING_CERT_SHA256 must list comma-separated SHA-256 certificate fingerprints');
}

const assetLinks = [{
  relation: [
    'delegate_permission/common.handle_all_urls',
    'delegate_permission/common.get_login_creds',
  ],
  target: { namespace: 'android_app', package_name: 'dev.sorane.send', sha256_cert_fingerprints: androidSigners },
}];

// Apple App ID (<TeamID>.<BundleID>) for iOS/macOS Universal Links & WebCredentials.
const appleAppId = (process.env.SEND_APPLE_APP_ID?.trim() || 'B9XQU4JP48.dev.sorane.send');
if (!/^[A-Z0-9]{10}\.[A-Za-z0-9.-]+$/.test(appleAppId)) {
  throw new Error('SEND_APPLE_APP_ID must match <10-char TeamID>.<BundleID>');
}
const appleAppSiteAssociation = {
  applinks: {
    details: [{
      appIDs: [appleAppId],
      components: [
        { '/': '/app/guide/*', comment: 'Signed Procedure Portal & Concierge deep links' },
        { '/': '/app/guide', comment: 'Procedure Portal root' },
        { '/': '/app/form/*', comment: 'Online E2EE form links' },
        { '/': '/app/form', comment: 'Online E2EE form root' },
        { '/': '/spot/*', comment: 'Spot intake links' },
        { '/': '/spot', comment: 'Spot intake root' },
        { '/': '/identity/complete', comment: 'Mikaki link_only approval completion cue' },
      ],
    }],
  },
  webcredentials: { apps: [appleAppId] },
};

const securityTxt = [
  'Contact: mailto:security@sorane.dev',
  'Contact: https://send.sorane.dev/legal/abuse/',
  'Contact: https://github.com/sorane-dev/send/security/advisories/new',
  'Policy: https://send.sorane.dev/legal/abuse/',
  'Preferred-Languages: ja, en',
  'Canonical: https://send.sorane.dev/.well-known/security.txt',
  'Expires: 2027-12-31T23:59:59.000Z',
  '',
].join('\n');

const eappGuideJa = page('電子申請スイート・文選明朝ガイド | soraneSend', '自治体災害BCP・企業人事/マイナンバー・B2B高機密取引先審査の3領域電子申請と、文選明朝（Bunsen Mincho）によるIVS/外字統一表示。', `
  <main id="main" class="shell">
    <header class="doc-head">
      <h1>電子申請スイート &amp; 文選明朝（Bunsen Mincho）ガイド</h1>
      <p>soraneSend は、役割分離暗号化（E2EE）・大容量 Claim Check Blob・Token Status List 失効連携・改ざん検知可能な <code>COSE_Sign1</code> ハッシュチェーン監査ログを共通基盤に、3 領域の実務テンプレートと文選明朝（<code>soraneXml</code> 互換）による IVS / 行政事務標準文字の統一表示を提供します。</p>
    </header>
    <div class="doc">
      ${evaluationNotice}
      <section>
        <h2>1. 対応 4 領域・5 本の実務テンプレート</h2>
        <table>
          <thead><tr><th>領域</th><th>テンプレート</th><th>外部担当ロール</th><th>発行 VC</th><th>運用 CLI</th></tr></thead>
          <tbody>
            <tr><td>自治体・災害 BCP（避難所）</td><td><code>shelter-evacuee-bcp.procedure.md</code></td><td><code>medical_officer</code></td><td><code>shelter-evacuee-pass-v1</code></td><td><code>scripts/municipal-audit-export.mjs</code></td></tr>
            <tr><td>自治体・災害 BCP（罹災証明）</td><td><code>risai-shomei-field.procedure.md</code></td><td><code>damage_inspector</code></td><td><code>risai-certificate-v1</code></td><td><code>scripts/risai-reconcile.mjs</code></td></tr>
            <tr><td>自治体・福祉（児童手当・dCBOR/XML）</td><td><code>child-allowance.procedure.md</code></td><td><code>my_number_officer</code>, <code>welfare_finance_officer</code></td><td><code>child-allowance-notice-v1</code></td><td><code>scripts/application-payload-cli.mjs</code></td></tr>
            <tr><td>企業人事・マイナンバー収集</td><td><code>hr-mynumber-onboarding.procedure.md</code></td><td><code>my_number_officer</code>, <code>payroll_officer</code></td><td><code>hr-employee-id-v1</code></td><td><code>scripts/hr-mynumber-ops.mjs</code></td></tr>
            <tr><td>B2B 高機密・取引先審査</td><td><code>b2b-vendor-screening.procedure.md</code></td><td><code>compliance_officer</code>, <code>finance_officer</code></td><td><code>b2b-qualified-vendor-v1</code></td><td><code>scripts/b2b-vendor-ops.mjs</code></td></tr>
          </tbody>
        </table>
        <p>罹災証明書・児童手当・入社手続き/マイナンバー収集を含む<strong>全 5 本の実務テンプレート</strong>が Web Spot（<code>/spot/</code> / <code>/app/form/</code>）で利用可能です。本人確認必須テンプレートでは、主催者設定に登録した IACA ルート証明書（DER / PEM）に基づく署名付き <code>openid4vp-v1-signed</code> JAR を発行し、申請者は W3C Digital Credentials API（OS ウォレット / マイナンバーカード mdoc）で暗号化提示できます。<code>from_id_claim</code> 項目は空欄での自動転記および手入力との照合（異体字・表記揺れは fail-closed 要人手確認）に対応しています。</p>
      </section>
      <section>
        <h2>2. 文選明朝（Bunsen Mincho）4 層フォントプロバイダー</h2>
        <p><code>protocol/bunsen-font.ts</code> は <code>sorane-dev/xml</code> と同一設計の文書全体統一フォント適用を提供します。外字・IVS（<code>葛󠄂</code> / <code>辻󠄃</code> / <code>𠮷</code> / <code>髙</code> / <code>﨑</code>）部分だけ別フォントが混ざることを防ぎ、サンドボックスプレビュー（<code>script-src 'none'</code> / <code>connect-src 'none'</code> 維持）内で安全に表示します。</p>
        <ol class="steps">
          <li><strong>ローカル読込 / 埋込</strong>: プレビューモーダルの「フォント読込 (.woff2/.ttf)」から完全オフライン適用（LGWAN 環境対応）。</li>
          <li><strong>動的サブセットプロキシ</strong>: 同一オリジン <code>POST /api/font-subset</code> へソート済みコードポイント・IVS 集合のみ送信し、文書全体に WOFF2 を適用。</li>
          <li><strong>静的 WOFF2 チャンクバンドル</strong>: <code>unicode-range</code> + SHA-384 SRI 検証付きチャンクをオンデマンド取得。</li>
          <li><strong>OS ローカルフォールバック</strong>: 端末に導入済みの <code>Bunsen Mincho</code> / <code>文選明朝</code> / <code>IPAmjMincho</code> を優先利用。</li>
        </ol>
      </section>
      <section>
        <h2>3. 統合検証・設計書リンク</h2>
        <pre><code># 全テンプレートのパース・コンパイル・VC 漏えい・Spot v2 項目数上限を一括検査
node scripts/eapp-verify.mjs --mode catalog

# Domain 1 / 2 / 3 いずれかの監査チェーン JSON を独立検証
node scripts/eapp-verify.mjs --mode verify-audit --verify audit.json --signer-did "did:jwk:..."

# Manifest 署名・ペアワイズ鍵分離・テンプレート必須ロール充足性を検証
node scripts/eapp-verify.mjs --mode check-manifest --manifest manifest.json --template docs/templates/b2b-vendor-screening.procedure.md</code></pre>
        <ul class="doc-links">
          <li><a href="${repository}/blob/main/docs/design/electronic-application-suite-ja.md">電子申請スイート統合アーキテクチャ設計書</a></li>
          <li><a href="${repository}/blob/main/docs/design/enterprise-hr-mynumber-ja.md">企業人事・マイナンバー収集設計書</a></li>
          <li><a href="${repository}/blob/main/docs/design/b2b-vendor-screening-ja.md">B2B 取引先審査・職務分掌設計書</a></li>
          <li><a href="${repository}/blob/main/docs/manual/user-manual-ja.md">利用者・現場運用者マニュアル</a></li>
        </ul>
      </section>
    </div>
  </main>`, '/developers/e-application/', 'ja');

const eappGuideEn = page('Electronic Application Suite & Bunsen Mincho | soraneSend', 'Role-isolated E2EE electronic applications across Municipal BCP, Enterprise HR/My Number, and B2B Vendor Screening, with unified Bunsen Mincho IVS font rendering.', `
  <main id="main" class="shell">
    <header class="doc-head">
      <h1>Electronic Application Suite &amp; Bunsen Mincho</h1>
      <p>Built on role-isolated E2EE envelopes, encrypted Claim Check blobs, Token Status List revocation, and tamper-evident <code>COSE_Sign1</code> hash-chained audit logs, soraneSend provides three production electronic application domains alongside unified full-document Bunsen Mincho (文選明朝) IVS/MJ+ font rendering compatible with <code>sorane-dev/xml</code>.</p>
    </header>
    <div class="doc">
      ${noticeEn}
      <section>
        <h2>1. Production Domains &amp; Templates</h2>
        <table>
          <thead><tr><th>Domain</th><th>Template</th><th>External Role Keys</th><th>VC Template</th><th>Offline CLI</th></tr></thead>
          <tbody>
            <tr><td>Municipal Disaster BCP (Shelter)</td><td><code>shelter-evacuee-bcp.procedure.md</code></td><td><code>medical_officer</code></td><td><code>shelter-evacuee-pass-v1</code></td><td><code>scripts/municipal-audit-export.mjs</code></td></tr>
            <tr><td>Municipal Disaster BCP (Damage Cert)</td><td><code>risai-shomei-field.procedure.md</code></td><td><code>damage_inspector</code></td><td><code>risai-certificate-v1</code></td><td><code>scripts/risai-reconcile.mjs</code></td></tr>
            <tr><td>Municipal Welfare (Child Allowance / dCBOR)</td><td><code>child-allowance.procedure.md</code></td><td><code>my_number_officer</code>, <code>welfare_finance_officer</code></td><td><code>child-allowance-notice-v1</code></td><td><code>scripts/application-payload-cli.mjs</code></td></tr>
            <tr><td>Enterprise HR &amp; My Number</td><td><code>hr-mynumber-onboarding.procedure.md</code></td><td><code>my_number_officer</code>, <code>payroll_officer</code></td><td><code>hr-employee-id-v1</code></td><td><code>scripts/hr-mynumber-ops.mjs</code></td></tr>
            <tr><td>B2B High-Confidentiality Vendor Screening</td><td><code>b2b-vendor-screening.procedure.md</code></td><td><code>compliance_officer</code>, <code>finance_officer</code></td><td><code>b2b-qualified-vendor-v1</code></td><td><code>scripts/b2b-vendor-ops.mjs</code></td></tr>
          </tbody>
        </table>
        <p><strong>All five production templates</strong> — including Risai Shomei, Child Allowance, and HR My Number onboarding — run end-to-end in Web Spot (<code>/spot/</code> and <code>/app/form/</code>). Identity-gated templates emit signed <code>openid4vp-v1-signed</code> JAR requests pinned to organizer-registered IACA root certificates (DER/PEM), verify W3C Digital Credentials API mdoc presentations with replay protection, and auto-transcribe or fail-closed match <code>from_id_claim</code> fields.</p>
      </section>
      <section>
        <h2>2. Bunsen Mincho 4-Tier Font Provider</h2>
        <p><code>protocol/bunsen-font.ts</code> extracts full-document codepoints and IVS/SVS/CJK Extension sequences and applies a single font family across the entire sandboxed preview (preserving <code>script-src 'none'</code> and <code>connect-src 'none'</code>):</p>
        <ol class="steps">
          <li><strong>Local / Embedded Font</strong>: Load <code>.woff2</code> / <code>.ttf</code> / <code>.otf</code> directly in the browser for air-gapped offline rendering.</li>
          <li><strong>Dynamic Subset Proxy</strong>: Same-origin <code>POST /api/font-subset</code> accepting sorted codepoints &amp; IVS sequences only.</li>
          <li><strong>Static WOFF2 Chunk Bundle</strong>: On-demand chunks verified with SHA-384 Subresource Integrity.</li>
          <li><strong>System Local Fallback</strong>: Prefers OS-installed <code>Bunsen Mincho</code> / <code>文選明朝</code> / <code>IPAmjMincho</code>.</li>
        </ol>
      </section>
      <section>
        <h2>3. Unified Verification CLI</h2>
        <pre><code>node scripts/eapp-verify.mjs --mode catalog
node scripts/eapp-verify.mjs --mode verify-audit --verify audit.json --signer-did "did:jwk:..."
node scripts/eapp-verify.mjs --mode check-manifest --manifest manifest.json --template docs/templates/b2b-vendor-screening.procedure.md</code></pre>
      </section>
    </div>
  </main>`, '/developers/e-application/', 'en');

await Promise.all([
  ...Object.entries({
    'index.html': homeEn,
    'developers/index.html': guideEn,
    'developers/phase4/index.html': phase4En,
    'developers/e-application/index.html': eappGuideEn,
    'developers/reference/index.html': referenceEn,
    '404.html': notFoundEn,
    [apiCatalogPath.slice(1)]: JSON.stringify(apiCatalog, null, 2) + '\n',
    '.well-known/assetlinks.json': JSON.stringify(assetLinks, null, 2) + '\n',
    '.well-known/apple-app-site-association': JSON.stringify(appleAppSiteAssociation, null, 2) + '\n',
    '.well-known/security.txt': securityTxt,
    'llms.txt': llms,
    'sitemap.xml': '<?xml version="1.0" encoding="UTF-8"?>\n'
      + '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
      + ['/', '/developers/', '/developers/phase4/', '/developers/e-application/', '/developers/reference/', '/legal/terms/', '/legal/privacy/', '/legal/abuse/'].flatMap(
        (route) => [route, '/ja' + route].map((pagePath) => `  <url><loc>${siteOrigin}${pagePath}</loc></url>\n`),
      ).join('') + '</urlset>\n',
    'android/privacy/index.html': androidPrivacyEn,
    'legal/terms/index.html': legalTermsEn,
    'legal/privacy/index.html': legalPrivacyEn,
    'legal/abuse/index.html': legalAbuseEn,
    'ja/index.html': home,
    'ja/developers/index.html': guide,
    'ja/developers/phase4/index.html': phase4Guide,
    'ja/developers/e-application/index.html': eappGuideJa,
    'ja/developers/reference/index.html': reference,
    'ja/android/privacy/index.html': androidPrivacy,
    'ja/legal/terms/index.html': legalTerms,
    'ja/legal/privacy/index.html': legalPrivacy,
    'ja/legal/abuse/index.html': legalAbuse,
    '_headers': '/*\n' +
      '  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\n' +
      '  Permissions-Policy: accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()\n' +
      '  X-Frame-Options: DENY\n' +
      '  Cross-Origin-Opener-Policy: same-origin\n' +
      '  X-Content-Type-Options: nosniff\n  Referrer-Policy: strict-origin-when-cross-origin\n' +
      `  Link: <${apiCatalogPath}>; rel="api-catalog"\n` +
      '/.well-known/security.txt\n  Content-Type: text/plain; charset=utf-8\n  Cache-Control: public, max-age=3600\n' +
      `${apiCatalogPath}\n  Content-Type: application/linkset+json; profile="${apiCatalogProfile}"\n` +
      '/.well-known/apple-app-site-association\n  Content-Type: application/json\n' +
      `${protocolSchemaPath}\n  Content-Type: application/schema+json\n` +
      '/\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/index.html\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/404.html\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/developers/*\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/android/privacy/*\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      ['/legal/terms/*', '/legal/privacy/*', '/ja/', '/ja/index.html', '/ja/developers/*',
        '/ja/android/privacy/*', '/ja/legal/terms/*', '/ja/legal/privacy/*'].map((path) =>
        path + "\n  Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\n").join('') +
      ['/legal/abuse/*', '/ja/legal/abuse/*'].map((path) =>
        path + '\n  Content-Security-Policy: ' + legalFormPolicy + '\n').join('') +
      '/assets/*\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/app/*\n' +
      "  Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self' data:; connect-src 'self' https: wss:; img-src 'self' data: blob:; frame-src 'self' blob:; manifest-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/lab/*\n' +
      "  Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self' data:; connect-src 'self' https: wss:; img-src 'self' data: blob:; frame-src 'self'; manifest-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\n" +
      '/spot/*\n' +
      `  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' ${siteOrigin}; img-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\n`,
  }).map(([path, html]) => output(path, (target) => writeFile(target, html))),
  ...appFiles.map((f) => output('app/' + f, (target) => copyFile(new URL('site/app/' + f, root), target))),
  ...guideFiles.map((f) => output('app/guide/' + f, (target) => copyFile(new URL('site/guide/' + f, root), target))),
  ...labFiles.map((f) => output('lab/' + f, (target) => copyFile(new URL('site/lab/' + f, root), target))),
  ...(hasStagedWasm
    ? [cp(new URL('site/app/wasm/', root), new URL('dist/app/wasm/', root), { recursive: true })]
    : []),
  output('app/site-entry.procedure.md', (target) => copyFile(new URL('docs/templates/site-entry.procedure.md', root), target)),
  output('app/employee-onboarding.procedure.md', (target) => copyFile(new URL('docs/templates/employee-onboarding.procedure.md', root), target)),
  ...['study-session', 'social-gathering', 'shelter-registration', 'shelter-evacuee-bcp', 'risai-shomei-field', 'disaster-relief-benefit', 'child-allowance', 'hr-mynumber-onboarding', 'b2b-vendor-screening', 'sorane-contributor-onboarding', 'sorane-committer-key'].map((id) => output(
    `app/${id}.procedure.md`,
    (target) => copyFile(new URL(`docs/templates/${id}.procedure.md`, root), target),
  )),
  output('app/form/index.html', (target) => writeFile(target, onlineFormHtml)),
  ...spotFiles.map((f) => output('spot/' + f, (target) => copyFile(new URL('site/spot/' + f, root), target))),
  ...protocolFiles.map((f) => output('app/protocol/' + f, async (target) => {
    const source = new URL('protocol/' + f, root);
    if (f !== 'findability.js' || siteOrigin === productionOrigin) return copyFile(source, target);
    const code = await readFile(source, 'utf8');
    const deployment = code.replace(/^export const DEFAULT_PUBLIC_RELAY_URL = .*;$/m,
      `export const DEFAULT_PUBLIC_RELAY_URL = ${JSON.stringify(siteOrigin)};`);
    if (code === deployment) throw new Error('Default relay origin could not be set for this deployment');
    return writeFile(target, deployment);
  })),
  ...vendorFiles.map((f) => output('app/protocol/vendor/' + f, (target) => copyFile(new URL('protocol/vendor/' + f, root), target))),
  output('assets/sorane-send.svg', (target) => copyFile(new URL('sdk/android/branding/sorane-send.svg', root), target)),
  output('assets/sorane-send-512.png', (target) => copyFile(new URL('sdk/android/branding/sorane-send-512.png', root), target)),
  output('assets/legal-intake.js', (target) => copyFile(new URL('site/legal-intake.js', root), target)),
  output('assets/site.css', (target) => copyFile(new URL('site/site.css', root), target)),
  output(openapiPath.slice(1), (target) => writeFile(target, JSON.stringify({
    ...openapi, servers: [
      { url: evaluationBase, description: 'Public evaluation relay for synthetic data and test keys' },
      { url: localBase, description: 'Local SQLite relay' },
    ],
  }, null, 2) + '\n')),
  output('developers/spec/send-cose-a2a-v1.md', (target) =>
    copyFile(new URL('docs/design/send-cose-a2a-v1.md', root), target)),
  output('developers/spec/employment-v1.schema.json', (target) =>
    copyFile(new URL(schemas + 'employment-v1.schema.json', root), target)),
  output(protocolSchemaPath.slice(1), (target) =>
    copyFile(new URL(schemas + 'delivery-protocol-v2.schema.json', root), target)),
]);

const spotVendors = {
  'qrcode.mjs': 'qrcode-generator/dist/qrcode.mjs',
  'jsQR.js': 'jsqr/dist/jsQR.js',
  'jsQR-LICENSE.txt': 'jsqr/LICENSE',
};
await Promise.all(Object.entries(spotVendors).map(([name, source]) =>
  output('spot/vendor/' + name, (target) => copyFile(new URL('node_modules/' + source, root), target))));

const spotPrecache = [
  ...spotFiles.map((file) => 'spot/' + file),
  ...Object.keys(spotVendors).map((file) => 'spot/vendor/' + file),
  ...protocolFiles.map((file) => 'app/protocol/' + file),
  ...vendorFiles.map((file) => 'app/protocol/vendor/' + file),
  'assets/site.css', 'assets/sorane-send.svg',
].sort();
const spotDigest = createHash('sha256');
for (const file of spotPrecache) {
  spotDigest.update(file).update(await readFile(new URL('dist/' + file, root)));
}
const spotWorker = await readFile(new URL('site/spot/sw.js', root), 'utf8');
const spotRevision = spotDigest.update(spotWorker).digest('hex').slice(0, 16);
const spotPaths = spotPrecache.map((file) => file === 'spot/index.html' ? '/spot/' : '/' + file);
await output('spot/sw.js', (target) => writeFile(target,
  `const REVISION = '${spotRevision}';\nconst ASSETS = ${JSON.stringify(spotPaths)};\n` + spotWorker));
