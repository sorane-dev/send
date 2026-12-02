// SPDX-License-Identifier: MIT OR Apache-2.0
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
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
      ${nav('/developers/', '開発者ガイド')}
      ${nav('/developers/reference/', 'API リファレンス')}
      <a href="${repository}">GitHub</a>
    </nav>
  </div></header>
  ${content}
  <footer class="site-foot"><div class="shell footer-inner">
    <small>Sorane Send</small>
    <nav aria-label="関連資料">
      <a href="${repository}/blob/main/docs/design/distributed-document-delivery.md">プロトコル設計</a>
      <a href="${repository}#origin-and-license">ライセンス</a>
    </nav>
  </div></footer>
</body>
</html>
`;
}

const home = page('Sorane Send — 暗号化した文書を、宛先へ。', 'Sorane Send は暗号化した文書と添付を届ける分散型の配信基盤です。', `
  <main id="main">
    <section class="hero"><div class="shell hero-inner">
      <div>
        <h1>暗号化した文書を、<br>宛先へ。</h1>
        <p class="intro">Sorane Send は、文書と添付を届ける分散型の配信基盤です。送信側で暗号化し、受信側で復号します。開発中のアプリからは、手元で起動したリレーに接続できます。</p>
        <div class="actions">
          <a class="button" href="/developers/">開発者ガイド</a>
          <a class="button secondary" href="${repository}">GitHub</a>
        </div>
      </div>
      <figure class="flow">
        <figcaption>文書が届くまで</figcaption>
        <ol>
          <li><strong>送信側</strong><span>宛先の公開鍵で暗号化</span></li>
          <li class="relay"><strong>Send リレー</strong><span>暗号化された文書を保管・配送</span></li>
          <li><strong>受信側</strong><span>手元の鍵で復号し、受領を通知</span></li>
        </ol>
      </figure>
    </div></section>
    <section class="section"><div class="shell">
      <h2>アプリに文書配送を組み込む</h2>
      <div class="columns">
        <article><h3>署名付きの宛先情報</h3><p>宛先が発行した Manifest を検証し、公開鍵と配送先のリレーを取得します。</p></article>
        <article><h3>複数のリレーを指定</h3><p>クライアントは複数の配信先に送信したり、接続できないリレーを迂回したりできます。</p></article>
        <article><h3>受領後もやり取りを継続</h3><p>添付と受領確認に加え、差し戻しなどの返信をスレッドにまとめられます。</p></article>
      </div>
    </div></section>
    <section class="section endpoint"><div class="shell">
      <div><h2>開発を始める</h2><p><a href="/developers/">ローカルリレーで合成文書の送受信を試す</a></p></div>
      <p><a href="/developers/reference/">API リファレンス</a></p>
    </div></section>
  </main>`, '/');

const guide = page('開発者ガイド | Sorane Send', '合成データで Sorane Send の送受信と受領確認を試します。', `
  <main id="main" class="shell">
    <header class="doc-head">
      <h1>開発者ガイド</h1>
      <p>Node.js 22 でローカルリレーを起動し、合成文書を送信して受領確認まで実行します。サンプルは送受信の鍵を実行ごとに生成します。</p>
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
        <p>ローカルリレーのベース URL は <code>${localBase}</code> です。接続先はアプリの設定か、宛先の署名付き Manifest で指定します。</p>
        <p>Inbox の取得や受領確認では鍵の所有証明が必要です。チャレンジは一度だけ使用できます。再試行では新しいチャレンジを取り、同じ文書の再送時は封筒 ID を維持します。</p>
        <p><a href="/developers/reference/">API リファレンスへ</a></p>
      </section>
      <section>
        <h2>リレーを運用する</h2>
        <p>Cloudflare Worker、SQLite コンテナ、Firebase アダプタを提供しています。</p>
        <p><a href="${repository}#local-development">起動方法と永続化の設定</a></p>
      </section>
    </div>
  </main>`, '/developers/');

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
  return `<article class="operation" id="${id}">
    <h2><span class="method">${method}</span><code>${escape(path)}</code></h2>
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
      <p>ローカルリレーのベース URL <code>${localBase}</code></p>
      <p><a href="/developers/spec/delivery-relay-v1.openapi.json">OpenAPI JSON</a> · <a href="/developers/spec/delivery-protocol-v2.schema.json">プロトコル JSON Schema</a></p>
      <p>エラー応答の <code>error</code> に機械可読なエラーコードが入ります。リクエストの上限を超えた場合は <code>413</code>、Blob の保存枠を超えた場合は <code>507</code> が返ります。Blob は１件 25 MiB までです。</p>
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

async function output(path, write) {
  const target = new URL('dist/' + path, root);
  await mkdir(new URL(dirname(path) + '/', new URL('dist/', root)), { recursive: true });
  await write(target);
}

await Promise.all([
  ...Object.entries({
    'index.html': home,
    'developers/index.html': guide,
    'developers/reference/index.html': reference,
    '404.html': notFound,
    '_headers': '/*\n' +
      '  X-Content-Type-Options: nosniff\n  Referrer-Policy: strict-origin-when-cross-origin\n' +
      "  Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'\n",
  }).map(([path, html]) => output(path, (target) => writeFile(target, html))),
  output('assets/site.css', (target) => copyFile(new URL('site/site.css', root), target)),
  output('developers/spec/delivery-relay-v1.openapi.json', (target) => writeFile(target, JSON.stringify({
    ...openapi, servers: [{ url: localBase, description: 'Local SQLite relay' }],
  }, null, 2) + '\n')),
  output('developers/spec/delivery-protocol-v2.schema.json', (target) =>
    copyFile(new URL(schemas + 'delivery-protocol-v2.schema.json', root), target)),
]);
