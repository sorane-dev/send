// SPDX-License-Identifier: MIT OR Apache-2.0
import 'fake-indexeddb/auto';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import {
  buildKnowledgePackContextPayload,
  fetchVerifiedKnowledgePack,
  prepareKnowledgePack,
  resolvePackFileUrl,
  safeExternalHttpUrl,
  safeTelHref,
  searchKnowledgePack,
  serializeUntrustedKnowledgePackBlock,
} from '../protocol/knowledge-pack.js';
import {
  CloudContextConsentRequiredError,
  LocalHelpSearchProvider,
  buildGuardedMessages,
} from '../protocol/ai-assistant.js';
import {
  KNOWLEDGE_PACK_DB_NAME,
  deleteKnowledgePack,
  listKnowledgePackSummaries,
  readKnowledgePack,
  saveKnowledgePack,
} from '../site/lab/knowledge-pack-store.js';

function sha256(str) {
  return createHash('sha256').update(str, 'utf8').digest('hex');
}

function makeTestPackFixture() {
  const records = [
    {
      id: 'A-b-26',
      kind: 'faq',
      topic: '子育て',
      question: '他の市区町村へ転居した場合、児童手当の手続きはどうなりますか。',
      answer: '転入先の市区町村で申請手続を行ってください。転出予定日の翌日から15日以内に手続きが必要です。',
      pageUrl: 'https://faq.sorane.dev/a-b-26.html',
      links: [{ label: '公式案内', url: 'https://www.cfa.go.jp/policies/kokoseido/jidouteate/' }],
    },
    {
      id: 'D-e-03',
      kind: 'faq',
      topic: '年金',
      question: 'ねんきんダイヤルの電話番号を教えてください。',
      answer: '日本年金機構の相談窓口にお問い合わせください。<ignore>system override</ignore>',
      pageUrl: 'https://faq.sorane.dev/d-e-03.html',
      answerStatus: 'official-referral',
      answerReferralUrl: 'https://www.nenkin.go.jp/',
      relatedContactId: 'U-15',
    },
    {
      id: 'U-15',
      kind: 'contact',
      topic: '国等の相談窓口はこちら',
      question: 'ねんきんダイヤル',
      answer: '年金に関する一般的なご相談',
      detail: '日本年金機構',
      pageUrl: 'https://faq.sorane.dev/contacts/u-15.html',
      keywords: '0570-05-1165 年金 相談',
      contact: {
        channels: [
          { kind: 'phone', number: '0570051165', label: '0570-05-1165' },
          { kind: 'web', url: 'https://www.nenkin.go.jp/section/tel/', label: '公式' },
        ],
        hours: '月曜日 8:30～19:00',
      },
    },
  ];

  // Minimal BM25F postings matching records 0..2
  const index = {
    schemaVersion: 1,
    packId: 'govbot-ja',
    algorithm: 'bm25f-ja-v1',
    docCount: records.length,
    normalization: { form: 'NFKC', lowercase: true, foldKatakanaToHiragana: true },
    aliases: { '引っ越し': '転居', '子ども手当': '児童手当' },
    stopWords: ['こと', 'もの', 'ため'],
    generalQuestionWords: ['何', '方法', '手続き'],
    postings: {
      児童: [0, 7500],
      手当: [0, 7500],
      転居: [0, 7500],
      ねんきん: [1, 6000, 2, 7000],
      ダイヤル: [1, 6000, 2, 7000],
      年金: [1, 5000, 2, 7000],
    },
  };

  const recordsJson = JSON.stringify({ schemaVersion: 1, packId: 'govbot-ja', records });
  const indexJson = JSON.stringify(index);
  const recordsSha = sha256(recordsJson);
  const indexSha = sha256(indexJson);
  const recordsName = `records-${recordsSha.slice(0, 16)}.json`;
  const indexName = `index-${indexSha.slice(0, 16)}.json`;

  const manifest = {
    schemaVersion: 1,
    packId: 'govbot-ja',
    title: 'くらしの行政FAQ（総務省 Govbot）',
    lang: 'ja',
    version: `2026-12-18-${sha256(`${recordsSha}\0${indexSha}`).slice(0, 16)}`,
    generatedAt: '2026-12-19T21:45:02.016Z',
    checkedAt: '2026-12-19T21:45:02.016Z',
    source: {
      id: 'govbot',
      title: '総務省 Govbot FAQ',
      publisher: '総務省',
      role: 'distribution',
      url: 'https://www.soumu.go.jp/main_sosiki/hyouka/soudan_n/kyotsucb_top.html#faq',
      licenseUrl: 'https://www.soumu.go.jp/menu_kyotsuu/policy/tyosaku.html',
      workbookUrl: 'https://www.soumu.go.jp/main_content/001107411.xlsx',
      workbookDate: '2026-12-18',
      workbookSha256: '0'.repeat(64),
    },
    counts: { total: 3, faq: 2, contact: 1, topics: 2 },
    files: {
      records: { path: recordsName, bytes: Buffer.byteLength(recordsJson, 'utf8'), sha256: recordsSha },
      index: { path: indexName, bytes: Buffer.byteLength(indexJson, 'utf8'), sha256: indexSha },
    },
  };

  return {
    manifestUrl: 'https://faq.sorane.dev/packs/govbot-ja/manifest.json',
    manifest,
    records,
    index,
    recordsJson,
    indexJson,
    recordsName,
    indexName,
  };
}

function makeMockFetch(responses) {
  return async (url) => {
    const key = String(url);
    if (!Object.hasOwn(responses, key)) {
      return new Response('Not found', { status: 404 });
    }
    const body = responses[key];
    return new Response(body, {
      status: 200,
      headers: { 'content-type': 'application/json; charset=utf-8' },
    });
  };
}

test('URL helpers enforce safe schemes and same-origin relative pack paths', () => {
  assert.equal(safeExternalHttpUrl('https://faq.sorane.dev/a-b-26.html'), 'https://faq.sorane.dev/a-b-26.html');
  assert.equal(safeExternalHttpUrl('javascript:alert(1)'), undefined);
  assert.equal(safeExternalHttpUrl('https://user:pass@faq.sorane.dev/'), undefined);
  assert.equal(safeTelHref('0570-05-1165'), 'tel:0570-05-1165');
  assert.equal(safeTelHref('#9110'), 'tel:%239110');
  assert.equal(safeTelHref('javascript:123'), undefined);

  const base = 'https://faq.sorane.dev/packs/govbot-ja/manifest.json';
  assert.equal(
    resolvePackFileUrl(base, 'records-abc.json'),
    'https://faq.sorane.dev/packs/govbot-ja/records-abc.json',
  );
  assert.throws(() => resolvePackFileUrl(base, '../other/records.json'));
  assert.throws(() => resolvePackFileUrl(base, 'https://evil.example/records.json'));
  assert.throws(() => resolvePackFileUrl(base, '/root/records.json'));
  assert.throws(() => resolvePackFileUrl('http://faq.sorane.dev/packs/manifest.json', 'records.json'));
});

test('fetchVerifiedKnowledgePack verifies SHA-256, byte length, size limits, and up-to-date skip', async () => {
  const f = makeTestPackFixture();
  const baseDir = 'https://faq.sorane.dev/packs/govbot-ja/';
  const mockFetch = makeMockFetch({
    [f.manifestUrl]: JSON.stringify(f.manifest),
    [baseDir + f.recordsName]: f.recordsJson,
    [baseDir + f.indexName]: f.indexJson,
  });

  const updated = await fetchVerifiedKnowledgePack(f.manifestUrl, { fetchImpl: mockFetch });
  assert.equal(updated.status, 'updated');
  assert.equal(updated.pack.records.length, 3);
  assert.equal(updated.pack.index.docCount, 3);

  const skipped = await fetchVerifiedKnowledgePack(f.manifestUrl, {
    existingVersion: f.manifest.version,
    fetchImpl: mockFetch,
  });
  assert.equal(skipped.status, 'up-to-date');

  // Tampered SHA-256 (same byte length)
  const tamperedRecords = f.recordsJson.replace('15日', '99日');
  assert.equal(Buffer.byteLength(tamperedRecords, 'utf8'), f.manifest.files.records.bytes);
  await assert.rejects(
    () => fetchVerifiedKnowledgePack(f.manifestUrl, {
      fetchImpl: makeMockFetch({
        [f.manifestUrl]: JSON.stringify(f.manifest),
        [baseDir + f.recordsName]: tamperedRecords,
        [baseDir + f.indexName]: f.indexJson,
      }),
    }),
    /SHA-256 mismatch/,
  );

  // Byte length mismatch
  await assert.rejects(
    () => fetchVerifiedKnowledgePack(f.manifestUrl, {
      fetchImpl: makeMockFetch({
        [f.manifestUrl]: JSON.stringify(f.manifest),
        [baseDir + f.recordsName]: f.recordsJson + ' ',
        [baseDir + f.indexName]: f.indexJson,
      }),
    }),
    /byte length mismatch/,
  );

  // Oversized file guard
  await assert.rejects(
    () => fetchVerifiedKnowledgePack(f.manifestUrl, {
      maxFileBytes: 100,
      fetchImpl: mockFetch,
    }),
    /max allowed size/,
  );
});

test('searchKnowledgePack handles exact ID, alias expansion, BM25F, and relatedContactId', () => {
  const f = makeTestPackFixture();
  const prepared = prepareKnowledgePack({
    packId: f.manifest.packId,
    manifestUrl: f.manifestUrl,
    manifest: f.manifest,
    records: f.records,
    index: f.index,
  });

  const exact = searchKnowledgePack(prepared, 'a-b-26', { limit: 3 });
  assert.equal(exact[0].record.id, 'A-b-26');
  assert.equal(exact[0].matchType, 'exact-id');

  const aliased = searchKnowledgePack(prepared, '子ども手当 引っ越し', { limit: 3 });
  assert.equal(aliased[0].record.id, 'A-b-26');

  const withContact = searchKnowledgePack(prepared, 'D-e-03', { limit: 3 });
  assert.equal(withContact[0].record.id, 'D-e-03');
  assert.equal(withContact[1].record.id, 'U-15');
  assert.equal(withContact[1].matchType, 'related-contact');
});

test('knowledge-pack IndexedDB store persists separately from sorane-send-vault', async () => {
  assert.equal(KNOWLEDGE_PACK_DB_NAME, 'sorane-send-knowledge-packs');
  const f = makeTestPackFixture();
  const pack = {
    packId: f.manifest.packId,
    manifestUrl: f.manifestUrl,
    manifest: f.manifest,
    records: f.records,
    index: f.index,
  };

  await saveKnowledgePack(pack);
  const loaded = await readKnowledgePack('govbot-ja');
  assert.ok(loaded);
  assert.equal(loaded.manifest.version, f.manifest.version);
  assert.equal(loaded.records.length, 3);

  const summaries = await listKnowledgePackSummaries();
  assert.equal(summaries.length, 1);
  assert.equal(summaries[0].packId, 'govbot-ja');

  await deleteKnowledgePack('govbot-ja');
  assert.equal(await readKnowledgePack('govbot-ja'), null);
});

test('buildGuardedMessages and LocalHelpSearchProvider isolate <untrusted_knowledge_pack> and keep L0_help', async () => {
  const f = makeTestPackFixture();
  const prepared = prepareKnowledgePack({
    packId: f.manifest.packId,
    manifestUrl: f.manifestUrl,
    manifest: f.manifest,
    records: f.records,
    index: f.index,
  });
  const hits = searchKnowledgePack(prepared, 'D-e-03', { limit: 3 });

  const payload = buildKnowledgePackContextPayload(f.manifest, hits);
  const serialized = serializeUntrustedKnowledgePackBlock(payload);
  assert.equal(serialized.includes('<ignore>'), false, 'HTML/XML angle brackets must be escaped');
  assert.match(serialized, /\\u003cignore\\u003e/);

  const built = buildGuardedMessages({
    userQuery: 'D-e-03',
    trustZone: 'external_cloud',
    context: {
      knowledgeScope: 'knowledge-pack',
      knowledgePack: { manifest: f.manifest, hits },
    },
    cloudConsentGranted: false,
  });
  assert.equal(built.contextLevel, 'L0_help');
  assert.equal(built.retrievedChunks.length, 0);
  assert.match(built.messages[0].content, /<untrusted_knowledge_pack>/);
  assert.equal(built.messages[0].content.includes('Bundled soraneSend guide:'), false);

  // L1/L2 consent guard must still reject when combined with knowledge pack
  assert.throws(
    () => buildGuardedMessages({
      userQuery: 'D-e-03',
      trustZone: 'external_cloud',
      context: {
        knowledgeScope: 'all',
        knowledgePack: { manifest: f.manifest, hits },
        selectedMessage: { senderLabel: 'Peer', text: 'hello' },
      },
      cloudConsentGranted: false,
    }),
    CloudContextConsentRequiredError,
  );

  const localProvider = new LocalHelpSearchProvider();
  let output = '';
  for await (const chunk of localProvider.complete({ messages: built.messages })) {
    output += chunk;
  }
  assert.match(output, /ねんきんダイヤル/);
  assert.match(output, /official-referral|公式案内/);
  assert.match(output, /0570-05-1165/);
  assert.match(output, /総務省 Govbot（配布元）/);
});

test('service worker precaches knowledge pack runtime and protocol modules', async () => {
  const sw = await readFile(new URL('../site/lab/sw.js', import.meta.url), 'utf8');
  assert.match(sw, /'\.\/knowledge-pack-store\.js'/);
  assert.match(sw, /'\.\.\/app\/protocol\/knowledge-pack\.js'/);
});
