// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

test('guide-markdown.js contains zero innerHTML, outerHTML, eval, or inline style mutations', async () => {
  const source = await readFile(new URL('../site/guide/guide-markdown.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /\.innerHTML\s*=/);
  assert.doesNotMatch(source, /\.outerHTML\s*=/);
  assert.doesNotMatch(source, /\beval\s*\(/);
  assert.doesNotMatch(source, /\bnew\s+Function\b/);
  assert.doesNotMatch(source, /\.style\./);
  assert.doesNotMatch(source, /setAttribute\(\s*['"]style['"]/);
});

test('guide.js routes trusted FAQ/system text through renderGuideMarkdownInto and keeps user messages plain text', async () => {
  const source = await readFile(new URL('../site/guide/guide.js', import.meta.url), 'utf8');
  assert.match(source, /import \{ renderGuideMarkdownInto \} from '\.\/guide-markdown\.js';/);
  assert.match(source, /renderGuideMarkdownInto\(answerEl,\s*faq\.answer_markdown \|\| faq\.answer\)/);
  assert.match(source, /if \(options\.markdown && speaker === 'system'\)/);
  assert.match(source, /appendMessage\('user', text\);/);
  assert.doesNotMatch(source, /\.innerHTML\s*=/);
  assert.doesNotMatch(source, /\.style\./);
});
