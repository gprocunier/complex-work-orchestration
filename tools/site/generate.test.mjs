import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { parse } from 'parse5';
import { runInNewContext } from 'node:vm';
import { renderMarkdown, SEARCH_INDEX_BUDGET } from './generate.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const metadata = '---\ntitle: "A & B"\ndescription: "An example."\n---\n\n';

test('Markdown renders headings, emphasis, links, and preserved figure markup', () => {
  const figure = '<figure id="diagram"><img src="./diagram.svg" alt="Example"><figcaption>Caption.</figcaption></figure>';
  const source = metadata + "# It's an example {#sample}\n\nA **checked** [link](./guide.html). {.lede}\n\n~~~{=html}\n" + figure + '\n~~~\n';
  const rendered = renderMarkdown(source, 'sample.md');
  assert.equal(rendered.title, 'A & B');
  assert.equal(rendered.description, 'An example.');
  assert.equal(rendered.body,
    '<h1 id="sample">It\'s an example</h1>\n<p class="lede">A <strong>checked</strong> ' +
    '<a href="./guide.html">link</a>.</p>\n' + figure);
  assert.throws(() => renderMarkdown('# A bare title', 'missing.md'), /missing\.md: expected title/);
});

test('projection checks exact output, missing sources and the index budget without npm', t => {
  const scratch = mkdtempSync(join(tmpdir(), 'cwo-site-'));
  t.after(() => rmSync(scratch, { recursive: true, force: true }));
  for (const path of [
    'tools/site/generate.mjs', 'tools/site/vendor/marked-17.0.6.mjs', 'scripts/site_search_index.py',
    'templates/site/shell.html', 'templates/site/theme-control.html',
  ]) {
    cpSync(join(root, path), join(scratch, path));
  }
  mkdirSync(join(scratch, 'docs/src'), { recursive: true });
  const navigation = JSON.parse(readFileSync(join(root, 'templates/site/navigation.json'), 'utf8'));
  navigation.pages = ['index.html'];
  writeFileSync(join(scratch, 'templates/site/navigation.json'), JSON.stringify(navigation));
  const source = join(scratch, 'docs/src/index.md');
  const page = join(scratch, 'docs/index.html');
  const index = join(scratch, 'docs/search-index.js');
  const generate = mode => spawnSync(process.execPath, [join(scratch, 'tools/site/generate.mjs'), mode], { encoding: 'utf8' });
  writeFileSync(source, metadata + '# Title\n\nFirst paragraph.\n');
  const generated = generate('--write');
  assert.equal(generated.status, 0, generated.stderr);
  assert.equal(generate('--check').status, 0);

  const oldPage = readFileSync(page, 'utf8');
  const oldIndex = readFileSync(index, 'utf8');
  writeFileSync(page, oldPage + '<!-- hand edit -->\n');
  writeFileSync(index, oldIndex + ' ');
  const stale = generate('--check');
  assert.equal(stale.status, 1);
  assert.match(stale.stdout, /docs\/index\.html/);
  assert.match(stale.stdout, /docs\/search-index\.js/);
  assert.ok(readFileSync(page, 'utf8').includes('hand edit'));

  rmSync(source);
  const missing = generate('--check');
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /Missing Markdown source: docs\/src\/index\.md/);

  const words = Array.from({ length: 4800 }, (_, id) => `technicalterm${id}`.repeat(2));
  writeFileSync(source, metadata + '# Title\n\n' + words.join(' ') + '\n');
  const oversized = generate('--write');
  assert.equal(oversized.status, 1);
  assert.match(oversized.stderr, /Search index is \d+ bytes \(budget: 131072\)/);
  assert.ok(readFileSync(page, 'utf8').includes('hand edit'));
});

function collectIds(node, found = new Set()) {
  const id = node.attrs?.find(attribute => attribute.name === 'id');
  if (id) found.add(id.value);
  for (const child of node.childNodes ?? []) collectIds(child, found);
  return found;
}

test('the published index stays within budget and points only to rendered anchors', () => {
  const index = readFileSync(join(root, 'docs/search-index.js'));
  assert.ok(index.length <= SEARCH_INDEX_BUDGET);
  const entries = runInNewContext(index.toString() + '\nsiteSearchIndex');
  assert.equal(entries.length, 20);
  for (const [page, title, records] of entries) {
    const ids = collectIds(parse(readFileSync(join(root, 'docs', page), 'utf8')));
    assert.ok(title && records.length, page);
    for (const [anchor, heading, excerpt] of records) {
      assert.ok(ids.has(anchor), `${page}#${anchor}`);
      assert.ok(heading && excerpt.length <= 171, `${page}#${anchor}`);
    }
  }
});
