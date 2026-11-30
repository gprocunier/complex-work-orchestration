// The offline site build needs only Node, Python's standard library and vendored Marked.
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { Marked } from './vendor/marked-17.0.6.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const docs = join(root, 'docs');
const sources = join(docs, 'src');
const templates = join(root, 'templates/site');
const metadata = /^---\ntitle: ("[^\n]+")\ndescription: ("[^\n]+")\n---\n\n/;
const escapeHtml = text => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');

function renderWithAttribute(tag, html) {
  html = html.replaceAll('&#39;', "'");
  const match = / \{(?:#([\w-]+)|\.([\w-]+))\}$/.exec(html);
  if (!match) return `<${tag}>${html}</${tag}>\n`;
  const attr = match[1] ? `id="${match[1]}"` : `class="${match[2]}"`;
  return `<${tag} ${attr}>${html.slice(0, match.index)}</${tag}>\n`;
}

const marked = new Marked({
  gfm: false,
  renderer: {
    heading(token) {
      return renderWithAttribute(`h${token.depth}`, this.parser.parseInline(token.tokens));
    },
    paragraph(token) {
      return renderWithAttribute('p', this.parser.parseInline(token.tokens));
    },
    code(token) {
      return token.lang === '{=html}' ? `${token.text}\n` : false;
    },
  },
});

export function renderMarkdown(source, name) {
  const match = metadata.exec(source);
  if (!match) throw new Error(`${name}: expected title and description as quoted front matter`);
  const [title, description] = match.slice(1).map(value => JSON.parse(value));
  const body = marked.parse(source.slice(match[0].length)).trimEnd();
  if (!title.trim() || !description.trim() || !body.trim()) {
    throw new Error(`${name}: title, description and body must be non-empty`);
  }
  return { title, description, body };
}

export function codeRegions(source) {
  const frontMatter = metadata.exec(source);
  if (!frontMatter) throw new Error('Expected title and description as quoted front matter');
  let offset = frontMatter[0].length;
  const regions = [];
  for (const token of marked.lexer(source.slice(offset))) {
    const start = source.indexOf(token.raw, offset);
    if (start < 0) throw new Error('Could not locate Markdown block in source');
    offset = start + token.raw.length;
    if (token.type === 'html' && /^<pre[\s>]/.test(token.raw)) regions.push([start, offset]);
  }
  return regions;
}

function renderShell(page, { title, description, body }, navigation, shell, theme) {
  const primary_nav = navigation.primary.map(([href, label]) => {
    let current = '';
    if (href === `./${page}`) current = ' aria-current="page"';
    else if (href === `./${navigation.parents[page]}`) current = ' aria-current="true"';
    return `          <a href="${href}"${current}>${label}</a>`;
  }).join('\n');
  const footer_groups = navigation.footer_groups.map(({ name, links }) =>
    `<nav class="footer-group" aria-label="Footer ${name}"><strong>${name}</strong>` +
    links.map(([href, label]) => `<a href="${href}">${label}</a>`).join('') + '</nav>'
  ).join('');
  const fields = {
    title: escapeHtml(title), description: escapeHtml(description), favicon: navigation.favicon,
    main: `    <main id="main" tabindex="-1">\n${body}\n    </main>`,
    theme_control: theme.trimEnd(), primary_nav, footer_groups,
  };
  return shell.replace(/\$([a-z_]+)/g, (_, field) => {
    if (!Object.hasOwn(fields, field)) throw new Error(`Unknown site template field: ${field}`);
    return fields[field];
  });
}

export const SEARCH_INDEX_BUDGET = 128 * 1024;

const commonWords = new Set(('a an and are as at be been but by can could did do does for from had has have how if in is it ' +
  'may must of on or should so that the their them then there these they this those to up use was we were what when where ' +
  'which who will with would you your').split(' '));
const words = text => text.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];

function makeSearchRecords(rows) {
  return Object.entries(rows).filter(([, [heading]]) => heading).map(([anchor, [heading, chunks]]) => {
    const text = chunks.join('').trim().replace(/\s+/g, ' ');
    const excerpt = text.length <= 170 ? text : text.slice(0, 171).replace(/\s+\S*$/, '') + '…';
    const shown = new Set(words(heading + ' ' + excerpt));
    const terms = [...new Set(words(text))].filter(word => !shown.has(word) && !commonWords.has(word)).sort();
    return [anchor, heading, excerpt, terms];
  });
}

function renderSearchIndex(pages) {
  const { error, status, stdout, stderr } = spawnSync(
    process.env.CWO_SITE_PYTHON || 'python3',
    [join(root, 'scripts/site_search_index.py')],
    { encoding: 'utf8', input: JSON.stringify(Object.fromEntries(
      [...pages].map(([page, { body }]) => [page, body])
    )) },
  );
  if (error || status !== 0) throw error ?? new Error(`Search index generation failed: ${stderr}`);
  const records = JSON.parse(stdout);
  const data = [...pages].map(([page, { title }]) => [page, title.replace(/ \| CWO$/, ''), makeSearchRecords(records[page])]);
  const dictionary = new Map();
  for (const [, , rows] of data) {
    for (const row of rows) {
      row[3] = row[3].map(term => {
        if (!dictionary.has(term)) dictionary.set(term, dictionary.size.toString(36));
        return dictionary.get(term);
      }).join(' ');
    }
  }
  const index = '// Generated by scripts/generate_site.py. Do not edit.\n' +
    `const siteSearchIndex = ${JSON.stringify(data)};\n` +
    `const siteSearchWords = ${JSON.stringify([...dictionary.keys()].join(' '))};\n` +
    `const siteSearchCommonWords = ${JSON.stringify([...commonWords])};\n`;
  const bytes = Buffer.byteLength(index);
  if (bytes > SEARCH_INDEX_BUDGET) throw new Error(`Search index is ${bytes} bytes (budget: ${SEARCH_INDEX_BUDGET}).`);
  return index;
}

async function checkInventory(pages) {
  const expected = new Set(pages.map(page => page.replace(/\.html$/, '.md')));
  const markdown = new Set((await readdir(sources)).filter(name => name.endsWith('.md')));
  const html = (await readdir(docs)).filter(name => name.endsWith('.html'));
  const errors = [
    ...[...expected].filter(name => !markdown.has(name)).map(name => `Missing Markdown source: docs/src/${name}`),
    ...[...markdown].filter(name => !expected.has(name)).map(name => `Unregistered Markdown source: docs/src/${name}`),
    ...html.filter(name => !pages.includes(name)).map(name => `Unregistered HTML page: docs/${name}`),
  ];
  if (errors.length) throw new Error(errors.join('\n'));
}

async function replaceFile(path, content) {
  const temporary = `${path}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, content, { flag: 'wx' });
    await rename(temporary, path);
  } finally {
    await rm(temporary, { force: true });
  }
}

async function main() {
  const { values, tokens } = parseArgs({
    options: { check: { type: 'boolean' }, write: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' }, pages: { type: 'boolean' }, stdout: { type: 'string' } },
    allowPositionals: true,
    tokens: true,
  });
  const selection = tokens.filter(token => token.kind === 'positional').map(token => token.value);
  if (values.help) {
    console.log('Usage: python scripts/generate_site.py [--check | --write] [--pages PAGE ...]');
    return;
  }
  if ((values.check && values.write) || Boolean(selection.length) !== Boolean(values.pages)) {
    throw new Error('Choose --check or --write, and put any page names after --pages.');
  }
  const [rawNavigation, shell, theme] = await Promise.all(
    ['navigation.json', 'shell.html', 'theme-control.html'].map(name => readFile(join(templates, name), 'utf8'))
  );
  const navigation = JSON.parse(rawNavigation);
  if (selection.some(page => !navigation.pages.includes(page))) throw new Error('Unknown page in --pages.');
  const loadPage = async page => {
    if (!navigation.pages.includes(page)) throw new Error(`Unknown site page: ${page}`);
    const name = page.replace(/\.html$/, '.md');
    return renderMarkdown(await readFile(join(sources, name), 'utf8'), name);
  };
  if (values.stdout) {
    process.stdout.write(renderShell(values.stdout, await loadPage(values.stdout), navigation, shell, theme));
    return;
  }
  await checkInventory(navigation.pages);
  const pages = new Map(await Promise.all(navigation.pages.map(async page => [page, await loadPage(page)])));
  const outputs = new Map((selection.length ? selection : navigation.pages)
    .map(page => [page, renderShell(page, pages.get(page), navigation, shell, theme)]));
  outputs.set('search-index.js', renderSearchIndex(pages));
  const changed = [];
  for (const [name, output] of outputs) {
    const path = join(docs, name);
    const current = await readFile(path).catch(error => {
      if (error.code === 'ENOENT') return null;
      throw error;
    });
    if (!current?.equals(Buffer.from(output))) changed.push([name, output]);
  }
  if (changed.length && values.write) {
    for (const [name, output] of changed) await replaceFile(join(docs, name), output);
  }
  if (changed.length) {
    console.log(`${values.write ? 'Updated' : 'Stale'} generated site output:\n` +
      changed.map(([name]) => `  docs/${name}`).join('\n'));
    if (!values.write) console.log('Run: python scripts/generate_site.py --write');
  }
  if (changed.length && !values.write) process.exitCode = 1;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
