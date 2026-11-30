import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { createContext, runInContext } from 'node:vm';

const readAsset = name => readFileSync(new URL(`../../docs/${name}`, import.meta.url), 'utf8');

class Element extends EventTarget {
  constructor() {
    super();
    this.children = [];
    this.attributes = new Map();
    this.hidden = false;
    this.value = '';
    this.textContent = '';
  }
  append(...items) { this.children.push(...items); }
  replaceChildren() { this.children = []; }
  setAttribute(name, value) { this.attributes.set(name, value); }
  focus() { this.focused = true; }
  trigger(type, properties) {
    this.dispatchEvent(Object.assign(new Event(type, { cancelable: true }), properties));
  }
}

test('search lazily reads the local index and returns section links for technical queries', async () => {
  const form = new Element();
  const panel = new Element();
  panel.hidden = true;
  const nav = new Element();
  const input = new Element();
  const status = new Element();
  const results = new Element();
  const root = { '.top-nav': nav, '#site-search': panel };
  const children = { input, form, '.site-search-status': status, '.site-search-results': results };
  panel.querySelector = name => children[name];
  const requests = [];
  const document = {
    querySelector: name => root[name],
    createElement: () => new Element(),
    head: {
      append(script) {
        requests.push(script.src);
        runInContext(readAsset('search-index.js'), browser);
        script.trigger('load');
      },
    },
  };
  const browser = createContext({ document });
  runInContext(readAsset('search.js'), browser);
  const [toggle] = nav.children;
  assert.equal(toggle.className, 'site-search-toggle');
  assert.equal(toggle.attributes.get('aria-controls'), 'site-search');
  assert.match(panel.innerHTML, /<form role="search" aria-label="Documentation">/);
  assert.match(panel.innerHTML, /<label for="site-search-query">/);
  assert.equal(toggle.hidden, false);
  assert.equal(panel.hidden, true);
  assert.deepEqual(requests, []);

  toggle.trigger('click');
  assert.equal(toggle.attributes.get('aria-expanded'), 'true');
  assert.equal(input.focused, true);
  assert.deepEqual(requests, []);

  input.value = 'interactive_questions';
  input.trigger('input');
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(requests, ['./search-index.js']);
  assert.match(status.textContent, /\d+ results?/);
  assert.ok(results.children.some(item => item.children[0].href.startsWith('./prompt-coach.html#')));

  input.value = 'nonsensequerynoresults';
  form.trigger('submit');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(status.textContent, 'No results found.');
  assert.deepEqual(results.children, []);

  panel.trigger('keydown', { key: 'Escape' });
  assert.equal(toggle.attributes.get('aria-expanded'), 'false');
  assert.equal(panel.hidden, true);
  assert.equal(toggle.focused, true);
});
