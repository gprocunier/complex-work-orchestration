# Documentation site tooling

Use Python and Node.js 20 or later from the checkout root:

```sh
python3 scripts/generate_site.py --write
python3 scripts/generate_site.py --check
```

The generator reads `docs/src/*.md`, the shared site templates and the
navigation inventory. It renders each page and a local section search index.
The committed output works as a static site, including search from a local
copy. Generation needs no network or installed npm packages.

The renderer is the unmodified `lib/marked.esm.js` from the Marked 17.0.6 npm
tarball, vendored as `vendor/marked-17.0.6.mjs` with its license. The module's
SHA-256 is `36d21a2561fe3bf958299f82aedf6572fcd7cebfff4a453e40e3b20aaa219a01`.
The search index is capped at 128 KiB before compression. It contains page
titles, section links, short excerpts and a shared dictionary of searchable
prose terms. The browser loads it on the first query.

## Code boxes

Code boxes use static **Shiki `github-dark-default`** highlighting and local
stylesheet classes. Author a labelled HTML `<pre><code>` region on its own
lines, with a blank line above and below. Set `data-language` on `pre` to
`bash` for terminal commands, `json` for JSON, or `text` for agent prompts and
recorded prose. Preserve the region labels and the `prompt` class. Replace
the contents of `code` with the complete example, escaping `&` and `<` for
HTML. Rebuilding refreshes the token spans while preserving the decoded code
text, blank lines, code attributes and copy behavior.

Use the pinned npm packages to refresh syntax highlighting and run the site
tooling tests:

```sh
cd tools/site
npm ci --ignore-scripts
npm run build
npm run check
npm test
```

The npm build updates highlighted source regions, the stylesheet and the
generated site. Package versions and integrity hashes are in `package-lock.json`.
