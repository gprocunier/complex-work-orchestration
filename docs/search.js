"use strict";

{
  const panel = document.querySelector("#site-search");
  // Only the fixed form markup comes from this script. Queries and index
  // records are added as text below.
  panel.innerHTML = `
    <form role="search" aria-label="Documentation">
      <label for="site-search-query">Search documentation</label>
      <div class="site-search-fields">
        <input type="search" id="site-search-query" maxlength="120" autocomplete="off">
        <button type="submit">Search</button>
      </div>
    </form>
    <p class="site-search-status" role="status"></p>
    <ol class="site-search-results"></ol>`;
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "site-search-toggle";
  toggle.setAttribute("aria-controls", "site-search");
  toggle.setAttribute("aria-expanded", "false");
  toggle.innerHTML = `
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true" focusable="false">
      <circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5 5"/>
    </svg>
    <span>Search</span>`;
  const input = panel.querySelector("input");
  const status = panel.querySelector(".site-search-status");
  const results = panel.querySelector(".site-search-results");
  const limit = 10;
  let loading;
  let entries;
  let commonWords;

  const words = value => value.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];

  function loadIndex() {
    if (loading) return loading;
    loading = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = "./search-index.js";
      script.addEventListener("load", () => {
        if (typeof siteSearchIndex === "undefined") {
          reject(new Error("Invalid search index"));
          return;
        }
        const dictionary = siteSearchWords.split(" ");
        commonWords = new Set(siteSearchCommonWords);
        entries = siteSearchIndex.flatMap(([page, title, rows]) =>
          rows.map(([anchor, heading, excerpt, encoded]) => ({
            href: `./${page}#${encodeURIComponent(anchor)}`, title, heading, excerpt,
            headingWords: words(heading),
            titleWords: words(title),
            excerptWords: words(excerpt),
            terms: encoded ? encoded.split(" ").map(id => dictionary[parseInt(id, 36)]) : [],
          }))
        );
        resolve();
      });
      script.addEventListener("error", () => reject(new Error("Search index unavailable")));
      document.head.append(script);
    }).catch(error => {
      loading = undefined;
      throw error;
    });
    return loading;
  }

  function matches(value, term) {
    return value === term || (term.length > 2 && value.startsWith(term));
  }

  function score(entry, terms) {
    let total = 0;
    for (const term of terms) {
      if (entry.headingWords.includes(term)) total += 12;
      else if (entry.headingWords.some(value => matches(value, term))) total += 8;
      else if (entry.titleWords.some(value => matches(value, term))) total += 5;
      else if (entry.excerptWords.some(value => matches(value, term))) total += 3;
      else if (entry.terms.some(value => matches(value, term))) total += 1;
      else return 0;
    }
    if (entry.headingWords.join(" ").includes(terms.join(" "))) total += 4;
    return total;
  }

  function appendResult({ href, title, heading, excerpt }) {
    const item = document.createElement("li");
    const link = document.createElement("a");
    link.href = href;
    link.textContent = heading;
    link.addEventListener("click", () => setOpen(false));
    const label = document.createElement("span");
    label.textContent = title;
    item.append(link, label);
    if (excerpt) {
      const text = document.createElement("p");
      text.textContent = excerpt;
      item.append(text);
    }
    results.append(item);
  }

  async function showResults() {
    results.replaceChildren();
    const query = input.value;
    const tokens = [...new Set(words(query))];
    if (!tokens.length) {
      status.textContent = "";
      return;
    }
    if (!entries) status.textContent = "Loading search…";
    try {
      await loadIndex();
    } catch {
      if (input.value === query) status.textContent = "Search is unavailable. Try again.";
      return;
    }
    if (input.value !== query || panel.hidden) return;
    const keywords = tokens.filter(word => !commonWords.has(word));
    const terms = keywords.length ? keywords : tokens;
    const found = entries.map(entry => ({ entry, score: score(entry, terms) }))
      .filter(result => result.score > 0).sort((a, b) => b.score - a.score);
    results.replaceChildren();
    found.slice(0, limit).forEach(({ entry }) => appendResult(entry));
    if (!found.length) status.textContent = "No results found.";
    else if (found.length === 1) status.textContent = "1 result.";
    else if (found.length > limit) status.textContent = `${found.length} results. Showing the first ${limit}.`;
    else status.textContent = `${found.length} results.`;
  }

  function setOpen(open) {
    toggle.setAttribute("aria-expanded", String(open));
    panel.hidden = !open;
    if (open) {
      input.focus();
      showResults();
    }
  }

  panel.querySelector("form").addEventListener("submit", event => {
    event.preventDefault();
    showResults();
  });
  input.addEventListener("input", showResults);
  toggle.addEventListener("click", () => setOpen(panel.hidden));
  panel.addEventListener("keydown", event => {
    if (event.key === "Escape") {
      event.preventDefault();
      setOpen(false);
      toggle.focus();
    }
  });
  document.querySelector(".top-nav").append(toggle);
}
