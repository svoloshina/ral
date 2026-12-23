#!/usr/bin/env node
/**
 * Builds the password-protected Lab Members pages.
 *
 *   node tools/encrypt-members.mjs            refresh the pages in members-src/, then encrypt them
 *   node tools/encrypt-members.mjs --preview  refresh the pages in members-src/ only (no password)
 *   node tools/encrypt-members.mjs --watch    like --preview, again every time you save (Ctrl+C to stop)
 *
 * The private folder members-src/ (never committed) holds one full, viewable page per
 * members page: open any of them in VS Code's HTML viewer or a browser to see it as it will
 * look. Each page has two marker lines, CONTENT START and CONTENT END:
 *   - between the markers is the page's own content: edit it freely;
 *   - everything outside them (site menu, banner, sidebar, footer) is rebuilt by this script
 *     from nav.json and index.html, so edits there are overwritten.
 * A new page can be started as just its content (no markers); the script wraps it.
 * If a page's markers are missing or damaged, the script stops and changes nothing.
 *
 *   members.html          the hub (dashboard); section cards come from nav.json
 *   members-<name>.html   subpages, with breadcrumbs, a sidebar and an "On this page" list
 *   nav.json              the menu shared by the hub and every sidebar
 *   *.png / *.jpg ...     images used by the pages (embedded when encrypting, so they stay private)
 *   _site/                copies of style.css and the site images, so the pages display here
 *
 * Output: members*.html at the site root, each encrypted with the password you type. Only
 * these are pushed, so content stays private even though the repo is public. The public
 * shell shows only the site menu, a "Lab Members" banner and the password box.
 *
 * One password unlocks every page: all pages in a build share one key, which the browser
 * remembers for REMEMBER_DAYS (or until someone clicks "Lock").
 *
 * Crypto: PBKDF2-SHA256 (600k iterations, random salt per build) derives an AES-256-GCM key;
 * each page gets its own random IV. Browsers decrypt with the same Web Crypto API.
 *
 * Why JavaScript (Node) rather than Matlab/Python: decryption must run in the visitor's
 * browser, so the build uses the same Web Crypto API to guarantee identical parameters,
 * and Node is already installed. No npm packages are needed.
 *
 * To change the password: rerun with the new one and push all members*.html files.
 * Set MEMBERS_PASSWORD in the environment to skip the prompt.
 */
import { readFile, writeFile, readdir, mkdir, copyFile, stat } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { webcrypto as crypto } from 'node:crypto';

// Self-locating paths: everything is relative to the site root (one level above tools/).
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SRC_DIR = join(ROOT, 'members-src');
const SITE_COPY = '_site'; // folder in members-src/ with copies of style.css and site images
const TEMPLATE = join(ROOT, 'index.html');
const HUB = 'members.html';

const CONTENT_START = '<!-- ===== CONTENT START: edit the page below this line ===== -->';
const CONTENT_END = '<!-- ===== CONTENT END: edit the page above this line ===== -->';
const RESOURCES_SLOT = '<div data-resources></div>';
const RESOURCES_END = '<!--/data-resources-->';
const RESOURCES_BLOCK = new RegExp(`<div data-resources>[\\s\\S]*?</div>${RESOURCES_END}`); // the filled-in hub cards

const PAGE_NAME = /^members(-[a-z0-9-]+)?\.html$/; // keeps output from overwriting public pages
const ITERATIONS = 600000;
const MIN_PASSWORD_LENGTH = 10;
const REMEMBER_DAYS = 30;
const IMAGE_TYPES = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', svg: 'image/svg+xml' };

// Line icons (24x24, drawn with the current text colour). Use in pages as <i data-icon="name"></i>.
const ICONS = {
  flag: '<path d="M5 21V4"/><path d="M5 4h12l-2.5 4L17 12H5"/>',
  clipboard: '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4V3h6v1M9 10h6M9 14h6M9 18h3"/>',
  book: '<path d="M4 19V5a2 2 0 0 1 2-2h14v14H6a2 2 0 0 0-2 2 2 2 0 0 0 2 2h14"/>',
  chart: '<path d="M4 4v16h16"/><path d="M8 16v-4M12 16V8M16 16v-7"/>',
  cap: '<path d="M2 9l10-5 10 5-10 5z"/><path d="M6 11v5c3 2 9 2 12 0v-5M22 9v6"/>',
  folder: '<path d="M3 6a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"/>',
  chat: '<path d="M4 5h16v11H9l-5 4z"/><path d="M8 9h8M8 12h5"/>',
  calendar: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
  check: '<circle cx="12" cy="12" r="9"/><path d="M8 12l3 3 5-6"/>',
  wifi: '<path d="M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/>',
  alert: '<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18v.01"/>',
  home: '<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/>',
};

const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const icon = (name) => (ICONS[name] ? `<svg class="ico" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name]}</svg>` : '');
const slugify = (s) => s.toLowerCase().replace(/<[^>]+>/g, '').replace(/&[a-z]+;/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

/* ---------- password prompt ---------- */

/** Prompt for a password without echoing it to the terminal. Typing and pasting both work. */
function askHidden(prompt) {
  return new Promise((resolve, reject) => {
    const { stdin, stdout } = process;
    if (!stdin.isTTY) {
      reject(new Error('No terminal to type the password in. Run the command in a terminal, or set MEMBERS_PASSWORD.'));
      return;
    }
    stdout.write(prompt);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let pw = '';
    const finish = () => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.off('data', onData);
      stdout.write('\n');
      resolve(pw);
    };
    const onData = (chunk) => {
      // A chunk can hold several keys (fast typing, or a paste wrapped in bracketed-paste markers).
      for (const ch of chunk.replace(/\x1b\[20[01]~/g, '')) {
        if (ch === '\r' || ch === '\n' || ch === '\u0004') return finish();
        if (ch === '\u0003') process.exit(130); // Ctrl-C
        if (ch === '\u007f' || ch === '\b') pw = pw.slice(0, -1); // Backspace
        else if (ch >= ' ') pw += ch; // ignore other control characters
      }
    };
    stdin.on('data', onData);
  });
}

async function getPassword() {
  const fromEnv = process.env.MEMBERS_PASSWORD;
  const pw = fromEnv || await askHidden('Members password: ');
  if (pw.length < MIN_PASSWORD_LENGTH) throw new Error(`Use at least ${MIN_PASSWORD_LENGTH} characters. Nothing was changed.`);
  if (!fromEnv && (await askHidden('Repeat password:  ')) !== pw) {
    throw new Error('The two passwords did not match. Nothing was changed; run the command again.');
  }
  return pw;
}

/* ---------- encryption ---------- */

/** Derive the one key shared by every page in this build. */
async function deriveKey(password, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
}

async function encryptPage(plaintext, key, salt) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext));
  return { salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)), iter: ITERATIONS };
}

/** Embed images saved in members-src/ into the page itself, so they are encrypted too.
 *  (An image placed in the public site folder would be readable by anyone.) */
async function inlineImages(html, pageName) {
  const srcs = [...new Set([...html.matchAll(/<img[^>]*\ssrc="([^"]+)"/g)].map((m) => m[1]))]
    .filter((s) => !/^(data:|https?:|\/\/)/.test(s));
  for (const src of srcs) {
    const type = IMAGE_TYPES[src.split('.').pop().toLowerCase()];
    try {
      if (!type) throw new Error('unsupported image type');
      const data = `data:${type};base64,${b64(await readFile(join(SRC_DIR, src)))}`;
      html = html.split(`src="${src}"`).join(`src="${data}"`);
    } catch (err) {
      console.warn(`Warning: ${pageName} uses image ${src}, which could not be added (${err.code || err.message}). Save it in members-src/.`);
    }
  }
  return html;
}

/* ---------- page content: read, normalise, decorate ---------- */

/** Return the editable content of a members-src page: the part between the markers, or the
 *  whole file for a new page that has no markers yet. Throws (changing nothing) if the
 *  markers are damaged. */
function readContent(name, text) {
  const starts = text.split(CONTENT_START).length - 1;
  const ends = text.split(CONTENT_END).length - 1;
  const from = text.indexOf(CONTENT_START), to = text.indexOf(CONTENT_END);
  if (starts === 1 && ends === 1 && from < to) return text.slice(from + CONTENT_START.length, to).trim();
  if (starts === 0 && ends === 0 && !/<body[\s>]/i.test(text)) {
    return text.replace(/^\s*<!--[\s\S]*?-->\s*/, '').trim(); // new page: content only (drop a leading note)
  }
  throw new Error(`${name}: the CONTENT START / CONTENT END marker lines are missing or damaged. `
    + 'Nothing was changed. Restore them (copy from another page) and run again.');
}

/** Undo what decorate() added, so content read back from a page is stable across builds. */
function normalise(content) {
  return content
    .replace(/<i data-icon="([a-z]+)">[\s\S]*?<\/i>/g, '<i data-icon="$1"></i>')
    .replace(RESOURCES_BLOCK, RESOURCES_SLOT);
}

/** Find where a page sits in nav.json: its item, its group, and its parent item if any. */
function locate(nav, page) {
  for (const group of nav.groups) {
    for (const item of group.items) {
      if (item.page === page) return { group, item };
      const child = (item.children || []).find((c) => c.page === page);
      if (child) return { group, item: child, parent: item };
    }
  }
  return null;
}

/** Give section headings ids and return the "On this page" entries. */
function addHeadingIds(content) {
  const level = (content.match(/<h2(?: id="[^"]*")?>/g) || []).length >= 2 ? 'h2' : 'h3';
  const toc = [];
  const used = new Set();
  const out = content.replace(new RegExp(`<${level}(?: id="[^"]*")?>([\\s\\S]*?)</${level}>`, 'g'), (_, inner) => {
    const base = slugify(inner) || 'section';
    let id = base;
    for (let n = 2; used.has(id); n++) id = `${base}-${n}`;
    used.add(id);
    toc.push({ id, text: inner.replace(/<[^>]+>/g, '').trim() });
    return `<${level} id="${id}">${inner}</${level}>`;
  });
  return { content: out, toc: toc.length >= 2 ? toc : [] };
}

/** One resource card: a link to a written page, or a grey "Coming soon" box. */
function card(item) {
  const label = !item.page ? 'Coming soon' : item.status === 'draft' ? 'In progress' : '';
  const body = `<strong>${esc(item.title)}</strong>${item.desc ? `<span>${esc(item.desc)}</span>` : ''}`
    + (label ? `<em class="mh-badge">${label}</em>` : '');
  return item.page ? `<a class="mh-res" href="${item.page}">${body}</a>` : `<div class="mh-res is-soon">${body}</div>`;
}

/** Cards for a list of items: pages that exist first, "Coming soon" ones last (nav.json order otherwise). */
function cards(items) {
  return [...items.filter((it) => it.page), ...items.filter((it) => !it.page)].map(card).join('');
}

/** The hub's resource sections, one per nav.json group. */
function hubResources(nav) {
  const groups = nav.groups.map((g) => `
<section class="mh-group">
  <h3 class="mh-group-h">${icon(g.icon)}${esc(g.title)}</h3>
  <div class="mh-grid">${cards(g.items)}</div>
</section>`).join('');
  return `<div data-resources>${groups}</div>${RESOURCES_END}`;
}

/** Fill in generated parts of the content: icons, hub cards, heading ids. */
function decorate(nav, name, content) {
  let out = content.replace(/<i data-icon="([a-z]+)"><\/i>/g, (_, n) => `<i data-icon="${n}">${icon(n)}</i>`);
  if (name === HUB) {
    // Cards go where the hub has <div data-resources></div>, or at the end if it doesn't.
    out = out.includes(RESOURCES_SLOT) ? out.replace(RESOURCES_SLOT, hubResources(nav)) : `${out}\n${hubResources(nav)}`;
    return { content: out, toc: [] };
  }
  return addHeadingIds(out);
}

/* ---------- page layout (inside the encrypted content) ---------- */

/** Sidebar: written pages from nav.json, with the current page's "On this page" list. */
function renderSidebar(nav, page, toc) {
  const link = (it, cls = '') => {
    const here = it.page === page;
    const sub = here && toc.length
      ? `<ul class="mp-toc">${toc.map((t) => `<li><a href="#${t.id}">${t.text}</a></li>`).join('')}</ul>` : '';
    return `<li class="${cls}${here ? ' is-here' : ''}"><a href="${it.page}"${here ? ' aria-current="page"' : ''}>${esc(it.title)}</a>${sub}</li>`;
  };
  const groups = nav.groups.map((g) => {
    const items = g.items.filter((it) => it.page).map((it) =>
      link(it) + (it.children || []).filter((c) => c.page).map((c) => link(c, 'mp-child')).join('')).join('');
    return `<div class="mp-group"><p class="mp-group-h">${icon(g.icon)}${esc(g.title)}</p><ul>${items}</ul></div>`;
  }).join('');
  return `<aside class="mp-side"><a class="mp-home" href="${HUB}">${icon('home')}Members home</a>${groups}</aside>`;
}

/** The layout that goes around a page's content: [opening HTML, closing HTML]. */
function layout(nav, name, toc) {
  if (name === HUB) return ['<section class="sec mh"><div class="wrap">', '</div></section>'];
  const where = locate(nav, name);
  if (!where) console.warn(`Note: ${name} is not in nav.json, so it has no menu entry.`);
  const crumbs = [`<a href="${HUB}">Lab Members</a>`];
  if (where) {
    crumbs.push(esc(where.group.title));
    if (where.parent) crumbs.push(`<a href="${where.parent.page}">${esc(where.parent.title)}</a>`);
  }
  const kids = where && !where.parent && where.item.children
    ? `<div class="mh-grid mp-kids">${cards(where.item.children)}</div>` : '';
  return [`<section class="sec mp"><div class="wrap mp-grid">
${renderSidebar(nav, name, toc)}
<article class="mp-main">
<nav class="mp-crumbs" aria-label="Breadcrumb">${crumbs.join('<span>›</span>')}</nav>
<div class="members-page">`, `${kids}
</div>
</article>
</div></section>`];
}

/* ---------- page shells ---------- */

// Runs in the visitor's browser: uses a remembered key if there is one, otherwise asks for
// the password; then decrypts and remembers the key so other members pages open directly.
const BROWSER_SCRIPT = `
(function () {
  var D = JSON.parse(document.getElementById('members-data').textContent);
  var gate = document.getElementById('members-gate'), form = gate.querySelector('form');
  var input = document.getElementById('members-pw'), msg = document.getElementById('members-msg');
  var out = document.getElementById('members-content'), lock = document.getElementById('members-lock');
  var STORE = 'ral-members-key', MAX_AGE = ${REMEMBER_DAYS} * 864e5;
  var bytes = function (s) { return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); }); };

  function derive(pw) {
    return crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey'])
      .then(function (base) {
        return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: bytes(D.salt), iterations: D.iter, hash: 'SHA-256' },
          base, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
      });
  }
  function unlock(key) {
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(D.iv) }, key, bytes(D.ct)).then(function (pt) {
      out.innerHTML = new TextDecoder().decode(pt);
      out.hidden = false; gate.hidden = true; lock.hidden = false;
      if (location.hash) { var t = document.getElementById(location.hash.slice(1)); if (t) t.scrollIntoView(); }
      return crypto.subtle.exportKey('raw', key);
    }).then(function (raw) {
      localStorage.setItem(STORE, JSON.stringify({ salt: D.salt, at: Date.now(),
        key: btoa(String.fromCharCode.apply(null, new Uint8Array(raw))) }));
    });
  }
  function showGate() { gate.hidden = false; input.focus(); }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    msg.textContent = 'Checking…';
    derive(input.value).then(unlock).then(function () { msg.textContent = ''; }, function () {
      msg.textContent = 'Incorrect password.'; input.select();
    });
  });
  lock.addEventListener('click', function () { localStorage.removeItem(STORE); location.reload(); });
  // Copy buttons in page content: <button class="copy-btn" data-copy="text">
  out.addEventListener('click', function (e) {
    var b = e.target.closest('[data-copy]');
    if (!b) return;
    navigator.clipboard.writeText(b.getAttribute('data-copy')).then(function () {
      b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500);
    });
  });

  // A remembered key only counts if it is from this build (same salt) and not expired.
  var saved = null;
  try { saved = JSON.parse(localStorage.getItem(STORE)); } catch (e) {}
  if (saved && saved.salt === D.salt && Date.now() - saved.at < MAX_AGE) {
    crypto.subtle.importKey('raw', bytes(saved.key), 'AES-GCM', true, ['decrypt']).then(unlock)
      .catch(function () { localStorage.removeItem(STORE); showGate(); });
  } else {
    localStorage.removeItem(STORE);
    showGate();
  }
})();`;

/** Pull one element block (e.g. <nav ...>...</nav>) out of the template page. */
function extract(html, tag) {
  const m = html.match(new RegExp(`<${tag}[\\s>][\\s\\S]*?</${tag}>`));
  if (!m) throw new Error(`No <${tag}> found in index.html`);
  return m[0];
}

/** The site's head, nav and footer from index.html, adjusted for the members pages. */
function siteParts(template) {
  return {
    head: extract(template, 'head')
      .replace(/<title>[\s\S]*?<\/title>/, '<title>Lab Members — UCI Rehabilitation and Augmentation Lab</title>')
      .replace(/<meta name="description"[^>]*>\n?/, '')
      .replace('<meta charset="UTF-8">', '<meta charset="UTF-8">\n<meta name="robots" content="noindex, nofollow">'),
    nav: extract(template, 'nav').replace(' class="active"', '').replace('class="nav-members"', 'class="nav-members active"'),
    footer: extract(template, 'footer'),
  };
}

/** The "Lab Members" banner under the site menu. */
const banner = (subtitle, extra = '') =>
  `<div class="page-hdr page-hdr-members"><div class="page-hdr-in"><h1>Lab Members</h1><p>${subtitle}</p>${extra}</div></div>`;

/** A complete page: the site's head, then the given body parts in order. */
const documentHtml = (head, ...body) => `<!DOCTYPE html>
<html lang="en">
${head}
<body>
${body.join('\n')}
</body>
</html>
`;

/** The public, encrypted page. Titles stay generic so page names are hidden without the password. */
function encryptedShell(site, payload) {
  return documentHtml(site.head,
    '<!-- GENERATED by tools/encrypt-members.mjs — do not edit by hand. Edit the page of the same name in members-src/ and rerun the script. -->',
    site.nav,
    banner('Internal resources for the RAL team.', '\n<button id="members-lock" class="members-lock" type="button" hidden>Lock</button>'),
    `<section class="sec" id="members-gate" hidden><div class="wrap">
  <form class="members-form">
    <label for="members-pw">Enter the lab password to continue.</label>
    <div class="members-row">
      <input id="members-pw" type="password" autocomplete="current-password" required>
      <button class="members-btn" type="submit">Unlock</button>
    </div>
    <p id="members-msg" class="members-msg" role="status"></p>
  </form>
</div></section>
<div id="members-content" hidden></div>`,
    site.footer,
    `<script type="application/json" id="members-data">${JSON.stringify(payload)}</script>
<script>${BROWSER_SCRIPT}</script>`);
}

/** The private, editable page in members-src/: viewable on its own, content between the markers.
 *  Site files load from the _site/ copies; links to public pages point up to the site folder. */
function editableShell(site, page) {
  const local = (html) => html
    .replace(/<!-- Google Analytics -->\s*<script[\s\S]*?<\/script>\s*<script>[\s\S]*?<\/script>\s*/, '') // no tracking of local views
    .replace(/(href|src)="(style\.css|images\/)/g, `$1="${SITE_COPY}/$2`)
    .replace(/href="(?!https?:|#|data:|mailto:|tel:|members|_site\/)([^"]+\.html)"/g, 'href="../$1"');
  return documentHtml(local(site.head),
    `<!-- PRIVATE members page (never committed). Edit only between the CONTENT START and CONTENT END
     lines; everything else is rebuilt by: node tools/encrypt-members.mjs (--preview or --watch). -->`,
    local(site.nav),
    banner('Private copy on this computer: not encrypted.'),
    page.open, CONTENT_START, page.content, CONTENT_END, page.close,
    local(site.footer));
}

/* ---------- build ---------- */

/** Copy style.css and the site images the pages use into members-src/_site/, so the
 *  pages display there (HTML viewers may only load files from the page's own folder). */
async function copySiteFiles(site) {
  const css = await readFile(join(ROOT, 'style.css'), 'utf8');
  const assets = new Set([...[site.head, site.nav, site.footer, css].join('\n').matchAll(/(images\/[^"')?\s]+)/g)].map((m) => m[1]));
  const dest = join(SRC_DIR, SITE_COPY);
  await mkdir(join(dest, 'images'), { recursive: true });
  await writeFile(join(dest, 'style.css'), `/* COPY of the site's style.css, refreshed by tools/encrypt-members.mjs. Edit ../../style.css instead. */\n${css}`);
  for (const rel of assets) {
    await mkdir(dirname(join(dest, rel)), { recursive: true });
    await copyFile(join(ROOT, rel), join(dest, rel)).catch(() => console.warn(`Warning: could not copy ${rel} into members-src/${SITE_COPY}/`));
  }
}

/** Rebuild the layout of every page in members-src/ around its content. Returns each page's
 *  decorated content and layout for encryption. Reads and checks every page before writing any. */
async function refreshPages() {
  const files = await readdir(SRC_DIR);
  const sources = files.filter((f) => PAGE_NAME.test(f)).sort();
  if (!sources.includes(HUB)) throw new Error(`members-src/${HUB} (the hub page) is missing.`);
  const skipped = files.filter((f) => f.endsWith('.html') && !PAGE_NAME.test(f));
  if (skipped.length) console.warn(`Skipped (name must be members.html or members-<name>.html): ${skipped.join(', ')}`);

  const nav = JSON.parse(await readFile(join(SRC_DIR, 'nav.json'), 'utf8'));
  const navItems = nav.groups.flatMap((g) => g.items.flatMap((i) => [i, ...(i.children || [])]));
  for (const item of navItems) {
    if (item.page && !sources.includes(item.page)) console.warn(`Warning: nav.json links to ${item.page}, which has no source file.`);
  }
  const site = siteParts(await readFile(TEMPLATE, 'utf8'));

  const pages = [];
  for (const name of sources) {
    const text = await readFile(join(SRC_DIR, name), 'utf8');
    const { content, toc } = decorate(nav, name, normalise(readContent(name, text)));
    const [open, close] = layout(nav, name, toc);
    pages.push({ name, text, content, open, close });
  }

  await copySiteFiles(site);
  for (const p of pages) {
    const html = editableShell(site, p);
    if (html !== p.text) await writeFile(join(SRC_DIR, p.name), html); // only touch files that changed
  }
  return { pages, site };
}

/** Fingerprint of the files the pages depend on. Polling, because file-change events are
 *  unreliable in Google Drive folders. */
async function inputsSignature() {
  const paths = (await readdir(SRC_DIR)).filter((f) => f !== SITE_COPY).map((f) => join(SRC_DIR, f));
  paths.push(join(ROOT, 'style.css'), TEMPLATE);
  const times = await Promise.all(paths.map((f) => stat(f).then((st) => `${f}:${st.mtimeMs}`, () => '')));
  return times.join('|');
}

/** Refresh the pages whenever a page, nav.json, style.css or index.html is saved. */
async function watch() {
  await refreshPages();
  console.log('Pages in members-src/ are up to date. Watching for changes; press Ctrl+C to stop.');
  let last = await inputsSignature();
  for (;;) {
    await new Promise((r) => setTimeout(r, 1000));
    if ((await inputsSignature()) === last) continue;
    try {
      await refreshPages();
      console.log(`Updated pages (${new Date().toLocaleTimeString()})`);
    } catch (err) {
      console.error(`Not updated: ${err.message}`); // e.g. nav.json mid-edit; fixed on next save
    }
    last = await inputsSignature(); // include our own writes, so they don't trigger another round
  }
}

async function main() {
  if (process.argv.includes('--watch')) return watch();

  const { pages, site } = await refreshPages();
  if (process.argv.includes('--preview')) {
    console.log('Pages in members-src/ are up to date. Open any of them to view it.');
    return;
  }

  const password = await getPassword();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(password, salt);
  for (const p of pages) {
    // Notes left in comments stay private: they are not included in the published page.
    const body = `${p.open}\n${p.content.replace(/<!--[\s\S]*?-->/g, '')}\n${p.close}`;
    const payload = await encryptPage(await inlineImages(body, p.name), key, salt);
    await writeFile(join(ROOT, p.name), encryptedShell(site, payload));
  }
  console.log(`Encrypted ${pages.length} pages.`);

  // Old encrypted pages whose source was deleted would still be online with the old password.
  const names = pages.map((p) => p.name);
  const stale = (await readdir(ROOT)).filter((f) => PAGE_NAME.test(f) && !names.includes(f));
  if (stale.length) console.warn(`No source for (delete these from the site if no longer needed): ${stale.join(', ')}`);

  console.log('Done. Check a page in your browser, then commit and push all members*.html files.');
}

main().catch((err) => { console.error(`Error: ${err.message}`); process.exit(1); });
