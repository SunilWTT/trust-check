(function () {
  'use strict';
  const $ = s => document.querySelector(s);
  const SRC = [
    { id: 'vt', name: 'VirusTotal', types: ['IPv4', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA1', 'SHA256'], what: 'IPs, domains, URLs, hashes', only: 'IPs, domains, URLs and hashes' },
    { id: 'abuseipdb', name: 'AbuseIPDB', types: ['IPv4', 'IPv6'], what: 'IPs only', only: 'IP addresses only' },
    { id: 'ipinfo', name: 'IPinfo', types: ['IPv4', 'IPv6'], what: 'IP location and network owner', only: 'IP addresses only' },
    { id: 'abusech', name: 'ThreatFox / URLhaus', short: 'ThreatFox / URLhaus', types: ['IPv4', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA256'], what: 'IPs, domains, URLs, MD5/SHA256 hashes', only: 'IPs, domains, URLs and MD5/SHA256 hashes' },
    { id: 'ipqs', name: 'IPQualityScore', types: ['IPv4', 'IPv6', 'Domain', 'URL'], what: 'IPs, domains, URLs', only: 'IPs, domains and URLs' },
    { id: 'otx', name: 'AlienVault OTX', types: ['IPv4', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA1', 'SHA256'], what: 'IPs, domains, URLs, hashes', only: 'IPs, domains, URLs and hashes' },
  ];
  const TYPE_GROUPS = [['IP', 'IP addresses'], ['Domain', 'Domains'], ['URL', 'URLs'], ['Hash', 'File hashes']];
  const RANK = { high: 3, medium: 2, low: 1, unknown: 0 }, LABEL = { high: 'High', medium: 'Medium', low: 'Low', unknown: 'Unknown', info: 'Info' };
  document.documentElement.style.setProperty('--n', SRC.length);

  // ---- editable text for the footer pages (edit before you go live) ----
  const PAGES = {
    privacy: ['Privacy', ['Indicators you submit are sent to the selected services (VirusTotal, AbuseIPDB, ThreatFox / URLhaus, IPQualityScore, AlienVault OTX) so they can be checked, and recent results may be cached on this server for up to an hour to save lookups.', 'Please do not submit personal or confidential data. We do not require an account.', 'Edit this text in assets/app.js (PAGES) to match your own policy.']],
    terms: ['Terms', ['TrustCheck is provided as is, with no warranty. Results come from third-party services and may be incomplete or wrong. Always verify before acting on them.', 'TrustCheck is independent and not affiliated with any of the services it queries.', 'Edit this text in assets/app.js (PAGES) to match your own terms.']],
    contact: ['Contact', ['Questions or feedback? Add your contact email or form link here.', 'Edit this text in assets/app.js (PAGES).']],
  };

  let info = null, state = null, openKeys = new Set(), filter = 'all', showing = 'home';
  const lsGet = k => { try { return localStorage.getItem(k); } catch (e) { return null; } };
  const lsSet = (k, v) => { try { localStorage.setItem(k, v); } catch (e) {} };

  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === false || v == null) continue;
      if (k === 'class') el.className = v; else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (v === true) el.setAttribute(k, ''); else el.setAttribute(k, v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return el;
  }
  const svgUse = (id, cls) => { const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); if (cls) s.setAttribute('class', cls); const u = document.createElementNS('http://www.w3.org/2000/svg', 'use'); u.setAttribute('href', '#' + id); s.append(u); return s; };
  function toast(m) { const t = $('#toast'); t.textContent = m; t.classList.add('on'); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('on'), 1800); }
  function show(v) { showing = v; for (const el of document.querySelectorAll('.view')) el.classList.toggle('on', el.id === 'v-' + v); window.scrollTo(0, 0); }

  // ---- theme ----
  function setTheme(t, save) {
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t); else document.documentElement.removeAttribute('data-theme');
    for (const b of document.querySelectorAll('.theme button')) b.setAttribute('aria-pressed', String(b.dataset.t === t));
    if (save) lsSet('tc-theme', t);
  }
  { const s = lsGet('tc-theme'); setTheme(s === 'light' || s === 'dark' ? s : 'system'); }
  for (const b of document.querySelectorAll('.theme button')) b.addEventListener('click', () => setTheme(b.dataset.t, true));

  // ---- home controls ----
  const pills = $('#src-pills'), typeOpts = $('#type-opts');
  for (const s of SRC) pills.append(h('label', { class: 'pill', title: 'Checks ' + s.what }, h('input', { type: 'checkbox', id: 'src-' + s.id, checked: true }), s.name, h('small', { id: 'mode-' + s.id }, '')));
  for (const [g, l] of TYPE_GROUPS) typeOpts.append(h('label', {}, h('input', { type: 'checkbox', 'data-g': g, checked: true }), l));
  $('#opts-btn').addEventListener('click', e => { const o = $('#opts'); const on = o.classList.toggle('on'); e.target.setAttribute('aria-expanded', String(on)); e.target.innerHTML = on ? 'Advanced options &uarr;' : 'Advanced options &darr;'; });
  const getTypes = () => Object.fromEntries([...typeOpts.querySelectorAll('input')].map(i => [i.dataset.g, i.checked]));
  const getOpts = () => ({ types: getTypes(), skipPrivate: $('#o-priv').checked });
  function updateFound() {
    const t = $('#input').value; const el = $('#found');
    if (!t.trim()) { el.textContent = ''; return; }
    const r = TCExtract.extract(t, getOpts()), parts = [];
    const f = r.found; let hidden = 0;
    for (const [g, l] of TYPE_GROUPS) if (f[g]) { if (getTypes()[g]) parts.push(f[g] + ' ' + (l.startsWith('IP') ? l : l.toLowerCase())); else hidden += f[g]; }
    el.textContent = parts.length ? 'Found ' + parts.join(', ') + (hidden ? ' (' + hidden + ' hidden by your type filter)' : '') + (r.duplicates ? ' - ' + r.duplicates + ' duplicate' + (r.duplicates > 1 ? 's' : '') + ' removed' : '') : 'No indicators found yet.';
  }
  $('#input').addEventListener('input', updateFound); typeOpts.addEventListener('change', updateFound); $('#o-priv').addEventListener('change', updateFound);
  function resetHome() { state = null; openKeys = new Set(); filter = 'all'; $('#input').value = ''; $('#msg').classList.remove('on'); updateFound(); show('home'); }
  $('#home-btn').addEventListener('click', () => { resetHome(); $('#input').focus(); });

  // ---- backend info ----
  fetch('api/check', { cache: 'no-store' }).then(r => r.json()).then(j => { info = j; paintModes(); }).catch(() => { info = null; paintModes(); });
  function paintModes() {
    let anyDemo = false;
    for (const s of SRC) {
      const live = info && info.sources && info.sources[s.id] && info.sources[s.id].live; const el = $('#mode-' + s.id);
      el.textContent = live ? 'live' : 'demo'; el.parentNode.title = 'Checks ' + s.what + ' (' + (live ? 'live' : 'demo: sample data') + ')'; if (!live) anyDemo = true;
    }
    const n = $('#demo-note');
    n.hidden = !anyDemo;
    if (anyDemo) { n.textContent = ''; n.append(h('b', {}, 'DEMO'), info ? ' Some sources have no API key yet, so they show sample data.' : ' The lookup service is not reachable, so results are sample data.'); }
    if (info && info.max) $('#max-hint').textContent = 'Up to ' + info.max + ' per search';
  }

  // ---- demo fallback when PHP is unreachable (static preview only) ----
  function localDemo(src, ind) {
    let x = 0; for (const c of src + '|' + ind.value.toLowerCase()) x = (x * 31 + c.charCodeAt(0)) >>> 0;
    const b = x % 10, tier = b < 3 ? 'high' : b < 5 ? 'medium' : 'low', n = tier === 'high' ? 7 : tier === 'medium' ? 2 : 0;
    if (src === 'ipinfo') return { status: 'ok', demo: true, verdict: 'info', metric: 'US', metricLabel: 'country', rows: [['Sample', 'Preview data']], summary: 'Sample data', links: [['IPinfo', 'https://ipinfo.io/']] };
    const m = src === 'vt' ? (tier === 'high' ? 14 : n ? 3 : 0) + '/72' : src === 'abuseipdb' ? (tier === 'high' ? 87 : tier === 'medium' ? 40 : 0) + '%' : String(tier === 'high' ? 90 : tier === 'medium' ? 65 : 3);
    return { status: 'ok', demo: true, verdict: tier, metric: m, metricLabel: 'sample', rows: [['Sample', 'Preview data']], summary: m + ' (sample)', links: [[(SRC.find(s => s.id === src) || {}).name, srcHome(src)]] };
  }
  const srcHome = s => ({ vt: 'https://www.virustotal.com/', abuseipdb: 'https://www.abuseipdb.com/', ipinfo: 'https://ipinfo.io/', abusech: 'https://threatfox.abuse.ch/', ipqs: 'https://www.ipqualityscore.com/', otx: 'https://otx.alienvault.com/' })[s];

  // ---- run a search ----
  $('#form').addEventListener('submit', e => { e.preventDefault(); start(); });
  function start() {
    const msg = $('#msg'); msg.classList.remove('on');
    const srcs = SRC.filter(s => $('#src-' + s.id).checked);
    if (!srcs.length) { msg.textContent = 'Choose at least one source to check.'; msg.classList.add('on'); return; }
    const r = TCExtract.extract($('#input').value, getOpts()); const max = (info && info.max) || 30;
    if (!r.unique.length) { msg.textContent = 'No indicators found. Paste an IP, domain, URL or file hash (or text containing them), and check the type filters under More options.'; msg.classList.add('on'); return; }
    let list = r.unique, trimmed = 0;
    if (list.length > max) { trimmed = list.length - max; list = list.slice(0, max); }
    const run = { id: Date.now(), srcs, trimmed, rows: list.map(ind => ({ ind, key: ind.type + '|' + ind.value, per: {} })), done: 0, total: 0, finished: false };
    for (const row of run.rows) for (const s of srcs) {
      if (s.types.includes(row.ind.type)) { row.per[s.id] = { st: 'wait' }; run.total++; } else row.per[s.id] = { st: 'na' };
    }
    state = run; openKeys = new Set(); filter = 'all';
    $('#c-n').textContent = run.rows.length + ' indicator' + (run.rows.length > 1 ? 's' : '');
    show('check'); renderAll(); runQueues(run);
  }
  async function lookup(s, ind) {
    if (!info) { await new Promise(r => setTimeout(r, 250 + Math.random() * 400)); return localDemo(s.id, ind); }
    try {
      const r = await fetch('api/check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ source: s.id, type: ind.type, value: ind.value }) });
      return await r.json();
    } catch (e) { return { status: 'error', message: 'Network error. Please try again.' }; }
  }
  function runQueues(run) {
    const sleep = ms => new Promise(r => setTimeout(r, ms));
    const tasks = run.srcs.map(async s => {
      const jobs = run.rows.filter(r => r.per[s.id].st === 'wait');
      const gap = ((info && info.sources && info.sources[s.id] && info.sources[s.id].live) ? (info.sources[s.id].interval || 0) : 0) * 1000;
      let idx = 0, last = 0;
      const worker = async () => {
        while (idx < jobs.length && state === run) {
          const row = jobs[idx++];
          if (gap) { const w = last + gap - Date.now(); if (w > 0) await sleep(w); last = Date.now(); }
          row.per[s.id].st = 'run'; render();
          const res = await lookup(s, row.ind);
          if (state !== run) return;
          row.per[s.id] = { st: res.status === 'ok' ? 'done' : res.status === 'unsupported' ? 'na' : 'error', res };
          run.done++; render();
        }
      };
      await Promise.all(Array.from({ length: gap ? 1 : 3 }, worker));
    });
    Promise.all(tasks).then(() => { if (state !== run) return; run.finished = true; render(); if (showing === 'check') { show('res'); render(); } });
  }

  // ---- derived values ----
  function overall(row) {
    let best = -1, v = 'unknown';
    for (const s of SRC) { const p = row.per[s.id]; if (p && p.st === 'done' && p.res.verdict !== 'info' && RANK[p.res.verdict] > best) { best = RANK[p.res.verdict]; v = p.res.verdict; } }
    return v;
  }
  const settled = row => Object.values(row.per).every(p => p.st === 'done' || p.st === 'na' || p.st === 'error');
  function chip(p, s) {
    if (!p) return h('span', { class: 'chip na' }, 'Not selected');
    if (p.st === 'wait') return h('span', { class: 'chip wait' }, 'Queued');
    if (p.st === 'run') return h('span', { class: 'chip wait' }, h('span', { class: 'spin' }), 'Checking');
    if (p.st === 'na') return h('span', { class: 'chip na', title: s.name + ' checks ' + s.only }, 'Not supported');
    if (p.st === 'error') return h('span', { class: 'chip error', title: p.res && p.res.message }, 'Error');
    if (p.res.verdict === 'info') return h('span', { class: 'chip info', title: p.res.summary }, p.res.metric && p.res.metric !== '-' ? p.res.metric : 'Info');
    return h('span', { class: 'chip ' + p.res.verdict }, LABEL[p.res.verdict] + (p.res.metric && p.res.metric !== '-' ? ' ' + p.res.metric : ''));
  }

  // ---- render ----
  function renderAll() { render(); }
  function render() {
    if (!state) return;
    const run = state, pct = run.total ? Math.round(run.done / run.total * 100) : 100;
    $('#c-bar').style.width = pct + '%'; $('.prog').setAttribute('aria-valuenow', pct);
    $('#c-sub').textContent = run.done + ' of ' + run.total + ' lookups done' + (run.trimmed ? ' (' + run.trimmed + ' extra indicator' + (run.trimmed > 1 ? 's' : '') + ' skipped: limit reached)' : '');
    const vtGap = info && info.sources && info.sources.vt && info.sources.vt.live && info.sources.vt.interval;
    $('#c-note').textContent = vtGap && run.srcs.some(s => s.id === 'vt') ? 'VirusTotal checks are spaced about ' + vtGap + ' seconds apart to stay within its free rate limit, so it may finish after the other sources.' : '';
    // checking table
    const ct = $('#c-tbl'); ct.replaceChildren(headRow(false));
    for (const row of run.rows) ct.append(h('div', { class: 'tr nochev' }, indCell(row, false), ...SRC.map(s => h('div', { class: 'cell', 'data-l': s.short || s.name }, chip(row.per[s.id], s)))));
    // results
    const rt = $('#r-tbl'); rt.replaceChildren(headRow(true));
    const shown = run.rows.filter(r => filter === 'all' || overall(r) === filter || (filter === 'pending' && !settled(r)));
    for (const row of shown) rt.append(resultRow(row));
    const counts = { high: 0, medium: 0, low: 0, unknown: 0 }; run.rows.forEach(r => counts[overall(r)]++);
    $('#r-sub').textContent = run.rows.length + ' indicator' + (run.rows.length > 1 ? 's' : '') + (run.finished ? '' : ' - still checking (' + pct + '%)');
    $('#r-count').textContent = counts.high + ' high, ' + counts.medium + ' medium, ' + counts.low + ' low, ' + counts.unknown + ' unknown';
    const fl = $('#r-filters'); fl.replaceChildren(...[['all', 'All ' + run.rows.length], ['high', 'High ' + counts.high], ['medium', 'Medium ' + counts.medium], ['low', 'Low ' + counts.low], ['unknown', 'Unknown ' + counts.unknown]]
      .map(([k, l]) => h('button', { class: 'f', type: 'button', 'aria-pressed': String(filter === k), onclick: () => { filter = k; render(); } }, l)));
  }
  function headRow(chev) { return h('div', { class: 'tr th' + (chev ? '' : ' nochev') }, h('div', {}, 'Indicator'), ...SRC.map(s => h('div', {}, s.short || s.name)), chev ? h('div') : null); }
  function indCell(row, button) {
    const inner = [h('span', { class: 'type' }, row.ind.type), h('span', { class: 'v mono', title: row.ind.value }, row.ind.value), (() => { const o = overall(row); return settled(row) ? h('span', { class: 'chip ' + o }, LABEL[o]) : null; })()];
    return button ? h('button', { class: 'ind', type: 'button', onclick: () => toggle(row.key), 'aria-expanded': String(openKeys.has(row.key)) }, inner) : h('div', { class: 'ind' }, inner);
  }
  function resultRow(row) {
    const open = openKeys.has(row.key);
    const wrap = h('div', { 'data-k': row.key });
    wrap.append(h('div', { class: 'tr' }, indCell(row, true), ...SRC.map(s => h('div', { class: 'cell', 'data-l': s.short || s.name }, chip(row.per[s.id], s))),
      h('button', { class: 'chev', type: 'button', 'aria-expanded': String(open), 'aria-label': 'Show details for ' + row.ind.value, onclick: () => toggle(row.key) }, svgUse('i-chev'))));
    wrap.append(h('div', { class: 'acc' + (open ? ' open' : '') }, h('div', {}, panel(row))));
    return wrap;
  }
  function toggle(key) {
    const wrap = document.querySelector('#r-tbl [data-k="' + CSS.escape(key) + '"]'); if (!wrap) return;
    const on = !openKeys.has(key); on ? openKeys.add(key) : openKeys.delete(key);
    wrap.querySelector('.acc').classList.toggle('open', on);
    for (const b of wrap.querySelectorAll('.chev,.ind')) b.setAttribute('aria-expanded', String(on));
  }
  function panel(row) {
    const o = overall(row), newTab = $('#o-tab').checked, p = h('div', { class: 'panel' });
    const sel = SRC.filter(s => row.per[s.id] && row.per[s.id].st === 'done' && row.per[s.id].res.verdict !== 'info');
    const flagged = sel.filter(s => row.per[s.id].res.verdict === 'high' || row.per[s.id].res.verdict === 'medium').length;
    p.append(h('div', { class: 'sum' }, h('span', {}, h('span', { class: 'chip ' + o }, LABEL[o]), ' ', sel.length ? 'Flagged by ' + flagged + ' of ' + sel.length + ' source' + (sel.length > 1 ? 's' : '') + ' that checked it' : (settled(row) ? 'No source returned a result' : 'Waiting for results...')),
      h('button', { class: 'btn ghost', type: 'button', onclick: () => { copy(closure(row)); } }, 'Copy closure comment')));
    const g = h('div', { class: 'srcs' }); let i = 0;
    for (const s of SRC) { i++; g.append(srcCard(s, i, row, row.per[s.id], newTab)); }
    p.append(g); return p;
  }
  function srcCard(s, i, row, pr, newTab) {
    const head = [h('div', { class: 'n' }, 'Source ' + i + ' of ' + SRC.length)];
    const card = h('div', { class: 'src' }); card.append(...head);
    const title = h('h4', {}, s.name); card.append(title);
    if (!pr) { card.classList.add('dash'); card.append(h('div', {}, 'Not selected for this search.')); return card; }
    if (pr.st === 'na') { card.classList.add('dash'); card.append(h('div', {}, 'Not supported for this type.'), h('div', { class: 'sub' }, s.name + ' checks ' + s.only + '.')); return card; }
    if (pr.st === 'wait' || pr.st === 'run') { title.append(chip(pr, s)); card.append(h('div', { class: 'sub' }, pr.st === 'run' ? 'Checking now...' : 'Waiting in line...')); return card; }
    const res = pr.res || {};
    if (pr.st === 'error') { title.append(chip(pr, s)); card.append(h('div', { class: 'sub' }, res.message || 'Lookup failed.')); }
    else {
      title.append(h('span', { class: 'chip ' + res.verdict }, LABEL[res.verdict]));
      card.append(h('div', { class: 'metric mono' }, res.metric || '-', h('small', {}, res.metricLabel || '')));
      const kv = h('dl', { class: 'kv' }); for (const [k, v] of res.rows || []) kv.append(h('dt', {}, k), h('dd', {}, v)); card.append(kv);
      if (res.demo) card.append(h('div', {}, h('span', { class: 'tag-demo' }, 'DEMO DATA')));
    }
    const links = res.links || (res.link ? [[s.name, res.link]] : []);
    if (links.length) card.append(h('div', { class: 'links' }, links.map(([l, u]) => h('a', { class: 'open-on', href: u, target: newTab ? '_blank' : null, rel: 'noopener noreferrer' }, 'Open on ' + l, svgUse('i-ext')))));
    return card;
  }

  // ---- text output ----
  function closure(row) {
    const o = overall(row); const parts = [];
    for (const s of SRC) { const p = row.per[s.id]; if (!p) continue; parts.push(s.name + ': ' + (p.st === 'done' ? p.res.summary : p.st === 'na' ? 'not supported for this type' : p.st === 'error' ? 'lookup failed' : 'pending')); }
    const demo = SRC.some(s => row.per[s.id] && row.per[s.id].res && row.per[s.id].res.demo);
    return (demo ? '[SAMPLE DATA] ' : '') + row.ind.type + ' ' + row.ind.value + ' - overall ' + LABEL[o] + '. ' + parts.join('; ') + '. Checked with TrustCheck on ' + new Date().toISOString().slice(0, 10) + '.';
  }
  async function copy(t) {
    try { await navigator.clipboard.writeText(t); toast('Copied'); }
    catch (e) { const a = h('textarea', { style: 'position:fixed;left:-9999px' }); a.value = t; document.body.append(a); a.select(); try { document.execCommand('copy'); toast('Copied'); } catch (e2) { toast('Copy failed'); } a.remove(); }
  }
  $('#r-copy').addEventListener('click', () => state && copy(state.rows.map(closure).join('\n')));
  $('#r-csv').addEventListener('click', () => {
    if (!state) return; const q = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const lines = [['Indicator', 'Type', 'Overall', ...SRC.map(s => s.name + ' verdict'), ...SRC.map(s => s.name + ' result')].map(q).join(',')];
    for (const r of state.rows) lines.push([r.ind.value, r.ind.type, LABEL[overall(r)], ...SRC.map(s => { const p = r.per[s.id]; return !p ? 'not selected' : p.st === 'done' ? LABEL[p.res.verdict] : p.st === 'na' ? 'not supported' : p.st; }), ...SRC.map(s => { const p = r.per[s.id]; return p && p.st === 'done' ? p.res.summary : ''; })].map(q).join(','));
    const a = h('a', { href: URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/csv' })), download: 'trustcheck-results.csv' }); document.body.append(a); a.click(); a.remove();
  });
  $('#r-new').addEventListener('click', () => { resetHome(); $('#input').focus(); });
  $('#c-view').addEventListener('click', () => { show('res'); render(); });

  // ---- footer pages ----
  document.addEventListener('click', e => {
    const a = e.target.closest('a[data-page]'); if (!a) return; e.preventDefault();
    const [t, paras] = PAGES[a.dataset.page]; $('#p-t').textContent = t; $('#p-b').replaceChildren(...paras.map(x => h('p', {}, x))); show('page');
  });
  $('#p-back').addEventListener('click', () => show(state ? 'res' : 'home'));
})();