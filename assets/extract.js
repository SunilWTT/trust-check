/* TrustCheck - indicator extraction (runs in the browser; also loadable in Node for tests). */
(function (root) {
  'use strict';
  const IPV4_RE = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?!\d|\.\d)/g;
  const URL_RE = /(?:https?|ftp):\/\/(?:\[[0-9a-fA-F:.%]+\])?[^\s<>"'{}|\\^`\[\]]*/gi;
  const IPV6_RE = /(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?![0-9A-Za-z:])/g;
  const SHA256_RE = /\b[a-fA-F0-9]{64}\b/g, SHA1_RE = /\b[a-fA-F0-9]{40}\b/g, MD5_RE = /\b[a-fA-F0-9]{32}\b/g;
  const GTLD = 'com net org edu gov mil int info biz xyz site online app dev tech store shop club top pro vip live news media cloud digital systems solutions link click work icu cyou buzz fun space website tk ml ga cf gq name mobi asia agency network software support email host page world today life ltd inc group zone download stream review party loan men win bid trade date racing science accountant cricket faith'.split(' ');
  const FILE_EXT = new Set('exe dll sys bat cmd ps1 psm1 vbs vbe wsf scr tmp log txt ini cfg conf dat lnk msi bin iso img db bak evtx pcap pdf doc docx docm xls xlsx xlsm ppt pptx jpg jpeg png gif bmp json xml yml yaml csv html htm php asp aspx jsp jar class pyc cab rar gz tar tgz dmp pif sh py js rb pl ts cs md so'.split(' '));
  const NOISE = new Set(['localhost', 'example.com', 'test.com']);
  const NOISE_SUFFIX = ['.local', '.lan', '.internal', '.corp', '.home.arpa'];
  const DOMAIN_RE = new RegExp('\\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\\-]{0,61}[a-zA-Z0-9])?\\.)+(?:' + GTLD.join('|') + '|[a-z]{2})\\b', 'gi');

  function refang(t) {
    return t.replace(/hxxp/gi, 'http').replace(/fxp:\/\//gi, 'ftp://')
      .replace(/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)/gi, '.')
      .replace(/\[\s*:\s*\]|\[:\/\/\]/g, ':');
  }
  function isPrivateV4(ip) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || a >= 224 || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  function parseV4(s) {
    const p = s.split('.'); if (p.length !== 4) return null;
    const n = p.map(x => (/^\d{1,3}$/.test(x) ? +x : NaN)); return n.some(x => !(x >= 0 && x <= 255)) ? null : n;
  }
  function tryV6(v) {
    if (!v.includes(':') || /[^0-9a-fA-F:.]/.test(v)) return null;
    let tail = [];
    if (v.includes('.')) {
      const i = v.lastIndexOf(':'), q = parseV4(v.slice(i + 1)); if (!q) return null;
      tail = [(q[0] << 8) | q[1], (q[2] << 8) | q[3]]; v = v.slice(0, i + 1) + '0:0';
    }
    const dbl = v.split('::'); if (dbl.length > 2) return null;
    const side = x => (x === '' ? [] : x.split(':'));
    const head = side(dbl[0]), rest = dbl.length === 2 ? side(dbl[1]) : [];
    if ([...head, ...rest].some(g => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
    let g;
    if (dbl.length === 2) { const fill = 8 - head.length - rest.length; if (fill < 1) return null; g = [...head, ...Array(fill).fill('0'), ...rest]; }
    else { if (head.length !== 8) return null; g = head; }
    g = g.map(x => parseInt(x, 16));
    if (tail.length) { g[6] = tail[0]; g[7] = tail[1]; }
    return g;
  }
  function parseV6(c) {
    c = c.replace(/^\[|\]$/g, '');
    for (const v of [c, c.replace(/\.+$/, ''), c.replace(/[.:]+$/, '')]) { const g = tryV6(v); if (g) return g; }
    return null;
  }
  function fmtV6(g) {
    let bs = -1, bl = 0;
    for (let i = 0; i < 8;) { if (g[i] === 0) { let j = i; while (j < 8 && g[j] === 0) j++; if (j - i > bl) { bs = i; bl = j - i; } i = j; } else i++; }
    const h = x => x.toString(16);
    if (bl < 2) return g.map(h).join(':');
    return g.slice(0, bs).map(h).join(':') + '::' + g.slice(bs + bl).map(h).join(':');
  }
  function publicV6(g) { // global unicast only (2000::/3), minus documentation range
    return g[0] >= 0x2000 && g[0] <= 0x3fff && !(g[0] === 0x2001 && g[1] === 0x0db8);
  }
  function noiseDomain(d) {
    d = d.toLowerCase();
    return NOISE.has(d) || NOISE_SUFFIX.some(s => d.endsWith(s)) || FILE_EXT.has(d.slice(d.lastIndexOf('.') + 1));
  }

  /** opts: { types: {IPv4,IPv6,Domain,URL,Hash}, skipPrivate } -> {unique, found, duplicates} */
  function extract(text, opts) {
    opts = Object.assign({ types: { IP: true, Domain: true, URL: true, Hash: true }, skipPrivate: true }, opts || {});
    const raw = [];
    if (!text || !text.trim()) return { unique: [], found: {}, duplicates: 0 };
    text = refang(text);
    for (let u of text.match(URL_RE) || []) { u = u.replace(/[.,;:'")]+$/, ''); if (u.length > 8) raw.push({ type: 'URL', value: u }); }
    let s = text.replace(URL_RE, ' ');
    for (const m of s.matchAll(IPV6_RE)) {
      const g = parseV6(m[0]); if (!g) continue;
      if (g.slice(0, 5).every(x => x === 0) && g[5] === 0xffff) {
        const v4 = `${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`;
        if (!opts.skipPrivate || !isPrivateV4(v4)) raw.push({ type: 'IPv4', value: v4 });
      } else if (!opts.skipPrivate || publicV6(g)) raw.push({ type: 'IPv6', value: fmtV6(g) });
    }
    for (const m of s.matchAll(IPV4_RE)) if (!opts.skipPrivate || !isPrivateV4(m[0])) raw.push({ type: 'IPv4', value: m[0] });
    s = s.replace(IPV4_RE, ' ');
    for (const [re, t] of [[SHA256_RE, 'SHA256'], [SHA1_RE, 'SHA1'], [MD5_RE, 'MD5']]) {
      for (const m of s.matchAll(re)) raw.push({ type: t, value: m[0].toLowerCase() });
      s = s.replace(re, ' ');
    }
    for (const m of s.matchAll(DOMAIN_RE)) if (!noiseDomain(m[0])) raw.push({ type: 'Domain', value: m[0].toLowerCase() });

    const group = t => (t === 'IPv4' || t === 'IPv6' ? 'IP' : (t === 'Domain' || t === 'URL' ? t : 'Hash'));
    const seen = new Set(), unique = [], found = { IP: 0, Domain: 0, URL: 0, Hash: 0 }; let dup = 0;
    for (const r of raw) {
      const k = r.type + '|' + (r.type === 'URL' ? r.value : r.value.toLowerCase());
      if (seen.has(k)) { dup++; continue; }
      seen.add(k); found[group(r.type)]++;
      if (opts.types[group(r.type)]) unique.push(r);
    }
    return { unique, found, duplicates: dup };
  }
  const api = { extract, refang };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.TCExtract = api;
})(typeof window !== 'undefined' ? window : globalThis);
