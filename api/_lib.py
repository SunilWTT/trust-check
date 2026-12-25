"""TrustCheck lookup logic (Python). Keys come from environment variables only."""
import os, re, json, time, zlib, base64, hashlib, ipaddress, urllib.request, urllib.parse, urllib.error

SUPPORT = {
    'vt': ['IPv4', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA1', 'SHA256'],
    'abuseipdb': ['IPv4', 'IPv6'],
    'ipinfo': ['IPv4', 'IPv6'],
    'abusech': ['IPv4', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA256'],   # ThreatFox + URLhaus
    'ipqs': ['IPv4', 'IPv6', 'Domain', 'URL'],
    'otx': ['IPv4', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA1', 'SHA256'],
}
ENV_KEYS = {'vt': 'VT_API_KEY', 'abuseipdb': 'ABUSEIPDB_API_KEY', 'ipinfo': 'IPINFO_API_KEY', 'abusech': 'ABUSECH_AUTH_KEY', 'ipqs': 'IPQS_API_KEY', 'otx': 'OTX_API_KEY'}

def _int(x, d=0):
    try: return int(x)
    except (TypeError, ValueError): return d

def config():
    e = os.environ.get
    return {'keys': {k: (e(v) or '').strip() for k, v in ENV_KEYS.items()},
            'vt_interval': _int(e('VT_INTERVAL_SECONDS'), 15), 'max': _int(e('MAX_INDICATORS'), 30),
            'rate': _int(e('RATE_LIMIT_PER_HOUR'), 300), 'ttl': _int(e('CACHE_TTL_SECONDS'), 3600)}

def valid(t, v):
    if not v or len(v) > 2048: return False
    try:
        if t == 'IPv4': ipaddress.IPv4Address(v); return True
        if t == 'IPv6': ipaddress.IPv6Address(v); return True
    except ValueError: return False
    if t == 'Domain': return bool(re.fullmatch(r'(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}', v, re.I))
    if t == 'URL': return bool(re.fullmatch(r'(https?|ftp)://\S+', v, re.I))
    if t == 'MD5': return bool(re.fullmatch(r'[a-f0-9]{32}', v, re.I))
    if t == 'SHA1': return bool(re.fullmatch(r'[a-f0-9]{40}', v, re.I))
    if t == 'SHA256': return bool(re.fullmatch(r'[a-f0-9]{64}', v, re.I))
    return False

def links(src, t, v):
    e = urllib.parse.quote(v, safe=''); ip = t in ('IPv4', 'IPv6'); hh = t in ('MD5', 'SHA1', 'SHA256')
    if src == 'vt':
        if ip: return [['VirusTotal', f'https://www.virustotal.com/gui/ip-address/{e}']]
        if t == 'Domain': return [['VirusTotal', f'https://www.virustotal.com/gui/domain/{e}']]
        if t == 'URL': return [['VirusTotal', 'https://www.virustotal.com/gui/url/' + hashlib.sha256(v.encode()).hexdigest()]]
        return [['VirusTotal', f'https://www.virustotal.com/gui/file/{e}']]
    if src == 'abuseipdb': return [['AbuseIPDB', f'https://www.abuseipdb.com/check/{e}']]
    if src == 'ipinfo': return [['IPinfo', 'https://ipinfo.io/' + urllib.parse.quote(v, safe=':')]]
    if src == 'abusech':
        tf = 'https://threatfox.abuse.ch/browse.php?search=' + urllib.parse.quote((t.lower() + ':' if hh else 'ioc:') + v, safe='')
        uh = f'https://urlhaus.abuse.ch/host/{e}/' if (ip or t == 'Domain') else 'https://urlhaus.abuse.ch/browse.php?search=' + e
        return [['ThreatFox', tf], ['URLhaus', uh]]
    if src == 'ipqs':
        return [['IPQualityScore', f'https://www.ipqualityscore.com/ip-fraud-score-risk-checker/lookup/{e}']] if ip else [['IPQualityScore', 'https://www.ipqualityscore.com/threat-feeds/malicious-url-scanner']]
    k = 'ip' if ip else 'domain' if t == 'Domain' else 'url' if t == 'URL' else 'file'
    return [['AlienVault OTX', f'https://otx.alienvault.com/indicator/{k}/{e}']]

def row(k, v): return [k, '-' if v is None or v == '' else str(v)]
def result(verdict, metric, label, rows, summary=''):
    return {'status': 'ok', 'verdict': verdict, 'metric': metric, 'metricLabel': label, 'rows': rows, 'summary': summary}

# ---------- mappers ----------
def map_vt(t, j):
    a = ((j.get('data') or {}).get('attributes')) or {}; s = a.get('last_analysis_stats') or {}
    mal, sus = _int(s.get('malicious')), _int(s.get('suspicious')); total = sum(_int(x) for x in s.values())
    verdict = 'unknown' if total == 0 else 'high' if mal >= 5 else 'medium' if (mal >= 1 or sus >= 1) else 'low'
    rows = [row('Malicious / suspicious', f'{mal} / {sus}'), row('Harmless / undetected', f"{_int(s.get('harmless'))} / {_int(s.get('undetected'))}")]
    if t in ('IPv4', 'IPv6'):
        rows += [row('Country', a.get('country')), row('Network owner', ((a.get('as_owner') or '') + (f" (AS{a['asn']})" if a.get('asn') else '')).strip())]
    elif t == 'Domain':
        rows += [row('Registrar', a.get('registrar')), row('Categories', ', '.join(list(dict.fromkeys((a.get('categories') or {}).values()))[:3]))]
    elif t == 'URL':
        rows += [row('Page title', a.get('title')), row('Final URL', a.get('last_final_url'))]
    else:
        rows += [row('File type', a.get('type_description')), row('Name', a.get('meaningful_name')),
                 row('Size', f"{_int(a.get('size')):,} bytes" if a.get('size') is not None else '')]
        lab = ((a.get('popular_threat_classification') or {}).get('suggested_threat_label'))
        if lab: rows.append(row('Threat label', lab))
    rows.append(row('Community reputation', a.get('reputation', 0)))
    if a.get('last_analysis_date'): rows.append(row('Last analysed', time.strftime('%Y-%m-%d %H:%M', time.gmtime(_int(a['last_analysis_date']))) + ' UTC'))
    return result(verdict, f'{mal}/{total}' if total else '-', 'engines flagged', rows, f'{mal} of {total} engines flagged this' if total else 'No analysis available')

def map_abuse(j):
    d = j.get('data') or {}; score, n = _int(d.get('abuseConfidenceScore')), _int(d.get('totalReports'))
    verdict = 'high' if score >= 75 else 'medium' if score >= 25 else 'low'
    last = d.get('lastReportedAt'); last = last.replace('T', ' ')[:16] if last else 'Never'
    rows = [row('Total reports', n), row('Distinct reporters', d.get('numDistinctUsers', 0)), row('Last reported', last), row('ISP', d.get('isp')),
            row('Usage type', d.get('usageType')), row('Country', d.get('countryCode')), row('Allowlisted', 'Yes' if d.get('isWhitelisted') else 'No')]
    return result(verdict, f'{score}%', 'abuse confidence', rows, f'Abuse confidence {score}% from {n} reports')

def map_ipinfo(j):
    if j.get('bogon'):
        return {'status': 'ok', 'verdict': 'info', 'metric': '-', 'metricLabel': 'private / reserved', 'rows': [row('Result', 'Private or reserved address (not on the public internet)')], 'summary': 'Private or reserved address'}
    cc = j.get('country_code') or '-'
    rows = [row('Country', ((j.get('country') or '') + (f' ({cc})' if j.get('country_code') else '')).strip()), row('Continent', j.get('continent')),
            row('Network owner', j.get('as_name')), row('ASN', j.get('asn')), row('Domain', j.get('as_domain'))]
    return result('info', cc, 'country', rows, f"{j.get('as_name') or 'Unknown network'} ({j.get('asn') or 'no ASN'}), {j.get('country') or cc}")

def map_abusech(t, tf, uh):
    rows, hit, rank = [], 0, 0
    if tf is None: rows.append(row('ThreatFox', 'Unavailable'))
    else:
        data = tf.get('data') if tf.get('query_status') == 'ok' and isinstance(tf.get('data'), list) else []
        n = len(data); hit += n; conf = 0; mal, thr, last = {}, {}, ''
        for d in data:
            conf = max(conf, _int(d.get('confidence_level')))
            if d.get('malware_printable'): mal[d['malware_printable']] = 1
            if d.get('threat_type'): thr[d['threat_type']] = 1
            last = max(last, str(d.get('last_seen') or d.get('first_seen') or ''))
        rows.append(row('ThreatFox matches', n or 'None'))
        if n:
            rows += [row('Malware', ', '.join(list(mal)[:3])), row('Threat type', ', '.join(list(thr)[:2])), row('Confidence', f'{conf}%'), row('Last seen', last)]
            rank = max(rank, 2 if conf >= 75 else 1)
    if uh is None: rows.append(row('URLhaus', 'Unavailable'))
    elif uh.get('query_status') != 'ok': rows.append(row('URLhaus', 'Not listed'))
    else:
        hit += 1
        if isinstance(uh.get('urls'), list):
            online = sum(1 for u in uh['urls'] if (u or {}).get('url_status') == 'online')
            rows.append(row('URLhaus URLs', f"{_int(uh.get('url_count'), len(uh['urls']))} listed, {online} online"))
            bl = uh.get('blacklists') or {}
            if bl: rows.append(row('Blocklists', f"Spamhaus DBL: {bl.get('spamhaus_dbl', '-')}, SURBL: {bl.get('surbl', '-')}"))
            rank = max(rank, 2 if online else 1)
        elif any(k in uh for k in ('file_type', 'signature', 'md5_hash')):
            rows += [row('URLhaus payload', ((uh.get('file_type') or '') + ' ' + (uh.get('signature') or '')).strip() or 'Listed'), row('Seen on URLs', uh.get('url_count'))]
            rank = 2
        else:
            st = uh.get('url_status') or ''
            rows += [row('URLhaus status', st or 'Listed'), row('Threat', uh.get('threat'))]
            rank = max(rank, 2 if st == 'online' else 1)
    verdict = 'high' if rank == 2 else 'medium' if rank == 1 else 'low'
    return result(verdict, str(hit), 'listing' if hit == 1 else 'listings', rows, f'Listed {hit} time(s) on ThreatFox / URLhaus' if hit else 'Not listed on ThreatFox or URLhaus')

def map_ipqs(t, j):
    if j.get('success') is False: return {'status': 'error', 'message': 'IPQualityScore: ' + str(j.get('message') or 'request failed')}
    if t in ('IPv4', 'IPv6'):
        score = _int(j.get('fraud_score')); abuse = bool(j.get('recent_abuse'))
        verdict = 'high' if score >= 85 else 'medium' if (score >= 60 or abuse) else 'low'
        fl = [l for k, l in (('proxy', 'Proxy'), ('vpn', 'VPN'), ('tor', 'Tor'), ('bot_status', 'Bot')) if j.get(k)]
        rows = [row('Fraud score', f'{score} / 100'), row('Recent abuse', 'Yes' if abuse else 'No'), row('Proxy / VPN / Tor / Bot', ', '.join(fl) or 'None'),
                row('Country', j.get('country_code')), row('ISP', j.get('ISP'))]
        return result(verdict, str(score), 'fraud score / 100', rows, f'Fraud score {score}/100' + (', recent abuse' if abuse else ''))
    score = _int(j.get('risk_score')); bad = bool(j.get('phishing') or j.get('malware') or j.get('unsafe'))
    verdict = 'high' if (bad or score >= 85) else 'medium' if (j.get('suspicious') or score >= 60) else 'low'
    fl = [l for k, l in (('phishing', 'Phishing'), ('malware', 'Malware'), ('suspicious', 'Suspicious'), ('parking', 'Parked'), ('spamming', 'Spam')) if j.get(k)]
    rows = [row('Risk score', f'{score} / 100'), row('Flags', ', '.join(fl) or 'None'), row('Category', j.get('category')), row('Country', j.get('country_code')), row('Server', j.get('server'))]
    return result(verdict, str(score), 'risk score / 100', rows, f'Risk score {score}/100' + (f" ({', '.join(fl)})" if fl else ''))

def map_otx(t, j):
    pi = j.get('pulse_info') or {}; n = _int(pi.get('count')); names = [p.get('name') for p in (pi.get('pulses') or []) if p.get('name')]
    allow = [str(v.get('name') or v.get('source') or '') for v in (j.get('validation') or []) if isinstance(v, dict)]
    allow = [a for a in allow if a]; wl = any(('whitelist' in a.lower() or 'allowlist' in a.lower()) for a in allow)
    verdict = 'high' if n >= 5 else 'medium' if n >= 1 else 'low'
    if wl and verdict != 'low': verdict = 'medium'
    rows = [row('Threat pulses', n), row('Top pulses', '; '.join(names[:2]))]
    if 'reputation' in j: rows.append(row('Reputation', j['reputation']))
    if j.get('country_name'): rows.append(row('Country', j['country_name']))
    if j.get('asn'): rows.append(row('ASN', j['asn']))
    if allow: rows.append(row('Validation notes', ', '.join(allow[:3])))
    return result(verdict, str(n), 'community pulse' if n == 1 else 'community pulses', rows, f'In {n} OTX community pulse(s)')

def demo(src, t, v):
    seed = zlib.crc32(f'{src}|{v.lower()}'.encode()); b = seed % 10
    tier = 'high' if b < 3 else 'medium' if b < 5 else 'low'; hi, md = tier == 'high', tier == 'medium'
    if src == 'vt':
        n = 14 + seed % 9 if hi else 3 if md else 0
        r = result(tier, f'{n}/72', 'engines flagged', [row('Malicious / suspicious', f'{n} / 0'), row('Harmless / undetected', f'{72 - n} / 0')], f'{n} of 72 engines flagged this')
    elif src == 'abuseipdb':
        s = 87 if hi else 40 if md else 0
        r = result(tier, f'{s}%', 'abuse confidence', [row('Total reports', 120 + seed % 300 if s else 0), row('Last reported', '2 days ago (sample)' if s else 'Never')], f'Abuse confidence {s}%')
    elif src == 'ipinfo':
        cc = ['US', 'DE', 'NL', 'SG', 'IN', 'BR'][seed % 6]
        r = result('info', cc, 'country', [row('Country', cc + ' (sample)'), row('Network owner', 'Sample Networks Ltd'), row('ASN', 'AS' + str(10000 + seed % 50000))], f'Sample Networks Ltd, {cc} (sample)')
    elif src == 'abusech':
        n = 2 if hi else 1 if md else 0
        r = result(tier, str(n), 'listing' if n == 1 else 'listings', [row('ThreatFox matches', n or 'None'), row('URLhaus', 'Listed (sample)' if n else 'Not listed')], f'Listed {n} time(s) (sample)' if n else 'Not listed (sample)')
    elif src == 'ipqs':
        s = 92 if hi else 65 if md else 3
        r = result(tier, str(s), 'score / 100', [row('Score', f'{s} / 100'), row('Flags', 'Proxy, Recent abuse' if hi else 'None')], f'Score {s}/100 (sample)')
    else:
        n = 7 if hi else 2 if md else 0
        r = result(tier, str(n), 'community pulse' if n == 1 else 'community pulses', [row('Threat pulses', n)], f'In {n} OTX pulse(s) (sample)')
    r['demo'] = True; return r

# ---------- HTTP + request handling ----------
def http_call(method, url, headers, body=None, timeout=25):
    if not url.startswith('https://'): return 0, '', 'blocked non-https url'
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r: return r.status, r.read().decode('utf-8', 'replace'), ''
    except urllib.error.HTTPError as e:
        try: return e.code, e.read().decode('utf-8', 'replace'), ''
        except Exception: return e.code, '', ''
    except Exception as e: return 0, '', str(getattr(e, 'reason', e))

def jparse(s):
    try: j = json.loads(s); return j if isinstance(j, dict) else None
    except Exception: return None

_CACHE, _HITS = {}, {}   # best-effort, per warm serverless instance

def process(method, raw, client_ip):
    """-> (http_status, dict)"""
    c = config(); keys = c['keys']
    if method == 'GET':
        return 200, {'max': c['max'], 'sources': {k: {'live': bool(keys[k]), 'interval': c['vt_interval'] if k == 'vt' else 0} for k in keys}}
    if method != 'POST': return 405, {'status': 'error', 'message': 'Method not allowed'}
    inp = jparse(raw or '') or {}
    src, t, v = str(inp.get('source', '')), str(inp.get('type', '')), str(inp.get('value', '')).strip()
    if src not in SUPPORT or not valid(t, v): return 400, {'status': 'error', 'message': 'Invalid request'}
    L = links(src, t, v)
    def done(r, **extra): r = dict(r, **extra); r['links'] = L; r['link'] = L[0][1] if L else ''; return 200, r
    def fail(m, code=200): return code, {'status': 'error', 'message': m, 'links': L, 'link': L[0][1] if L else ''}
    if t not in SUPPORT[src]: return done({'status': 'unsupported', 'message': 'This source does not check this indicator type'})
    key = keys[src]
    if not key: return done(demo(src, t, v))
    ck = f'{src}|{v.lower()}'; now = time.time()
    if c['ttl'] > 0 and ck in _CACHE and now - _CACHE[ck][0] < c['ttl']: return done(_CACHE[ck][1], cached=True)
    hits = [x for x in _HITS.get(client_ip, []) if x > now - 3600]
    if len(hits) >= c['rate']: return fail('Hourly limit reached. Please try again later.', 429)
    hits.append(now); _HITS[client_ip] = hits
    ip = t in ('IPv4', 'IPv6'); hsh = t in ('MD5', 'SHA1', 'SHA256')
    why = lambda code, err: f': {err}' if err else f' (HTTP {code})'
    q = lambda s: urllib.parse.quote(s, safe='')
    if src == 'vt':
        path = ('ip_addresses/' + q(v)) if ip else ('domains/' + q(v.lower())) if t == 'Domain' else ('urls/' + base64.urlsafe_b64encode(v.encode()).decode().rstrip('=')) if t == 'URL' else 'files/' + v.lower()
        code, body, err = http_call('GET', 'https://www.virustotal.com/api/v3/' + path, {'x-apikey': key, 'Accept': 'application/json'})
        if code == 404: return done({'status': 'ok', 'verdict': 'unknown', 'metric': '-', 'metricLabel': 'not seen yet', 'rows': [['Result', 'VirusTotal has not seen this indicator yet']], 'summary': 'Not found on VirusTotal'})
        if code in (401, 403): return fail('VirusTotal rejected the API key')
        if code == 429: return fail('VirusTotal rate limit reached, try again shortly')
        j = jparse(body)
        if code != 200 or j is None: return fail('VirusTotal lookup failed' + why(code, err))
        r = map_vt(t, j)
    elif src == 'abuseipdb':
        code, body, err = http_call('GET', 'https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=' + q(v), {'Key': key, 'Accept': 'application/json'})
        if code in (401, 403): return fail('AbuseIPDB rejected the API key')
        if code == 429: return fail('AbuseIPDB daily limit reached')
        j = jparse(body)
        if code != 200 or j is None: return fail('AbuseIPDB lookup failed' + why(code, err))
        r = map_abuse(j)
    elif src == 'ipinfo':
        code, body, err = http_call('GET', f'https://api.ipinfo.io/lite/{q(v)}?token={q(key)}', {'Accept': 'application/json'})
        if code in (401, 403): return fail('IPinfo rejected the API token')
        if code == 429: return fail('IPinfo rate limit reached')
        j = jparse(body)
        if code != 200 or j is None: return fail('IPinfo lookup failed' + why(code, err))
        r = map_ipinfo(j)
    elif src == 'abusech':
        hd = {'Auth-Key': key, 'Accept': 'application/json'}
        tfb = {'query': 'search_hash', 'hash': v.lower()} if hsh else {'query': 'search_ioc', 'search_term': v, 'exact_match': not ip}
        c1, b1, e1 = http_call('POST', 'https://threatfox-api.abuse.ch/api/v1/', dict(hd, **{'Content-Type': 'application/json'}), json.dumps(tfb).encode())
        tf = jparse(b1) if c1 == 200 else None
        if c1 in (401, 403) or (tf and tf.get('query_status') in ('unauthorized', 'unauthorised')): return fail('abuse.ch rejected the Auth-Key')
        if ip or t == 'Domain': ep, form = 'host/', {'host': v}
        elif t == 'URL': ep, form = 'url/', {'url': v}
        else: ep, form = 'payload/', {('md5_hash' if t == 'MD5' else 'sha256_hash'): v.lower()}
        c2, b2, e2 = http_call('POST', 'https://urlhaus-api.abuse.ch/v1/' + ep, hd, urllib.parse.urlencode(form).encode())
        uh = jparse(b2) if c2 == 200 else None
        if tf is None and uh is None: return fail('ThreatFox / URLhaus lookup failed' + why(c1 or c2, e1 or e2))
        r = map_abusech(t, tf, uh)
    elif src == 'ipqs':
        url = f"https://www.ipqualityscore.com/api/json/{'ip' if ip else 'url'}/{q(key)}/{q(v)}"
        code, body, err = http_call('GET', url, {'Accept': 'application/json'})
        if code == 429: return fail('IPQualityScore rate limit reached')
        j = jparse(body)
        if j is None: return fail('IPQualityScore lookup failed' + why(code, err))
        r = map_ipqs(t, j)
        if r['status'] == 'error': return fail(r['message'])
    else:
        k = t if ip else 'domain' if t == 'Domain' else 'url' if t == 'URL' else 'file'
        code, body, err = http_call('GET', f'https://otx.alienvault.com/api/v1/indicators/{k}/{q(v)}/general', {'X-OTX-API-KEY': key, 'Accept': 'application/json'})
        if code == 404: return done({'status': 'ok', 'verdict': 'unknown', 'metric': '-', 'metricLabel': 'not found', 'rows': [['Result', 'OTX has no record of this indicator']], 'summary': 'Not found on OTX'})
        if code in (401, 403): return fail('AlienVault OTX rejected the API key')
        if code == 429: return fail('AlienVault OTX rate limit reached')
        j = jparse(body)
        if code != 200 or j is None: return fail('AlienVault OTX lookup failed' + why(code, err))
        r = map_otx(t, j)
    if c['ttl'] > 0: _CACHE[ck] = (now, r)
    return done(r)
