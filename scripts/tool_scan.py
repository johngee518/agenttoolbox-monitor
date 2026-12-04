#!/usr/bin/env python3
"""Agent Toolbox daily tool scan. Free: uses only GITHUB_TOKEN + public APIs (MCP registry, HN Algolia, npm, PyPI, OSV).
Writes tool-scan/latest.json and tool-scan/seen.json. Excludes: catalog (tool-scan/catalog.json), seen, rejected."""
import json, os, re, sys, time, base64, datetime as dt, urllib.request, urllib.parse, urllib.error
ROOT = os.environ.get('SCAN_DIR', 'tool-scan')
TOKEN = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN') or ''
START = time.time(); BUDGET = int(os.environ.get('SCAN_BUDGET_SECONDS', '480'))  # stop searching after 7 min so the run stays well under 10
PARTIAL = False
NOW = dt.datetime.now(dt.timezone.utc)
TODAY = NOW.strftime('%Y-%m-%d')
def log(*a): print(*a, file=sys.stderr, flush=True)
def http(url, data=None, headers=None, tries=3):
    h = {'User-Agent': 'agenttoolbox-tool-scan'}
    if headers: h.update(headers)
    for i in range(tries):
        try:
            req = urllib.request.Request(url, data=data, headers=h)
            with urllib.request.urlopen(req, timeout=30) as r: return r.read().decode('utf8', 'replace')
        except urllib.error.HTTPError as e:
            if e.code in (403, 429) and i < tries-1: time.sleep(20*(i+1)); continue
            if e.code in (404, 410, 422, 451): return None
            if i == tries-1: log('HTTP', e.code, url[:120]); return None
        except Exception as e:
            if i == tries-1: log('ERR', str(e)[:80], url[:120]); return None
            time.sleep(3)
def gh(path, params=None, raw=False):
    u = 'https://api.github.com/' + path + ('?' + urllib.parse.urlencode(params) if params else '')
    h = {'Accept': 'application/vnd.github.raw' if raw else 'application/vnd.github+json'}
    if TOKEN: h['Authorization'] = 'Bearer ' + TOKEN
    t = http(u, headers=h)
    if t is None: return None
    return t if raw else json.loads(t)
def gql(q):
    t = http('https://api.github.com/graphql', data=json.dumps({'query': q}).encode(), headers={'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/json'})
    return json.loads(t).get('data') if t else None
def jload(p, d):
    try: return json.load(open(p))
    except Exception: return d
def key_of_url(u):
    m = re.match(r'https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)', u or '')
    if not m: return None
    o, r = m.group(1), re.sub(r'\.git$', '', m.group(2))
    if o.lower() in ('topics', 'orgs', 'sponsors', 'features', 'marketplace', 'collections', 'apps', 'settings', 'about', 'login', 'search', 'enterprise', 'pricing', 'trending', 'explore', 'users', 'notifications', 'pulls', 'issues'): return None
    return (o + '/' + r).lower()
def norm(s): return re.sub(r'[^a-z0-9]', '', (s or '').lower())

# ---------- inputs ----------
catalog = jload(f'{ROOT}/catalog.json', [])  # [{name,url}]
seen = jload(f'{ROOT}/seen.json', {'items': {}})
seen_items = seen.get('items', {})
for _k in [k for k, v in seen_items.items() if v.get('recheck') and v['recheck'] <= NOW.strftime('%Y-%m-%d')]: del seen_items[_k]
cat_keys = {k for k in (key_of_url(c.get('url')) for c in catalog) if k}
cat_names = {norm(c.get('name')) for c in catalog}
live = http(os.environ.get('SITE_URL', 'https://agenttoolbox.net') + '/directory')  # live public listings (adds anything approved since the snapshot)
for m in re.findall(r'https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', live or ''):
    cat_keys.add(key_of_url(m))
cat_keys.discard(None)
THRESH = jload(f'{ROOT}/config.json', {})
MIN_STARS = THRESH.get('min_stars', 300); MIN_STARS_NEW = THRESH.get('min_stars_new', 100)
STALE_DAYS = 60; MAX_EVAL = int(os.environ.get('SCAN_MAX_EVAL') or THRESH.get('max_eval', 400))
since90 = (NOW - dt.timedelta(days=90)).strftime('%Y-%m-%d'); since60 = (NOW - dt.timedelta(days=STALE_DAYS)).strftime('%Y-%m-%d')
since4 = (NOW - dt.timedelta(days=4)).strftime('%Y-%m-%d'); since21 = (NOW - dt.timedelta(days=21)).strftime('%Y-%m-%d')  # daily run: only recently active/created repos (the rest is in seen.json)

# ---------- candidate sources ----------
cands = {}  # key -> {sources:set, hints:{}}
def add(key, src, **hint):
    if not key: return
    c = cands.setdefault(key, {'sources': set(), 'hints': {}})
    c['sources'].add(src); c['hints'].update({k: v for k, v in hint.items() if v})
TOPICS = THRESH.get('topics') or ['mcp-server','mcp','model-context-protocol','mcp-client','ai-agents','ai-agent','llm-tools','llm-agent','agent-framework','agentic-ai','agentic-workflow','coding-agent','ai-coding','claude-code','code-review','ai-code-review','pull-request','github-cli','git','git-tools','gitops','agent-memory','llm-memory','llm-evaluation','llm-evals','llm-observability','browser-use','computer-use','browser-automation','agent-sandbox','multi-agent']
REPO_Q = THRESH.get('keyword_queries') or ['mcp server git','mcp server github','git agent workflow','pull request review agent','ai code review github action','coding agent cli','agent evals','agent observability tracing','agent memory layer','browser agent','computer use agent']
def search(q, per=100, pages=1, sort='stars'):
    global PARTIAL
    n = 0
    for p in range(1, pages+1):
        if time.time() - START > BUDGET * 0.75: PARTIAL = True; break
        d = gh('search/repositories', {'q': q, 'sort': sort, 'order': 'desc', 'per_page': per, 'page': p})
        time.sleep(2.05)
        if not d: break
        for it in d.get('items', []):
            add(it['full_name'].lower(), 'gh-search', stars=it['stargazers_count']); n += 1
        if len(d.get('items', [])) < per: break
    return n
reg_pk = {}
CACHED = os.environ.get('SCAN_CACHE') and os.path.exists(os.environ['SCAN_CACHE']) and os.environ.get('USE_CACHE')
if CACHED:
    for k, v in json.load(open(os.environ['SCAN_CACHE'])).items(): cands[k] = {'sources': set(v['sources']), 'hints': v['hints']}
    reg_pk = {k: tuple(v) for k, v in json.load(open(os.environ['SCAN_CACHE'] + '.pk')).items()}
for t in ([] if CACHED else TOPICS):
    a = search(f'topic:{t} stars:>={MIN_STARS} pushed:>{since4} archived:false fork:false', sort='updated')
    b = search(f'topic:{t} created:>{since21} stars:>={MIN_STARS_NEW} archived:false fork:false')
    log('topic', t, a, b)
for q in ([] if CACHED else REPO_Q):
    n = search(f'{q} in:name,description,readme stars:>={MIN_STARS_NEW} created:>{since21} archived:false fork:false'); log('kw', q, n)
    n = search(f'{q} in:name,description stars:>={MIN_STARS} pushed:>{since4} archived:false fork:false', sort='updated'); log('kw2', q, n)

# MCP registry (updated since N days)
reg_days = int(THRESH.get('registry_days', 2))
upd = (NOW - dt.timedelta(days=reg_days)).strftime('%Y-%m-%dT00:00:00Z'); cur = None; pages = 0; regn = 0
while not CACHED and pages < int(THRESH.get('registry_max_pages', 60)) and time.time() - START < BUDGET * 0.8:
    u = 'https://registry.modelcontextprotocol.io/v0/servers?limit=100&updated_since=' + upd + ('&cursor=' + urllib.parse.quote(cur) if cur else '')
    t = http(u)
    if not t: break
    d = json.loads(t); pages += 1
    for e in d.get('servers', []):
        s = e['server']; k = key_of_url((s.get('repository') or {}).get('url'))
        if k:
            add(k, 'mcp-registry', registry_name=s['name']); regn += 1
            for p in s.get('packages') or []:
                if p.get('registryType') in ('npm', 'pypi'): reg_pk.setdefault(k, (p['registryType'], p['identifier']))
    cur = (d.get('metadata') or {}).get('nextCursor')
    if not cur or not d.get('servers'): break
log('registry pages', pages, 'with-github', regn)

# awesome lists
LISTS = THRESH.get('awesome') or ['punkpeye/awesome-mcp-servers','wong2/awesome-mcp-servers','appcypher/awesome-mcp-servers','e2b-dev/awesome-ai-agents','kyrolabs/awesome-agents','hesreallyhim/awesome-claude-code','Shubhamsaboo/awesome-llm-apps','Prat011/awesome-llm-skills','jim-schwoebel/awesome_ai_agents','ai-boost/awesome-ai-tools']
for L in ([] if CACHED else LISTS):
    t = gh(f'repos/{L}/readme', raw=True)
    if not t: log('list fail', L); continue
    ks = {key_of_url(m) for m in re.findall(r'https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', t)}
    ks.discard(None); ks.discard(L.lower())
    for k in ks: add(k, 'awesome:' + L)
    log('list', L, len(ks))

# Hacker News (last 90d, points>=20)
ts = int((NOW - dt.timedelta(days=int(THRESH.get('hn_days', 90)))).timestamp())
for q in THRESH.get('hn_queries') or ['mcp server','ai agent','coding agent','claude code','llm agents open source','agent framework','git agent','code review ai','browser agent','agent memory','llm evals','llm observability']:
    for tag in (() if CACHED else ('show_hn', 'story')):
        t = http('https://hn.algolia.com/api/v1/search?' + urllib.parse.urlencode({'query': q, 'tags': tag, 'numericFilters': f'created_at_i>{ts},points>=20', 'hitsPerPage': 100}))
        for h in (json.loads(t).get('hits', []) if t else []):
            k = key_of_url(h.get('url'))
            if k: add(k, 'hn', hn_points=h.get('points'))
for x in THRESH.get('extra', []): add(x.lower(), 'manual')
log('candidates total', len(cands))
if os.environ.get('SCAN_CACHE'):
    json.dump({k: {'sources': sorted(v['sources']), 'hints': v['hints']} for k, v in cands.items()}, open(os.environ['SCAN_CACHE'], 'w')); json.dump(reg_pk, open(os.environ['SCAN_CACHE'] + '.pk', 'w'))

# ---------- verify ----------
BAD_NAME = re.compile(r'(^|[-_/])(awesome|tutorial|tutorials|course|roadmap|cookbook|examples?|interview|cheatsheet|leaked|prompts?)([-_]|$)', re.I)
BAD_DESC = re.compile(r'awesome list|curated list|\ba collection of\b|tutorial|\bcourse\b|learn(ing)? (how|to)|roadmap|cheat ?sheet|leaked system prompts', re.I)
todo = []
for k, c in cands.items():
    if k in cat_keys or k in seen_items: continue
    if norm(k.split('/')[1]) in cat_names: continue
    todo.append(k)
log('after exclusions (catalog/seen/name):', len(todo))
meta = {}
def batch(keys):
    q = 'query{' + ''.join(f'r{i}:repository(owner:{json.dumps(k.split("/")[0])},name:{json.dumps(k.split("/")[1])}){{nameWithOwner url description stargazerCount isArchived isFork isEmpty licenseInfo{{spdxId name}} primaryLanguage{{name}} repositoryTopics(first:12){{nodes{{topic{{name}}}}}} defaultBranchRef{{target{{... on Commit{{committedDate}}}}}}}}' for i, k in enumerate(keys)) + '}'
    d = gql(q) or {}
    for i, k in enumerate(keys):
        r = d.get(f'r{i}')
        if r: meta[k] = r
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(4) as ex:
    list(ex.map(lambda i: batch(todo[i:i+40]), range(0, len(todo), 40)))
log('graphql done', len(meta))
def days_since(s):
    try: return (NOW - dt.datetime.fromisoformat(s.replace('Z', '+00:00'))).days
    except Exception: return 9999
pre = []
for k in todo:
    r = meta.get(k)
    if not r: seen_items[k] = {'status': 'rejected', 'reason': 'repo not found', 'date': TODAY}; continue
    kk = r['nameWithOwner'].lower()
    if kk != k and (kk in cat_keys or kk in seen_items): continue
    stars = r['stargazerCount']; last = ((r.get('defaultBranchRef') or {}).get('target') or {}).get('committedDate')
    topics = [n['topic']['name'] for n in r['repositoryTopics']['nodes']]
    age_new = 'gh-search' in cands[k]['sources']  # fallback
    reason = None
    if r['isArchived']: reason = 'archived'
    elif r['isFork']: reason = 'fork'
    elif r['isEmpty'] or not last: reason = 'empty'
    elif BAD_NAME.search(r['nameWithOwner']) or 'awesome-list' in topics or BAD_DESC.search(r.get('description') or ''): reason = 'not a tool (list/tutorial/course)'
    elif stars < MIN_STARS_NEW: reason = f'below star floor ({stars})'
    elif stars < MIN_STARS and 'hn' not in cands[k]['sources'] and 'mcp-registry' not in cands[k]['sources']: reason = f'below star floor ({stars})'
    elif days_since(last) > STALE_DAYS: reason = f'stale (last commit {last[:10]})'
    if reason:
        rec = {'status': 'rejected', 'reason': reason, 'stars': stars, 'date': TODAY}
        if reason.startswith(('below star floor', 'stale')):  # re-check after 7-20 days (staggered) so a repo that crosses the floor or revives is picked up
            rec['recheck'] = (NOW + dt.timedelta(days=7 + sum(map(ord, k)) % 14)).strftime('%Y-%m-%d')
        seen_items[k] = rec
        continue
    pre.append(k)
log('pass cheap filters', len(pre))
pre.sort(key=lambda k: -meta[k]['stargazerCount']); pre = pre[:MAX_EVAL]
MANI = ('package.json', 'pnpm-lock.yaml', 'package-lock.json', 'yarn.lock', 'bun.lock', 'requirements.txt', 'pyproject.toml', 'uv.lock', 'poetry.lock', 'go.mod', 'Cargo.lock', 'Cargo.toml')
def manifests(k):
    t = gh(f'repos/{k}/git/trees/HEAD', {'recursive': '1'})
    return sorted({e['path'] for e in (t or {}).get('tree', []) if e['path'].count('/') <= 3 and e['path'].split('/')[-1] in MANI and 'node_modules' not in e['path']})[:25]

def pkg_of(k):
    r = reg_pk.get(k)
    if r: return r
    pj = http(f'https://raw.githubusercontent.com/{k}/HEAD/package.json')
    if pj:
        try:
            j = json.loads(pj); n = j.get('name')
            if n and not j.get('private'): return ('npm', n)
        except Exception: pass
    pp = http(f'https://raw.githubusercontent.com/{k}/HEAD/pyproject.toml')
    if pp:
        m = re.search(r'(?ms)^\[project\].*?^name\s*=\s*["\']([^"\']+)', pp) or re.search(r'(?m)^name\s*=\s*["\']([^"\']+)', pp)
        if m: return ('pypi', m.group(1))
    return None
def latest(eco, name):
    if eco == 'npm':
        t = http('https://registry.npmjs.org/' + urllib.parse.quote(name, safe='@') + '/latest')
        if t:
            try: return json.loads(t).get('version')
            except Exception: return None
    else:
        t = http(f'https://pypi.org/pypi/{urllib.parse.quote(name)}/json')
        if t:
            try: return json.loads(t)['info']['version']
            except Exception: return None
def osv(eco, name, ver):
    body = {'package': {'name': name, 'ecosystem': 'npm' if eco == 'npm' else 'PyPI'}}
    if ver: body['version'] = ver
    t = http('https://api.osv.dev/v1/query', data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})
    if not t: return None
    return [v['id'] for v in json.loads(t).get('vulns', [])]
def ghsa(k):
    d = gh(f'repos/{k}/security-advisories', {'per_page': 100, 'state': 'published'})
    if d is None: return None
    unp = [a['ghsa_id'] for a in d if not a.get('withdrawn_at') and a.get('severity') in ('high', 'critical') and not any(v.get('patched_versions') for v in (a.get('vulnerabilities') or []))]
    return {'total': len(d), 'unpatched_high_critical': unp}
CATS = [('Git & PR review', r'\bgit\b|github|gitlab|pull request|code review|pr review|\bcommit'), ('Browser & computer use', r'browser|computer[- ]use|playwright|puppeteer|web agent|gui agent'), ('Memory', r'\bmemory\b'), ('Evals & observability', r'\beval|observab|tracing|telemetry|monitor'), ('Coding agent', r'coding|code agent|claude code|codex|\bide\b|terminal agent|developer'), ('MCP server', r'\bmcp\b|model context protocol'), ('Framework', r'framework|orchestrat|multi-agent|\bsdk\b|workflow')]
def cat(r, topics):
    s = ((r.get('description') or '') + ' ' + ' '.join(topics) + ' ' + r['nameWithOwner']).lower()
    for n, p in CATS:
        if re.search(p, s): return n
    return 'Other agent tool'
def proc(k):
    r = meta[k]; topics = [n['topic']['name'] for n in r['repositoryTopics']['nodes']]
    last = r['defaultBranchRef']['target']['committedDate'][:10]
    lic = (r.get('licenseInfo') or {}).get('spdxId')
    item = {'repo': r['nameWithOwner'], 'url': r['url'], 'description': (r.get('description') or '')[:200], 'category': cat(r, topics), 'stars': r['stargazerCount'], 'lastCommit': last, 'license': lic if lic and lic != 'NOASSERTION' else None, 'language': (r.get('primaryLanguage') or {}).get('name'), 'sources': sorted(cands[k]['sources']), 'hn_points': cands[k]['hints'].get('hn_points')}
    notes = []; warn = []
    if not item['license']: notes.append('no OSI license detected')
    g = ghsa(k); item['ghsa'] = g
    if g is None: warn.append('GHSA endpoint unavailable (no published advisories visible)')
    elif g['unpatched_high_critical']: notes.append('unpatched high/critical GHSA ' + ','.join(g['unpatched_high_critical']))
    p = pkg_of(k); item['package'] = f'{p[0]}:{p[1]}' if p else None
    if p:
        v = latest(*p); ov = osv(p[0], p[1], v) if v else None
        item['osv'] = {'version': v, 'open': ov}
        if ov: notes.append(f'OSV advisories on latest {v}: ' + ','.join(ov[:5]))
    else: item['osv'] = None; warn.append('no npm/PyPI package found: OSV not checked')
    mf = manifests(k); item['manifests'] = mf
    item['status'] = 'verified' if not notes else 'rejected'
    gs = 'GHSA: ' + ('endpoint unavailable' if g is None else f"{g['total']} published, {len(g['unpatched_high_critical'])} unpatched high/critical")
    os_ = f"OSV {item['package']}@{item['osv']['version']}: " + ('no open advisories' if not item['osv']['open'] else ','.join(item['osv']['open'][:3])) if item.get('osv') else 'OSV: no npm/PyPI package found, not checked'
    item['safety'] = f"{gs}; {os_}; manifests: {', '.join(mf[:4]) if mf else 'none found'}"
    item['notes'] = notes; item['warnings'] = warn
    return k, item
results = []
with ThreadPoolExecutor(8) as ex:
    for k, item in ex.map(proc, pre):
        results.append(item)
        seen_items[k] = {'status': item['status'], 'reason': '; '.join(item['notes']) or None, 'stars': item['stars'], 'date': TODAY}
log('verified-stage done', len(results))
results.sort(key=lambda x: -x['stars'])
ver = [x for x in results if x['status'] == 'verified']
os.makedirs(ROOT, exist_ok=True)
cand_out = [{'name': x['repo'].split('/')[1], 'repo': x['repo'], 'category': x['category'], 'stars': x['stars'], 'lastCommit': x['lastCommit'], 'license': x['license'], 'description': x['description'], 'safety': x['safety']} for x in ver[:25]]
out = {'date': TODAY, 'generatedAt': NOW.strftime('%Y-%m-%dT%H:%M:%SZ'), 'status': 'partial' if PARTIAL else 'ok', 'newCandidates': cand_out, 'checked': {'candidatesGathered': len(cands), 'afterExclusions': len(todo), 'evaluated': len(results), 'newVerified': len(ver), 'newRejected': len(results) - len(ver), 'listedInNewCandidates': len(cand_out), 'seconds': int(time.time() - START)}}
json.dump(out, open(f'{ROOT}/latest.json', 'w'), indent=1)
json.dump({'updated': TODAY, 'items': dict(sorted(seen_items.items()))}, open(f'{ROOT}/seen.json', 'w'), indent=0)
log('DONE', out['checked'])
