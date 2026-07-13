#!/usr/bin/env python3
"""
Eagle Eye — Professional Recon Dashboard
Usage: python3 ui/server.py [--port 7777] [--workflow ~/Recon/workflows/Target]
"""
import argparse, json, os, re, time, subprocess, threading, uuid
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from urllib.parse import urlparse, parse_qs

# ── Task Queue System ─────────────────────────────────────────────────────────
SCAN_QUEUE = []
ACTIVE_SCANS = {}

def scan_worker():
    while True:
        if SCAN_QUEUE:
            scan = SCAN_QUEUE.pop(0)
            sid = scan['id']
            ACTIVE_SCANS[sid]['status'] = 'running'
            
            # Execute recon.sh
            cmd = ['bash', str(Path.cwd().parent / 'recon.sh'), '-d', scan['target']]
            if scan.get('company'): cmd.extend(['-c', scan['company']])
            if scan.get('flags'): cmd.extend(scan['flags'].split())
            
            try:
                p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                ACTIVE_SCANS[sid]['pid'] = p.pid
                p.wait()
                ACTIVE_SCANS[sid]['status'] = 'completed' if p.returncode == 0 else 'failed'
            except Exception as e:
                ACTIVE_SCANS[sid]['status'] = f'error: {e}'
        time.sleep(1)

threading.Thread(target=scan_worker, daemon=True).start()
# ──────────────────────────────────────────────────────────────────────────────

UI_DIR   = Path(__file__).parent
ROOT_DIR = UI_DIR.parent

ANSI = re.compile(r'\x1b\[[0-9;]*[a-zA-Z]')
strip = lambda s: ANSI.sub('', s).strip()

# ── Data helpers ──────────────────────────────────────────────────────────────
def lines(path):
    try:
        p = Path(path)
        if not p.is_file(): return []
        return [strip(l) for l in p.read_text(errors='ignore').splitlines() if strip(l)]
    except: return []

def count(path): return len(lines(path))

def parse_httpx_json(path):
    """Parse httpx -json output into list of dicts."""
    results = []
    for raw in lines(path):
        try:
            d = json.loads(raw)
            results.append({
                'host':    d.get('host', d.get('input', '')),
                'url':     d.get('url', ''),
                'status':  d.get('status-code', 0),
                'title':   d.get('title', ''),
                'ip':      d.get('host', ''),
                'server':  d.get('webserver', ''),
                'tech':    ', '.join(d.get('tech', [])),
                'length':  d.get('content-length', 0),
                'cdn':     d.get('cdn', False),
            })
        except: pass
    return results

def parse_nuclei(path):
    results = []
    for raw in lines(path):
        try:
            d = json.loads(raw)
            results.append({
                'template':  d.get('template-id', ''),
                'name':      d.get('info', {}).get('name', ''),
                'severity':  d.get('info', {}).get('severity', 'info').lower(),
                'host':      d.get('host', ''),
                'url':       d.get('matched-at', ''),
                'type':      d.get('type', ''),
                'extracted': ', '.join(d.get('extracted-results', [])),
            })
        except:
            # Fallback: plain text line
            sev = 'info'
            for s in ['critical','high','medium','low','info']:
                if f'[{s}]' in raw.lower(): sev = s; break
            if raw: results.append({'template':'','name':raw[:120],'severity':sev,'host':'','url':raw,'type':'text','extracted':''})
    return results

def parse_ports(path):
    """Parse nmap/naabu output."""
    results = []
    for l in lines(path):
        m = re.match(r'([\d\.]+):(\d+)', l)
        if m: results.append({'host': m.group(1), 'port': int(m.group(2)), 'service': '', 'raw': l})
        elif l: results.append({'host': l, 'port': 0, 'service': '', 'raw': l})
    return results

def parse_cors(path):
    results = []
    for l in lines(path):
        issue = ''
        if re.search(r'wildcard|\*', l, re.I): issue = 'Wildcard Origin'
        elif re.search(r'null', l, re.I): issue = 'Null Origin'
        elif l.startswith('http://'): issue = 'HTTP Origin Reflected'
        else: issue = 'CORS Flagged'
        if l: results.append({'url': l, 'issue': issue})
    return results

def parse_secrets(path):
    """Parse hardcoded-keys.txt with [TYPE] [SOURCE: file:line] match format."""
    results = []
    for l in lines(path):
        # Format: [TYPE] [SOURCE: filepath:linenum] match_content
        m = re.match(r'\[([A-Z0-9_-]+)\]\s*\[SOURCE:\s*([^\]]+)\]\s*(.*)', l)
        if m:
            results.append({
                'type':    m.group(1),
                'source':  m.group(2).strip(),
                'match':   m.group(3).strip(),
                'line':    l,
            })
        else:
            # Legacy fallback
            kind = 'SECRET'
            for k in ['api_key','token','password','secret','aws','private','jwt']:
                if k in l.lower(): kind = k.upper().replace('_',' '); break
            results.append({'type': kind, 'source': '', 'match': l, 'line': l})
    return results

def parse_exposed_files(path):
    """Parse exposed-files.txt: [EXPOSED:200] [SOURCE: host] url"""
    results = []
    for l in lines(path):
        m = re.match(r'\[([A-Z0-9_:-]+)\]\s*\[SOURCE:\s*([^\]]+)\]\s*(.*)', l)
        if m:
            results.append({'type': m.group(1), 'source': m.group(2).strip(), 'url': m.group(3).strip()})
        else:
            results.append({'type': 'EXPOSED', 'source': '', 'url': l})
    return results

def parse_emails(path):
    return [{'email': l, 'domain': l.split('@')[-1] if '@' in l else ''} for l in lines(path)]

def collect_stats(wf):
    d = Path(wf)
    sub  = d/'subdomains'; urls = d/'urls'; js = d/'js'
    scan = d/'automation_scanners'; intel = d/'intel'
    api  = d/'api'; cors = d/'cors'; vuln = urls/'vulnerable'

    def nsev(s): return sum(1 for l in lines(scan/'nuclei-results.txt') if f'[{s}]' in l.lower())
    ss = d/'screenshots'
    shots = len(list(ss.rglob('*.png')))+len(list(ss.rglob('*.jpg'))) if ss.is_dir() else 0

    return {
        'subdomains': count(sub/'final-subdomains.txt'),
        'live_hosts': count(sub/'live-hosts.txt'),
        'ips':        count((d/'ips')/'final-ips.txt'),
        'urls':       count(urls/'final-urls.txt'),
        'js_files':   count(js/'final-js.txt'),
        'params':     count(urls/'final-params.txt'),
        'open_ports': count(intel/'all-open-ports.txt'),
        'api_eps':    count(api/'all-endpoints.txt'),
        'nuclei':     count(scan/'nuclei-results.txt'),
        'n_critical': nsev('critical'), 'n_high': nsev('high'),
        'n_medium':   nsev('medium'),   'n_low':  nsev('low'),
        'takeover':   count(sub/'final-takeover.txt'),
        'cors':       count(cors/'final-cors.txt'),
        'secrets':    count(js/'analysis'/'js-secrets-found.txt') +
                      count(d/'secrets'/'hardcoded-keys.txt') +
                      count(d/'secrets'/'exposed-files.txt'),
        'screenshots':shots,
        'cves':       count(intel/'shodan'/'cves.txt'),
        'emails':     count(intel/'osint'/'emails-found.txt'),
        'sqli':       count((d/'urls'/'vulnerable'/'sqli')/'ssti-hits.txt'),
        'target':     d.name, 'ts': time.time(),
    }

def tail_activity(wf, n=60):
    d = Path(wf); lines_out = []
    try:
        files = sorted(d.rglob('*.txt'), key=lambda p: p.stat().st_mtime if p.is_file() else 0, reverse=True)[:8]
        for f in files:
            for l in lines(f)[-15:]:
                lines_out.append(f'[{f.relative_to(d)}] {l}')
    except: pass
    return lines_out[-n:]

def list_workflows(base):
    rd = Path(base)/'workflows'
    if not rd.is_dir(): return []
    return sorted([str(p) for p in rd.iterdir() if p.is_dir()])

# ── API dispatch ──────────────────────────────────────────────────────────────
def parse_live_hosts_txt(path):
    """
    Parse live-hosts.txt which httpx writes as:
      https://host [STATUS] [Page Title]
    Returns a dict keyed by bare hostname → {status, title, url}.
    """
    result = {}
    for raw in lines(path):
        # Extract URL (first token)
        parts = raw.split()
        if not parts:
            continue
        url = parts[0]
        # Extract first [NNN] status code
        status = None
        m = re.search(r'\[(\d{3})\]', raw)
        if m:
            status = int(m.group(1))
        # Extract page title — last bracketed group that isn't a 3-digit code
        title = ''
        brackets = re.findall(r'\[([^\]]+)\]', raw)
        for b in brackets:
            if not re.match(r'^\d{3}$', b):
                title = b
                break
        # Derive bare hostname from URL
        host_m = re.search(r'https?://([^/\s]+)', url)
        host = host_m.group(1) if host_m else url
        result[host] = {'status': status, 'title': title, 'url': url}
    return result

def api_subdomains(wf):
    d = Path(wf)
    # Try rich httpx JSON first (httpx -json output)
    rich = parse_httpx_json(d/'subdomains'/'httpx-output.json')
    if not rich:
        rich = parse_httpx_json(d/'subdomains'/'live-httpx.json')
    if rich:
        return {'data': rich, 'source': 'httpx'}

    # Parse live-hosts.txt: now has 'url [STATUS] [title]' format
    live_map = parse_live_hosts_txt(d/'subdomains'/'live-hosts.txt')

    all_subs = lines(d/'subdomains'/'final-subdomains.txt')
    data = []
    for h in all_subs:
        info = live_map.get(h, {})
        status = info.get('status')   # int or None
        data.append({
            'host':   h,
            'url':    info.get('url', f'https://{h}'),
            'status': status,          # None → shown as DEAD in UI
            'title':  info.get('title', ''),
            'ip':     '',
            'server': '',
            'tech':   '',
            'length': 0,
            'cdn':    False,
        })
    # Also include any live hosts not in final-subdomains.txt
    for host, info in live_map.items():
        if not any(r['host'] == host for r in data):
            data.append({
                'host':   host,
                'url':    info.get('url', f'https://{host}'),
                'status': info.get('status'),
                'title':  info.get('title', ''),
                'ip': '', 'server': '', 'tech': '', 'length': 0, 'cdn': False,
            })
    return {'data': data, 'source': 'plain'}

def api_urls(wf):
    d = Path(wf)
    all_urls = lines(d/'urls'/'final-urls.txt')
    params   = set(lines(d/'urls'/'final-params.txt'))
    js_urls  = set(lines(d/'js'/'final-js.txt'))
    data = []
    for u in all_urls:
        kind = 'js' if u in js_urls else ('param' if u in params else 'page')
        ext = Path(urlparse(u).path).suffix.lower()
        data.append({'url': u, 'type': kind, 'ext': ext,
                     'has_params': '?' in u, 'length': 0})
    return {'data': data}

def api_vulnerabilities(wf):
    d = Path(wf)
    nuclei = parse_nuclei(d/'automation_scanners'/'nuclei-results.txt')
    cors   = parse_cors(d/'cors'/'final-cors.txt')
    cors_r = [{'template':'cors','name':r['issue'],'severity':'medium','host':'','url':r['url'],'type':'cors','extracted':''} for r in cors]
    takeover = [{'template':'subdomain-takeover','name':'Subdomain Takeover','severity':'high','host':l,'url':l,'type':'takeover','extracted':''} for l in lines(d/'subdomains'/'final-takeover.txt')]
    xss = [{'template':'xss','name':'XSS','severity':'medium','host':'','url':l,'type':'xss','extracted':''} for l in lines(d/'urls'/'vulnerable'/'xss'/'xss-urls.txt') if l]
    sqli = [{'template':'sqli','name':'SQL Injection','severity':'high','host':'','url':l,'type':'sqli','extracted':''} for l in lines(d/'urls'/'vulnerable'/'sqli'/'ssti-hits.txt') if l]
    all_vulns = nuclei + cors_r + takeover + xss + sqli
    order = {'critical':0,'high':1,'medium':2,'low':3,'info':4}
    all_vulns.sort(key=lambda x: order.get(x['severity'], 5))
    return {'data': all_vulns}

def api_js(wf):
    d = Path(wf)
    secrets   = parse_secrets(d/'js'/'analysis'/'js-secrets-found.txt')
    endpoints = lines(d/'js'/'analysis'/'js-endpoints.txt') or lines(d/'api'/'all-endpoints.txt')
    js_files  = lines(d/'js'/'final-js.txt')
    return {'secrets': secrets, 'endpoints': endpoints, 'files': js_files}

def api_secrets(wf):
    """Rich secrets endpoint reading all files from the secrets/ module."""
    d = Path(wf) / 'secrets'
    keys      = parse_secrets(d/'hardcoded-keys.txt')        if (d/'hardcoded-keys.txt').is_file()  else []
    exposed   = parse_exposed_files(d/'exposed-files.txt')   if (d/'exposed-files.txt').is_file()   else []
    oauth     = [{'type':'OAUTH','source':'','match':l,'line':l} for l in lines(d/'oauth-leaks.txt')]
    internal  = [{'type':'INTERNAL-IP','source':'','match':l,'line':l} for l in lines(d/'internal-ips.txt')]
    meta      = [{'type':'METADATA-REF','source':'','match':l,'line':l} for l in lines(d/'metadata-references.txt')]
    sourcemaps= [{'type':'SOURCEMAP','source':'','match':l,'line':l} for l in lines(d/'sourcemaps'/'source-paths.txt')] if (d/'sourcemaps'/'source-paths.txt').is_file() else []
    summary   = (d/'SUMMARY.txt').read_text(errors='ignore') if (d/'SUMMARY.txt').is_file() else ''
    return {
        'keys': keys, 'exposed': exposed, 'oauth': oauth,
        'internal': internal, 'meta': meta, 'sourcemaps': sourcemaps,
        'summary': summary,
        'total': len(keys) + len(exposed) + len(oauth) + len(internal) + len(meta)
    }

def api_ports(wf):
    d = Path(wf)
    data = parse_ports(d/'intel'/'all-open-ports.txt')
    # Group by host
    hosts = {}
    for r in data:
        h = r['host']
        if h not in hosts: hosts[h] = []
        if r['port']: hosts[h].append(r['port'])
    grouped = [{'host': h, 'ports': sorted(set(p for p in ports if p))} for h, ports in hosts.items()]
    return {'data': data, 'grouped': grouped}

def api_osint(wf):
    d = Path(wf); osint = d/'intel'/'osint'
    emails = parse_emails(osint/'emails-found.txt')
    spf    = lines(osint/'spf-dmarc.txt')
    dorks_g = lines(osint/'dorks'/'google-dorks.txt')
    dorks_gh= lines(osint/'dorks'/'github-dorks.txt')
    s3     = lines(d/'aws'/'s3scanner-results.txt')
    gcs    = lines(d/'aws'/'gcs-results.txt')
    return {'emails': emails, 'spf_dmarc': spf, 'google_dorks': dorks_g,
            'github_dorks': dorks_gh, 's3': s3, 'gcs': gcs}

def api_screenshots(wf):
    ss = Path(wf)/'screenshots'
    if not ss.is_dir(): return {'files': []}
    files = []
    for ext in ('*.png','*.jpg','*.jpeg','*.webp'):
        for f in ss.rglob(ext):
            files.append({'name': f.name, 'path': str(f.relative_to(Path(wf)))})
    return {'files': sorted(files, key=lambda x: x['name'])}

def api_files(wf):
    d = Path(wf)
    results = []
    allowed_exts = {'.txt', '.json', '.js', '.xml', '.html', '.log', '.cfg', '.ini', '.yaml', '.yml', '.csv'}
    for f in d.rglob('*'):
        if f.is_file() and f.suffix.lower() in allowed_exts:
            try:
                rel = str(f.relative_to(d))
                sz = f.stat().st_size
                results.append({
                    'path': rel,
                    'name': f.name,
                    'size': sz,
                    'ext': f.suffix.lower()
                })
            except Exception:
                pass
    return {'files': sorted(results, key=lambda x: x['path'])}

def api_export(wf):
    return {
        'stats': collect_stats(wf),
        'subdomains': api_subdomains(wf),
        'urls': api_urls(wf),
        'vulnerabilities': api_vulnerabilities(wf),
        'ports': api_ports(wf),
        'osint': api_osint(wf),
    }

# ── HTML SPA ──────────────────────────────────────────────────────────────────
HTML_PATH = UI_DIR / 'index.html'

def get_html():
    if HTML_PATH.exists():
        return HTML_PATH.read_bytes()
    return b'<h1>ui/index.html not found. Run setup.</h1>'

# ── HTTP Handler ──────────────────────────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):
    wf_default = None
    recon_base = str(Path.home()/'Recon')

    def log_message(self, *_): pass

    def send_json(self, obj, code=200):
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length', len(body))
        self.send_header('Access-Control-Allow-Origin','*')
        self.end_headers(); self.wfile.write(body)

    def send_html(self, body, code=200):
        self.send_response(code)
        self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Length', len(body))
        self.end_headers(); self.wfile.write(body)

    def serve_file(self, path, ctype='application/octet-stream'):
        p = Path(path)
        if not p.is_file(): self.send_response(404); self.end_headers(); return
        data = p.read_bytes()
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', len(data))
        self.end_headers(); self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path   = parsed.path
        qs     = parse_qs(parsed.query)
        wf     = qs.get('workflow', [self.wf_default or ''])[0]

        if path in ('/', '/index.html'):
            return self.send_html(get_html())

        # Screenshot serving
        if path.startswith('/screenshots/') and wf:
            img = Path(wf) / path.lstrip('/')
            ct = 'image/png' if str(img).endswith('.png') else 'image/jpeg'
            return self.serve_file(img, ct)

        # API routes
        if path == '/api/targets':
            wfs = list_workflows(self.recon_base)
            targets = [{'path': w, 'name': Path(w).name} for w in wfs]
            if self.wf_default and self.wf_default not in wfs:
                targets.insert(0, {'path': self.wf_default, 'name': Path(self.wf_default).name})
            return self.send_json({'targets': targets})

        if not wf or not Path(wf).is_dir():
            return self.send_json({'error': 'No valid workflow selected'}, 400)

        routes = {
            '/api/stats':          lambda: collect_stats(wf),
            '/api/subdomains':     lambda: api_subdomains(wf),
            '/api/urls':           lambda: api_urls(wf),
            '/api/vulnerabilities':lambda: api_vulnerabilities(wf),
            '/api/js':             lambda: api_js(wf),
            '/api/secrets':        lambda: api_secrets(wf),
            '/api/ports':          lambda: api_ports(wf),
            '/api/osint':          lambda: api_osint(wf),
            '/api/screenshots':    lambda: api_screenshots(wf),
            '/api/activity':       lambda: {'lines': tail_activity(wf)},
            '/api/files':          lambda: api_files(wf),
            '/api/export':         lambda: api_export(wf),
            '/api/command_log':    lambda: {'logs': lines(Path(wf)/'command_log.txt')},
        }

        if path == '/api/file/content':
            file_rel = qs.get('path', [''])[0]
            if not file_rel:
                return self.send_json({'error': 'missing path parameter'}, 400)
            safe_path = (Path(wf) / file_rel).resolve()
            if not str(safe_path).startswith(str(Path(wf).resolve())):
                return self.send_json({'error': 'access denied'}, 403)
            if not safe_path.is_file():
                return self.send_json({'error': 'file not found'}, 404)
            try:
                content = safe_path.read_text(errors='ignore')
                return self.send_json({'path': file_rel, 'content': content})
            except Exception as e:
                return self.send_json({'error': str(e)}, 500)

        if path == '/api/stream':
            self.send_response(200)
            self.send_header('Content-Type','text/event-stream')
            self.send_header('Cache-Control','no-cache')
            self.send_header('Access-Control-Allow-Origin','*')
            self.end_headers()
            try:
                while True:
                    stats = collect_stats(wf)
                    act   = tail_activity(wf, 40)
                    msg = json.dumps({'stats': stats, 'activity': act}, default=str)
                    self.wfile.write(f'data: {msg}\n\n'.encode())
                    self.wfile.flush()
                    time.sleep(6)
            except (BrokenPipeError, ConnectionResetError): pass
            return

        if path in routes:
            return self.send_json(routes[path]())

        if path == '/api/tasks':
            return self.send_json({'tasks': ACTIVE_SCANS})
            
        self.send_response(404); self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        
        if path == '/api/scan':
            content_length = int(self.headers.get('Content-Length', 0))
            if content_length == 0:
                return self.send_json({'error': 'Empty payload'}, 400)
            body = json.loads(self.rfile.read(content_length))
            
            target = body.get('target')
            if not target:
                return self.send_json({'error': 'Missing target'}, 400)
                
            scan_id = str(uuid.uuid4())[:8]
            task = {
                'id': scan_id,
                'target': target,
                'company': body.get('company', ''),
                'flags': body.get('flags', '--full-enum'),
                'status': 'queued',
                'timestamp': time.time()
            }
            SCAN_QUEUE.append(task)
            ACTIVE_SCANS[scan_id] = task
            
            return self.send_json({'status': 'queued', 'scan_id': scan_id})
            
        return self.send_json({'error': 'Method not allowed'}, 405)

class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

def run(host='0.0.0.0', port=7777, workflow=None, recon_base=None):
    if workflow: Handler.wf_default = str(Path(workflow).expanduser().resolve())
    if recon_base: Handler.recon_base = str(Path(recon_base).expanduser().resolve())
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f'\n  🦅  Eagle Eye Dashboard  →  http://localhost:{port}')
    print(f'  Recon dir : {Handler.recon_base}')
    if workflow: print(f'  Target    : {Handler.wf_default}')
    print('  Ctrl+C to stop\n')
    try: srv.serve_forever()
    except KeyboardInterrupt: print('\n[*] Stopped.')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--workflow','-w', default='')
    ap.add_argument('--port','-p', type=int, default=7777)
    ap.add_argument('--host', default='0.0.0.0')
    ap.add_argument('--recon-base', default=str(Path.home()/'Recon'))
    a = ap.parse_args()
    run(a.host, a.port, a.workflow or None, a.recon_base)
