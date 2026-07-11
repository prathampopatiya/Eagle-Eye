#!/usr/bin/env python3
"""
Eagle Eye — Real-Time Recon Dashboard  (ui/server.py)
Serves a live web dashboard with SSE for real-time stat updates.
Usage: python3 ui/server.py [--workflow ~/Recon/workflows/Target] [--port 7777]
"""

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

# ui/ is the base dir — gen_report is alongside this file
UI_DIR = Path(__file__).parent
sys.path.insert(0, str(UI_DIR))

ANSI_RE = re.compile(r'\x1b\[[0-9;]*[a-zA-Z]')
strip_ansi = lambda s: ANSI_RE.sub('', s)

def read_lines(path):
    try:
        p = Path(path)
        if not p.is_file() or p.stat().st_size == 0:
            return []
        return [strip_ansi(l.strip()) for l in p.read_text(errors='ignore').splitlines() if l.strip()]
    except Exception:
        return []

def count_file(path):
    return len(read_lines(path))

def collect_stats(workflow_dir):
    d = Path(workflow_dir)
    if not d.is_dir():
        return {}
    sub   = d / 'subdomains'
    urls  = d / 'urls'
    js    = d / 'js'
    intel = d / 'intel'
    api   = d / 'api'
    scan  = d / 'automation_scanners'
    cors  = d / 'cors'
    vuln  = d / 'vulnerabilities'

    def nuclei_sev(sev):
        lines = read_lines(scan / 'nuclei-results.txt')
        return sum(1 for l in lines if f'[{sev}]' in l.lower())

    def osint_emails():
        return count_file(intel / 'osint' / 'emails-found.txt')

    def spoof_risk():
        txt = '\n'.join(read_lines(intel / 'osint' / 'spf-dmarc.txt'))
        return 1 if ('NO SPF' in txt or 'NO DMARC' in txt or 'p=none' in txt) else 0

    def sqli_hits():
        d2 = vuln / 'sqli'
        if not d2.is_dir(): return 0
        return sum(1 for f in d2.rglob('*.txt') if 'injectable' in f.read_text(errors='ignore').lower())

    def ssti_hits():
        return count_file(vuln / 'ssti' / 'ssti-hits.txt')

    def cache_poison():
        return count_file(vuln / 'cache-poison' / 'poisoned.txt')

    screenshots = 0
    ss_dir = d / 'screenshots'
    if ss_dir.is_dir():
        screenshots = len(list(ss_dir.rglob('*.png'))) + len(list(ss_dir.rglob('*.jpg')))

    return {
        'subdomains':    count_file(sub / 'final-subdomains.txt'),
        'live_hosts':    count_file(sub / 'live-hosts.txt'),
        'ips':           count_file((d / 'ips') / 'final-ips.txt'),
        'urls':          count_file(urls / 'final-urls.txt'),
        'js_files':      count_file(js / 'final-js.txt'),
        'params':        count_file(urls / 'final-params.txt'),
        'open_ports':    count_file(intel / 'all-open-ports.txt'),
        'api_endpoints': count_file(api / 'all-endpoints.txt'),
        'nuclei_total':  count_file(scan / 'nuclei-results.txt'),
        'nuclei_critical': nuclei_sev('critical'),
        'nuclei_high':     nuclei_sev('high'),
        'nuclei_medium':   nuclei_sev('medium'),
        'nuclei_low':      nuclei_sev('low'),
        'takeover':      count_file(sub / 'final-takeover.txt'),
        'cors_flagged':  len([l for l in read_lines(cors / 'final-cors.txt')
                              if re.search(r'wildcard|origin.*null|http://', l, re.I)]),
        'js_secrets':    count_file(js / 'analysis' / 'js-secrets-found.txt'),
        'screenshots':   screenshots,
        'shodan_cves':   count_file(intel / 'shodan' / 'cves.txt'),
        'emails':        osint_emails(),
        'spoof_risk':    spoof_risk(),
        'sqli_hits':     sqli_hits(),
        'ssti_hits':     ssti_hits(),
        'cache_poison':  cache_poison(),
        'smuggling':     count_file(vuln / 'smuggling' / 'smuggling-candidates.txt'),
        'timestamp':     time.time(),
        'target':        d.name,
    }

def tail_log(workflow_dir, n=80):
    d = Path(workflow_dir)
    lines = []
    try:
        files = sorted(d.rglob('*.txt'),
                       key=lambda p: p.stat().st_mtime if p.is_file() else 0,
                       reverse=True)[:10]
        for f in files:
            raw = read_lines(f)[-20:]
            lines += [f'[{f.relative_to(d)}] {l}' for l in raw]
    except Exception:
        pass
    return lines[-n:]

def list_workflows(recon_dir):
    rd = Path(recon_dir) / 'workflows'
    if not rd.is_dir():
        return []
    return sorted([str(p) for p in rd.iterdir() if p.is_dir()])

# ── Embedded HTML Dashboard ───────────────────────────────────
HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Eagle Eye — Live Dashboard</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0a0c10;--panel:#111318;--border:#1e2230;--accent:#00d4ff;
  --accent2:#7c3aed;--green:#22c55e;--red:#ef4444;--yellow:#f59e0b;
  --text:#e2e8f0;--dim:#64748b;--mono:'JetBrains Mono',monospace;
}
body{background:var(--bg);color:var(--text);font-family:'Inter',sans-serif;min-height:100vh}
header{
  background:linear-gradient(135deg,#0d1117 0%,#111827 100%);
  border-bottom:1px solid var(--border);
  padding:16px 28px;display:flex;align-items:center;gap:16px;
  box-shadow:0 4px 24px rgba(0,212,255,.08);
}
.logo{font-size:22px;font-weight:700;
  background:linear-gradient(135deg,var(--accent),var(--accent2));
  -webkit-background-clip:text;-webkit-text-fill-color:transparent}
.logo span{font-size:12px;font-weight:400;color:var(--dim);-webkit-text-fill-color:var(--dim);margin-left:8px}
.hdr-right{margin-left:auto;display:flex;align-items:center;gap:12px}
#live-dot{width:8px;height:8px;border-radius:50%;background:var(--green);
  box-shadow:0 0 8px var(--green);animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
select{background:var(--panel);border:1px solid var(--border);color:var(--text);
  padding:6px 12px;border-radius:8px;font-size:13px;outline:none;cursor:pointer}
select:focus{border-color:var(--accent)}
.layout{display:grid;grid-template-columns:1fr 340px;gap:0;height:calc(100vh - 61px)}
.main{overflow-y:auto;padding:24px}
.sidebar{border-left:1px solid var(--border);overflow-y:auto;display:flex;flex-direction:column}
h2{font-size:13px;font-weight:600;color:var(--dim);text-transform:uppercase;
   letter-spacing:.08em;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(155px,1fr));gap:12px;margin-bottom:24px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;
  padding:16px;cursor:default;transition:border-color .2s,transform .15s;position:relative;overflow:hidden}
.card::before{content:'';position:absolute;inset:0;
  background:linear-gradient(135deg,rgba(0,212,255,.04),transparent);pointer-events:none}
.card:hover{border-color:var(--accent);transform:translateY(-1px)}
.card-num{font-size:30px;font-weight:700;font-family:var(--mono);
  background:linear-gradient(135deg,var(--accent),var(--accent2));
  -webkit-background-clip:text;-webkit-text-fill-color:transparent}
.card-num.danger{background:linear-gradient(135deg,var(--red),#f97316);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent}
.card-num.warn{background:linear-gradient(135deg,var(--yellow),#f97316);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent}
.card-num.ok{background:linear-gradient(135deg,var(--green),#06b6d4);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent}
.card-label{font-size:11px;color:var(--dim);margin-top:4px;font-weight:500;text-transform:uppercase;letter-spacing:.05em}
.sev-bar-wrap{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:20px;margin-bottom:24px}
.sev-row{display:flex;align-items:center;gap:12px;margin-bottom:10px}
.sev-row:last-child{margin-bottom:0}
.sev-label{width:64px;font-size:12px;font-weight:500;color:var(--dim)}
.sev-track{flex:1;height:8px;background:#1e2230;border-radius:4px;overflow:hidden}
.sev-fill{height:100%;border-radius:4px;transition:width .6s ease}
.sev-fill.critical{background:linear-gradient(90deg,#ef4444,#dc2626)}
.sev-fill.high{background:linear-gradient(90deg,#f97316,#ea580c)}
.sev-fill.medium{background:linear-gradient(90deg,#f59e0b,#d97706)}
.sev-fill.low{background:linear-gradient(90deg,#22c55e,#16a34a)}
.sev-num{width:36px;text-align:right;font-family:var(--mono);font-size:13px;color:var(--text)}
.log-wrap{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:20px;flex:1}
.log-box{font-family:var(--mono);font-size:11px;color:#94a3b8;
  height:300px;overflow-y:auto;white-space:pre-wrap;word-break:break-all;line-height:1.6}
.log-box::-webkit-scrollbar{width:4px}
.log-box::-webkit-scrollbar-thumb{background:var(--border);border-radius:2px}
.log-line{padding:1px 0;border-bottom:1px solid rgba(255,255,255,.03)}
.log-line .path{color:var(--accent);opacity:.7}
#status-bar{padding:10px 28px;border-top:1px solid var(--border);
  font-size:11px;color:var(--dim);display:flex;gap:16px}
#last-update{margin-left:auto}
.sidebar-inner{padding:20px}
</style>
</head>
<body>
<header>
  <div class="logo">🦅 Eagle Eye <span>Recon Dashboard v3</span></div>
  <div class="hdr-right">
    <select id="target-sel" onchange="setTarget(this.value)">
      <option value="">— Select target —</option>
    </select>
    <div id="live-dot" title="Live updates active"></div>
  </div>
</header>
<div class="layout">
  <div class="main">
    <h2>Recon Overview</h2>
    <div class="grid" id="stat-grid">
      <div class="card"><div class="card-num ok"     id="s-subdomains">—</div><div class="card-label">Subdomains</div></div>
      <div class="card"><div class="card-num ok"     id="s-live">—</div><div class="card-label">Live Hosts</div></div>
      <div class="card"><div class="card-num"        id="s-ips">—</div><div class="card-label">IP Addresses</div></div>
      <div class="card"><div class="card-num"        id="s-ports">—</div><div class="card-label">Open Ports</div></div>
      <div class="card"><div class="card-num"        id="s-urls">—</div><div class="card-label">URLs</div></div>
      <div class="card"><div class="card-num"        id="s-js">—</div><div class="card-label">JS Files</div></div>
      <div class="card"><div class="card-num"        id="s-params">—</div><div class="card-label">Parameters</div></div>
      <div class="card"><div class="card-num"        id="s-api">—</div><div class="card-label">API Endpoints</div></div>
      <div class="card"><div class="card-num danger" id="s-nuclei">—</div><div class="card-label">Nuclei Hits</div></div>
      <div class="card"><div class="card-num danger" id="s-takeover">—</div><div class="card-label">Takeover Risk</div></div>
      <div class="card"><div class="card-num warn"   id="s-cors">—</div><div class="card-label">CORS Flagged</div></div>
      <div class="card"><div class="card-num warn"   id="s-secrets">—</div><div class="card-label">JS Secrets</div></div>
      <div class="card"><div class="card-num warn"   id="s-emails">—</div><div class="card-label">Emails Found</div></div>
      <div class="card"><div class="card-num danger" id="s-sqli">—</div><div class="card-label">SQLi Hits</div></div>
      <div class="card"><div class="card-num danger" id="s-ssti">—</div><div class="card-label">SSTI Hits</div></div>
      <div class="card"><div class="card-num warn"   id="s-cache">—</div><div class="card-label">Cache Poison</div></div>
      <div class="card"><div class="card-num warn"   id="s-smug">—</div><div class="card-label">Smuggling</div></div>
      <div class="card"><div class="card-num danger" id="s-spoof">—</div><div class="card-label">Spoof Risk</div></div>
      <div class="card"><div class="card-num"        id="s-screenshots">—</div><div class="card-label">Screenshots</div></div>
      <div class="card"><div class="card-num danger" id="s-cves">—</div><div class="card-label">Known CVEs</div></div>
    </div>
    <h2>Nuclei Severity</h2>
    <div class="sev-bar-wrap">
      <div class="sev-row"><span class="sev-label">Critical</span><div class="sev-track"><div class="sev-fill critical" id="bar-critical" style="width:0%"></div></div><span class="sev-num" id="num-critical">0</span></div>
      <div class="sev-row"><span class="sev-label">High</span><div class="sev-track"><div class="sev-fill high" id="bar-high" style="width:0%"></div></div><span class="sev-num" id="num-high">0</span></div>
      <div class="sev-row"><span class="sev-label">Medium</span><div class="sev-track"><div class="sev-fill medium" id="bar-medium" style="width:0%"></div></div><span class="sev-num" id="num-medium">0</span></div>
      <div class="sev-row"><span class="sev-label">Low</span><div class="sev-track"><div class="sev-fill low" id="bar-low" style="width:0%"></div></div><span class="sev-num" id="num-low">0</span></div>
    </div>
  </div>
  <div class="sidebar">
    <div class="sidebar-inner" style="flex:1">
      <h2>Live Activity Log</h2>
      <div class="log-wrap">
        <div class="log-box" id="log-box">Waiting for target selection…</div>
      </div>
    </div>
  </div>
</div>
<div id="status-bar">
  <span id="status-msg">No target selected</span>
  <span id="last-update">—</span>
</div>
<script>
let es = null;
async function loadTargets() {
  const r = await fetch('/api/targets');
  const data = await r.json();
  const sel = document.getElementById('target-sel');
  data.targets.forEach(t => {
    const o = document.createElement('option');
    o.value = t.path; o.textContent = t.name;
    sel.appendChild(o);
  });
}
function setTarget(path) {
  if (!path) return;
  if (es) es.close();
  document.getElementById('status-msg').textContent = 'Connecting…';
  es = new EventSource(`/api/stream?workflow=${encodeURIComponent(path)}`);
  es.onmessage = e => {
    const d = JSON.parse(e.data);
    if (d.type === 'stats') updateStats(d.stats);
    if (d.type === 'log')   updateLog(d.lines);
  };
  const dot = document.getElementById('live-dot');
  es.onerror = () => { dot.style.background='#ef4444'; dot.style.boxShadow='0 0 8px #ef4444'; };
  es.onopen  = () => { dot.style.background='#22c55e'; dot.style.boxShadow='0 0 8px #22c55e'; };
}
function updateStats(s) {
  const set = (id, val) => { const el = document.getElementById(id); if(el) el.textContent = val; };
  set('s-subdomains', s.subdomains ?? 0);
  set('s-live',       s.live_hosts ?? 0);
  set('s-ips',        s.ips ?? 0);
  set('s-ports',      s.open_ports ?? 0);
  set('s-urls',       s.urls ?? 0);
  set('s-js',         s.js_files ?? 0);
  set('s-params',     s.params ?? 0);
  set('s-api',        s.api_endpoints ?? 0);
  set('s-nuclei',     s.nuclei_total ?? 0);
  set('s-takeover',   s.takeover ?? 0);
  set('s-cors',       s.cors_flagged ?? 0);
  set('s-secrets',    s.js_secrets ?? 0);
  set('s-emails',     s.emails ?? 0);
  set('s-sqli',       s.sqli_hits ?? 0);
  set('s-ssti',       s.ssti_hits ?? 0);
  set('s-cache',      s.cache_poison ?? 0);
  set('s-smug',       s.smuggling ?? 0);
  set('s-spoof',      s.spoof_risk ?? 0);
  set('s-screenshots',s.screenshots ?? 0);
  set('s-cves',       s.shodan_cves ?? 0);
  const sevs = ['critical','high','medium','low'];
  const maxSev = Math.max(1, ...sevs.map(k => s[`nuclei_${k}`] ?? 0));
  sevs.forEach(k => {
    const n = s[`nuclei_${k}`] ?? 0;
    document.getElementById(`bar-${k}`).style.width = ((n/maxSev)*100)+'%';
    document.getElementById(`num-${k}`).textContent = n;
  });
  document.getElementById('last-update').textContent = 'Updated: ' + new Date().toLocaleTimeString();
  document.getElementById('status-msg').textContent = `Target: ${s.target || '—'}`;
}
function updateLog(lines) {
  const box = document.getElementById('log-box');
  box.innerHTML = lines.map(l => {
    const m = l.match(/^\[([^\]]+)\]\s*(.*)/);
    if (m) return `<div class="log-line"><span class="path">[${m[1]}]</span> ${esc(m[2])}</div>`;
    return `<div class="log-line">${esc(l)}</div>`;
  }).join('');
  box.scrollTop = box.scrollHeight;
}
function esc(s){ return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
loadTargets();
</script>
</body>
</html>"""

class Handler(BaseHTTPRequestHandler):
    workflow_dir = None
    recon_base   = str(Path.home() / 'Recon')

    def log_message(self, fmt, *args): pass

    def send_json(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', len(body))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path   = parsed.path
        qs     = parse_qs(parsed.query)

        if path in ('/', '/index.html'):
            body = HTML.encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', len(body))
            self.end_headers()
            self.wfile.write(body)

        elif path == '/api/targets':
            workflows = list_workflows(self.recon_base)
            targets = [{'path': w, 'name': Path(w).name} for w in workflows]
            if Handler.workflow_dir and Handler.workflow_dir not in workflows:
                targets.insert(0, {'path': Handler.workflow_dir,
                                   'name': Path(Handler.workflow_dir).name + ' (cli)'})
            self.send_json({'targets': targets})

        elif path == '/api/stats':
            wf = qs.get('workflow', [Handler.workflow_dir or ''])[0]
            if not wf or not Path(wf).is_dir():
                self.send_json({'error': 'invalid workflow'}, 400); return
            self.send_json(collect_stats(wf))

        elif path == '/api/log':
            wf = qs.get('workflow', [Handler.workflow_dir or ''])[0]
            if not wf or not Path(wf).is_dir():
                self.send_json({'error': 'invalid workflow'}, 400); return
            self.send_json({'lines': tail_log(wf)})

        elif path == '/api/stream':
            wf = qs.get('workflow', [Handler.workflow_dir or ''])[0]
            if not wf or not Path(wf).is_dir():
                self.send_response(400); self.end_headers(); return
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            try:
                while True:
                    self._sse({'type': 'stats', 'stats': collect_stats(wf)})
                    self._sse({'type': 'log',   'lines': tail_log(wf, 60)})
                    time.sleep(5)
            except (BrokenPipeError, ConnectionResetError):
                pass
        else:
            self.send_response(404); self.end_headers()

    def _sse(self, data):
        msg = f'data: {json.dumps(data)}\n\n'.encode()
        self.wfile.write(msg)
        self.wfile.flush()


def run(host='0.0.0.0', port=7777, workflow=None, recon_base=None):
    if workflow:
        Handler.workflow_dir = str(Path(workflow).expanduser().resolve())
    if recon_base:
        Handler.recon_base = str(Path(recon_base).expanduser().resolve())
    server = HTTPServer((host, port), Handler)
    print(f'\n  🦅 Eagle Eye Dashboard  (ui/server.py)')
    print(f'  ─────────────────────────────────────────')
    print(f'  URL     : http://localhost:{port}')
    print(f'  Recon   : {Handler.recon_base}')
    if workflow:
        print(f'  Target  : {Handler.workflow_dir}')
    print(f'  ─────────────────────────────────────────')
    print(f'  Press Ctrl+C to stop\n')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\n[*] Dashboard stopped.')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description='Eagle Eye Live Dashboard')
    ap.add_argument('--workflow', '-w', default='', help='Path to workflow dir to preload')
    ap.add_argument('--port',    '-p', type=int, default=7777)
    ap.add_argument('--host',         default='0.0.0.0')
    ap.add_argument('--recon-base',   default=str(Path.home() / 'Recon'))
    args = ap.parse_args()
    run(host=args.host, port=args.port,
        workflow=args.workflow or None,
        recon_base=args.recon_base)
