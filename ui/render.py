#!/usr/bin/env python3
"""
render.py — turns collected recon data into one self-contained HTML file.
"Eagle Eye" dashboard design: sidebar nav, custom inline-SVG iconography,
slate/gold palette, mono data type. No third-party dependencies.
"""
import base64
import html as html_lib
import json
import re
from pathlib import Path


def esc(s):
    return html_lib.escape(str(s), quote=True)


def highlight_json_block(text):
    if not text:
        return ""
    escaped = esc(text)
    escaped = re.sub(r'("[^"]+")(\s*:)', r'<span class="json-key">\1</span>\2', escaped)
    escaped = re.sub(r'(:\s*)(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)', r'\1<span class="json-number">\2</span>', escaped)
    escaped = re.sub(r'(:\s*)(true|false|null)', r'\1<span class="json-literal">\2</span>', escaped)
    escaped = re.sub(r'(:\s*)"([^"]*)"', r'\1<span class="json-string">"\2"</span>', escaped)
    escaped = re.sub(r'\b(true|false|null)\b', r'<span class="json-literal">\1</span>', escaped)
    return escaped


def badge(text, cls=""):
    return f'<span class="badge {cls}">{esc(text)}</span>'


def severity_class(sev):
    return {
        "critical": "sev-critical",
        "high": "sev-high",
        "medium": "sev-medium",
        "low": "sev-low",
        "info": "sev-info",
        "unknown": "sev-unknown",
    }.get(sev, "sev-unknown")


def status_class(code):
    if not code:
        return ""
    c = code[0]
    return {"2": "st-2xx", "3": "st-3xx", "4": "st-4xx", "5": "st-5xx"}.get(c, "")


def build_filter_chips(table_id, field_name, values, label="Status"):
    """
    Build a row of clickable filter chips for a data-table, plus an "All" reset chip.
    `values` is an ordered list of (value, count, css_class) tuples.
    Chips toggle the `data-filter-value` attribute read by the JS chip-filter handler,
    which hides/shows <tr> elements based on their `data-{field_name}` attribute.
    """
    if not values:
        return ""
    chips = [f'''<button class="filter-chip active" data-chip-group="{table_id}-{field_name}"
                  data-filter-field="{field_name}" data-filter-value="" data-target="{table_id}">
                  All <span class="chip-count">{sum(c for _, c, _ in values)}</span>
                </button>''']
    for value, count, cls in values:
        chips.append(f'''<button class="filter-chip {cls}" data-chip-group="{table_id}-{field_name}"
                          data-filter-field="{field_name}" data-filter-value="{esc(value)}" data-target="{table_id}">
                          {esc(value)} <span class="chip-count">{count}</span>
                        </button>''')
    return f'''<div class="filter-row"><span class="filter-row-label">{esc(label)}</span>{"".join(chips)}</div>'''


# ──────────────────────────────────────────────────────────────────────────
#  ICONS — hand-built line icons, 22x22 viewbox, currentColor stroke.
#  Each one is drawn to actually depict its data category, not decorative.
# ──────────────────────────────────────────────────────────────────────────

ICONS = {
    "overview": '''<svg viewBox="0 0 22 22" fill="none"><path d="M3 17a8 8 0 1 1 16 0" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><path d="M11 17 14.2 10.4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><circle cx="11" cy="17" r="1.3" fill="currentColor"/></svg>''',

    "subdomains": '''<svg viewBox="0 0 22 22" fill="none"><circle cx="11" cy="4" r="2" stroke="currentColor" stroke-width="1.5"/><circle cx="4" cy="18" r="1.7" stroke="currentColor" stroke-width="1.5"/><circle cx="11" cy="18" r="1.7" stroke="currentColor" stroke-width="1.5"/><circle cx="18" cy="18" r="1.7" stroke="currentColor" stroke-width="1.5"/><path d="M11 6v6M11 12 4 16.3M11 12v4M11 12l7 4.3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>''',

    "urls": '''<svg viewBox="0 0 22 22" fill="none"><rect x="2.5" y="8" width="9" height="6" rx="3" transform="rotate(-45 7 11)" stroke="currentColor" stroke-width="1.5"/><rect x="10.5" y="8" width="9" height="6" rx="3" transform="rotate(-45 15 11)" stroke="currentColor" stroke-width="1.5"/></svg>''',

    "js": '''<svg viewBox="0 0 22 22" fill="none"><path d="M8 4c-2 0-3 1-3 3v2.2c0 1-.4 1.6-1.5 1.8 1.1.2 1.5.8 1.5 1.8V15c0 2 1 3 3 3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M14 4c2 0 3 1 3 3v2.2c0 1 .4 1.6 1.5 1.8-1.1.2-1.5.8-1.5 1.8V15c0 2-1 3-3 3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>''',

    "dirs": '''<svg viewBox="0 0 22 22" fill="none"><path d="M3 6.5C3 5.7 3.7 5 4.5 5h4.2c.4 0 .8.2 1 .5l.9 1.2c.2.3.6.5 1 .5H17.5c.8 0 1.5.7 1.5 1.5v7c0 .8-.7 1.5-1.5 1.5h-13C3.7 17.2 3 16.5 3 15.7V6.5Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/></svg>''',

    "vulns": '''<svg viewBox="0 0 22 22" fill="none"><path d="M11 3.2 18 5.8v5c0 4.3-2.8 7.2-7 8.6-4.2-1.4-7-4.3-7-8.6v-5L11 3.2Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M11 8v4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><circle cx="11" cy="14.6" r="0.9" fill="currentColor"/></svg>''',

    "secrets": '''<svg viewBox="0 0 22 22" fill="none"><circle cx="6.5" cy="14.5" r="3.3" stroke="currentColor" stroke-width="1.5"/><path d="M8.8 12.2 17 4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><path d="M13.5 8.5 16 11M16.3 5.8l2 2" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>''',

    "intel": '''<svg viewBox="0 0 22 22" fill="none"><path d="M4 13a7 7 0 0 1 7-7" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><path d="M4 9.2a10.8 10.8 0 0 1 10.8-3.6" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" opacity="0.55"/><circle cx="11" cy="13" r="2" stroke="currentColor" stroke-width="1.5"/><path d="M12.4 14.4 16.5 18.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><path d="M16 17 18.5 14.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg>''',

    "screenshots": '''<svg viewBox="0 0 22 22" fill="none"><rect x="3" y="5.5" width="16" height="11.5" rx="1.6" stroke="currentColor" stroke-width="1.5"/><circle cx="8" cy="10.3" r="1.5" stroke="currentColor" stroke-width="1.4"/><path d="M3 15.2 8 11l3 2.6 3.5-3.4L19 13.8" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/></svg>''',

    "info": '''<svg viewBox="0 0 22 22" fill="none"><rect x="5" y="3.5" width="12" height="15" rx="1.3" stroke="currentColor" stroke-width="1.5"/><path d="M8 8h6M8 11.3h6M8 14.6h3.5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>''',

    "logo": '''<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12A10 10 0 0 0 12 2a10 10 0 0 0-10 10"></path><path style="animation: pulse-eye 2.5s infinite;" d="M12 12m-3 0a3 3 0 1 0 6 0 3 3 0 1 0-6 0"></path></svg>''',

    "search": '''<svg viewBox="0 0 22 22" fill="none"><circle cx="9.5" cy="9.5" r="6" stroke="currentColor" stroke-width="1.6"/><path d="M14 14 18.5 18.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>''',

    "warn": '''<svg viewBox="0 0 22 22" fill="none"><path d="M11 3.5 19.5 18h-17L11 3.5Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M11 9v4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><circle cx="11" cy="15.3" r="0.9" fill="currentColor"/></svg>''',

    "api": '''<svg viewBox="0 0 22 22" fill="none"><path d="M4 8h14M4 14h14" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><circle cx="7" cy="8" r="1.5" fill="currentColor"/><circle cx="15" cy="14" r="1.5" fill="currentColor"/><path d="M11 4v14" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" opacity="0.4"/></svg>''',

    "headers": '''<svg viewBox="0 0 22 22" fill="none"><rect x="3.5" y="5" width="15" height="4" rx="1" stroke="currentColor" stroke-width="1.4"/><path d="M6 12.5h10M6 16h6" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>''',
}


def icon(name, cls="nav-icon"):
    return f'<span class="{cls}">{ICONS.get(name, "")}</span>'


# ──────────────────────────────────────────────────────────────────────────
#  SECTION BUILDERS — each returns an HTML string for one section's content
# ──────────────────────────────────────────────────────────────────────────

def section_overview(stats, data, domain):
    cards = [
        ("Subdomains", stats["subdomains"], "subdomains"),
        ("Live hosts", stats["live_hosts"], "subdomains"),
        ("IP addresses", stats["ips"], "subdomains"),
        ("Open ports", stats["open_ports"], "intel"),
        ("URLs indexed", stats["urls"], "urls"),
        ("JS files", stats["js_files"], "js"),
        ("API endpoints", stats["api_endpoints"], "api"),
        ("Parameters", stats["params"], "urls"),
        ("Screenshots", stats["screenshots"], "screenshots"),
        ("Nuclei findings", stats["nuclei_total"], "vulns"),
        ("Takeover risk", stats["takeover"], "subdomains"),
        ("CORS flagged", stats["cors_flagged"], "vulns"),
        ("JS secrets", stats["js_secrets"], "js"),
        ("API docs exposed", stats.get("api_docs", 0), "urls"),
        ("Header issues", stats.get("security_header_findings", 0), "headers"),
        ("Tech signals", stats.get("tech_fingerprints", 0), "urls"),
        ("Origin checks", stats.get("origin_checks", 0), "intel"),
        ("Realtime APIs", stats.get("realtime_endpoints", 0), "api"),
        ("JWT findings", stats.get("jwt_findings", 0), "api"),
        ("Exposed secrets", stats["github_secrets"], "secrets"),
        ("Open S3 buckets", stats["aws"], "secrets"),
        ("Known CVEs", stats["shodan_cves"], "intel"),
    ]
    card_html = "\n".join(
        f'''<button class="stat-card" data-goto="{tgt}">
              <div class="stat-num">{num}</div>
              <div class="stat-label">{esc(label)}</div>
            </button>'''
        for label, num, tgt in cards
    )

    sev_order = [("critical", "Critical"), ("high", "High"), ("medium", "Medium"),
                 ("low", "Low"), ("info", "Info")]
    sev_bars = ""
    max_sev = max([stats.get(f"nuclei_{k}", 0) for k, _ in sev_order] + [1])
    for key, label in sev_order:
        n = stats.get(f"nuclei_{key}", 0)
        pct = round((n / max_sev) * 100) if max_sev else 0
        sev_bars += f'''
        <div class="sevbar-row">
          <div class="sevbar-label">{label}</div>
          <div class="sevbar-track"><div class="sevbar-fill {severity_class(key)}" style="width:{pct}%"></div></div>
          <div class="sevbar-num mono">{n}</div>
        </div>'''

    risk_flags = []
    if stats["takeover"]:
        risk_flags.append((f"{stats['takeover']} subdomain takeover risk(s) detected", "subdomains"))
    if stats["cors_flagged"]:
        risk_flags.append((f"{stats['cors_flagged']} permissive CORS configuration(s)", "vulns"))
    if stats["github_secrets"]:
        risk_flags.append((f"{stats['github_secrets']} exposed secret(s) in source history", "secrets"))
    if stats["nuclei_critical"]:
        risk_flags.append((f"{stats['nuclei_critical']} critical-severity finding(s)", "vulns"))
    if stats.get("graphql_introspection_open"):
        risk_flags.append((f"{stats['graphql_introspection_open']} GraphQL endpoint(s) with introspection enabled", "headers"))
    if stats.get("api_docs"):
        risk_flags.append((f"{stats['api_docs']} exposed API documentation endpoint(s)", "urls"))
    if stats.get("redirect_smoke"):
        risk_flags.append((f"{stats['redirect_smoke']} possible open redirect(s)", "vulns"))
    if stats.get("traversal_smoke"):
        risk_flags.append((f"{stats['traversal_smoke']} possible traversal/LFI response(s)", "vulns"))
    if stats.get("jwt_findings"):
        risk_flags.append((f"{stats['jwt_findings']} JWT artifact(s) need claim review", "api"))

    risk_html = ""
    if risk_flags:
        items = "".join(
            f'<li><button class="risk-link" data-goto="{tgt}">{icon("warn","inline-icon")}{esc(txt)}</button></li>'
            for txt, tgt in risk_flags
        )
        risk_html = f'''<div class="panel panel-risk">
          <h3>Attention required</h3>
          <ul class="risk-list">{items}</ul>
        </div>'''

    return f'''
    <div class="view-head">
      <h1>Target overview</h1>
      <p class="view-sub mono">{esc(domain)}</p>
    </div>
    {risk_html}
    <div class="stat-grid">{card_html}</div>
    <div class="panel">
      <h3>Finding severity distribution</h3>
      <div class="sevbar-wrap">{sev_bars}</div>
    </div>
    '''


def section_subdomains(data):
    rows = ""
    for s in data["subdomains"]:
        code = s.get("status") or "—"
        code_cls = status_class(code)
        live_badge = badge("LIVE", "ok") if s["live"] else '<span class="reach-unknown">—</span>'
        rows += f'''<tr>
            <td class="mono">{esc(s["host"])}</td>
            <td>{live_badge}</td>
            <td class="mono {code_cls}">{esc(code)}</td>
        </tr>'''

    takeover_html = ""
    if data["takeover"]:
        items = "".join(f"<li class='mono'>{esc(t)}</li>" for t in data["takeover"])
        takeover_html = f'''
        <div class="alert-box danger">
          {icon("warn","alert-icon")}
          <div>
            <strong>Possible subdomain takeover — {len(data["takeover"])} host(s)</strong>
            <ul>{items}</ul>
          </div>
        </div>'''

    vhost_html = ""
    if data["vhosts"]:
        items = "".join(f"<li class='mono'>{esc(v)}</li>" for v in data["vhosts"])
        vhost_html = f'''<div class="panel"><h3>Virtual hosts ({len(data["vhosts"])})</h3><ul class="plain-list">{items}</ul></div>'''

    dns_html = ""
    if data["dns"]:
        dns_type_cls = {"A": "sev-info", "AAAA": "sev-info", "CNAME": "sev-low",
                        "MX": "sev-medium", "TXT": "sev-unknown", "NS": "sev-low"}
        dns_rows = ""
        for d in data["dns"]:
            tcls = dns_type_cls.get(d["type"], "")
            dns_rows += f'''<tr>
                <td class="mono">{esc(d["host"])}</td>
                <td>{badge(d["type"], tcls)}</td>
                <td class="mono">{esc(d["value"])}</td>
            </tr>'''
        dns_html = f'''<div class="panel"><h3>DNS records ({len(data["dns"])})</h3>
            <div class="search-wrap">{icon("search","search-icon")}
              <input class="search-box" placeholder="Filter DNS records" data-filter-table="dns-table">
            </div>
            <table id="dns-table" class="data-table searchable">
              <thead><tr><th>Hostname</th><th>Type</th><th>Value</th></tr></thead>
              <tbody>{dns_rows}</tbody>
            </table></div>'''

    waf_html = ""
    if data["waf"]:
        items = "".join(f"<li class='mono'>{esc(w)}</li>" for w in data["waf"])
        waf_html = f'''<div class="panel"><h3>WAF detection</h3><ul class="plain-list">{items}</ul></div>'''

    ip_html = ""
    if data["ips"]:
        chips = "".join(f'<span class="chip mono">{esc(ip)}</span>' for ip in data["ips"])
        ip_html = f'''<div class="panel"><h3>IP addresses ({len(data["ips"])})</h3><div class="chip-wrap">{chips}</div></div>'''

    return f'''
    <div class="view-head"><h1>Subdomains &amp; hosts</h1></div>
    {takeover_html}
    <div class="search-wrap">{icon("search","search-icon")}
      <input class="search-box" placeholder="Filter subdomains" data-filter-table="sub-table">
    </div>
    <div class="table-scroll">
    <table id="sub-table" class="data-table searchable">
      <thead><tr><th>Host</th><th>Reachability</th><th>Status code</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
    </div>
    {ip_html}
    {vhost_html}
    {dns_html}
    {waf_html}
    '''


def section_urls(data):
    url_rows = "".join(f'<li class="mono">{esc(u)}</li>' for u in data["urls"])
    params_rows = "".join(f'<li class="mono">{esc(p)}</li>' for p in data["params"])
    broken_rows = "".join(f'<li class="mono">{esc(b)}</li>' for b in data["broken_links"])

    api_docs = data.get("api_docs", [])
    docs_rows = ""
    for doc in api_docs:
        cls = status_class(doc.get("status"))
        docs_rows += f'''<li class="mono doc-row">
            <span class="mono {cls}">[{esc(doc.get("status") or "—")}]</span> {esc(doc["url"])}
        </li>'''

    debug_rows = "".join(f'<li class="mono">{esc(item)}</li>' for item in data.get("debug_params", []))
    tech_rows = "".join(f'<li class="mono">{esc(item)}</li>' for item in data.get("tech_fingerprints", []))
    cache_rows = "".join(f'<li class="mono">{esc(item)}</li>' for item in data.get("cache_analysis", []))
    sw_rows = "".join(f'<li class="mono">{esc(item)}</li>' for item in data.get("service_workers", []))

    return f'''
    <div class="view-head"><h1>URLs &amp; parameters</h1></div>
    <div class="panel"><h3>Discovery checks</h3>
      <div class="chip-wrap" style="gap:8px">
        {badge(f"Docs: {len(api_docs)}", "sev-info")}
        {badge(f"Debug params: {len(data.get('debug_params', []))}", "sev-medium")}
        {badge(f"Tech fingerprints: {len(data.get('tech_fingerprints', []))}", "sev-low")}
        {badge(f"Cache signals: {len(data.get('cache_analysis', [])) + len(data.get('service_workers', []))}", "sev-info")}
      </div>
    </div>
    <div class="subtab-row" data-subtabs="urls">
      <button class="subtab-btn active" data-subtab="urls-all">All URLs <span class="count">{len(data["urls"])}</span></button>
      <button class="subtab-btn" data-subtab="urls-params">Parameters <span class="count">{len(data["params"])}</span></button>
      <button class="subtab-btn" data-subtab="urls-broken">Broken links <span class="count">{len(data["broken_links"])}</span></button>
      <button class="subtab-btn" data-subtab="urls-docs">API docs <span class="count">{len(api_docs)}</span></button>
      <button class="subtab-btn" data-subtab="urls-debug">Debug params <span class="count">{len(data.get('debug_params', []))}</span></button>
      <button class="subtab-btn" data-subtab="urls-tech">Tech fingerprints <span class="count">{len(data.get('tech_fingerprints', []))}</span></button>
      <button class="subtab-btn" data-subtab="urls-cache">Cache/SW <span class="count">{len(data.get('cache_analysis', [])) + len(data.get('service_workers', []))}</span></button>
    </div>
    <div class="subtab-pane active" id="urls-all">
      <div class="search-wrap">{icon("search","search-icon")}
        <input class="search-box" placeholder="Filter URLs" data-filter-list="url-list">
      </div>
      <ul id="url-list" class="plain-list searchable">{url_rows}</ul>
    </div>
    <div class="subtab-pane" id="urls-params">
      <div class="search-wrap">{icon("search","search-icon")}
        <input class="search-box" placeholder="Filter parameters" data-filter-list="param-list">
      </div>
      <ul id="param-list" class="plain-list searchable">{params_rows}</ul>
    </div>
    <div class="subtab-pane" id="urls-broken">
      <ul class="plain-list">{broken_rows}</ul>
    </div>
    <div class="subtab-pane" id="urls-docs">
      <p class='empty-note'>Common Swagger/OpenAPI/GraphQL/WSDL paths probed directly. A 401/403 still confirms the contract exists behind auth.</p>
      <ul class="plain-list">{docs_rows or "<li class='empty-row'>No API documentation endpoints found.</li>"}</ul>
    </div>
    <div class="subtab-pane" id="urls-debug">
      <p class='empty-note'>Debug query parameters that measurably changed the response size vs. baseline.</p>
      <ul class="plain-list">{debug_rows or "<li class='empty-row'>No debug/test parameters found.</li>"}</ul>
    </div>
    <div class="subtab-pane" id="urls-tech">
      <ul class="plain-list">{tech_rows or "<li class='empty-row'>No fingerprints captured.</li>"}</ul>
    </div>
    <div class="subtab-pane" id="urls-cache">
      <p class='empty-note'>Cache/CDN headers and discovered service-worker files.</p>
      <div class="panel"><h3>Cache headers</h3><ul class="plain-list">{cache_rows or "<li class='empty-row'>No cache headers captured.</li>"}</ul></div>
      <div class="panel"><h3>Service workers</h3><ul class="plain-list">{sw_rows or "<li class='empty-row'>No service workers found.</li>"}</ul></div>
    </div>
    '''


def section_js(data):
    rows = "".join(f'<li class="mono">{esc(j)}</li>' for j in data["js_files"])
    return f'''
    <div class="view-head"><h1>JavaScript files</h1></div>
    <div class="search-wrap">{icon("search","search-icon")}
      <input class="search-box" placeholder="Filter JS files" data-filter-list="js-list">
    </div>
    <ul id="js-list" class="plain-list searchable">{rows}</ul>
    '''


def section_dirs(data):
    rows = ""
    status_counts = {}
    source_counts = {}
    for r in data["dirsearch"]:
        cls = status_class(r["status"])
        status_val = r["status"] or "unknown"
        source_val = r.get("source", "unknown")
        status_counts[status_val] = status_counts.get(status_val, 0) + 1
        source_counts[source_val] = source_counts.get(source_val, 0) + 1
        source_badge = badge(source_val.upper(), "muted")
        rows += f'''<tr data-status="{esc(status_val)}" data-source="{esc(source_val)}">
            <td class="mono">{esc(r["target"])}</td>
            <td class="mono {cls}">{esc(r["status"] or "—")}</td>
            <td>{source_badge}</td>
            <td class="mono">{esc(r["line"])}</td>
        </tr>'''

    status_order = sorted(status_counts.keys(), key=lambda s: (s == "unknown", s))
    status_chip_values = [(s, status_counts[s], status_class(s) if s != "unknown" else "") for s in status_order]
    source_chip_values = [(s, c, "") for s, c in sorted(source_counts.items(), key=lambda x: -x[1])]

    status_chips = build_filter_chips("dir-table", "status", status_chip_values, "Status code")
    source_chips = build_filter_chips("dir-table", "source", source_chip_values, "Source tool")

    final_dirs = "".join(f'<li class="mono">{esc(d)}</li>' for d in data["final_dirs"])
    final_block = f'<div class="panel"><h3>Final directory list</h3><ul class="plain-list">{final_dirs}</ul></div>' if data["final_dirs"] else ""
    return f'''
    <div class="view-head"><h1>Directory &amp; content discovery</h1></div>
    <div class="search-wrap">{icon("search","search-icon")}
      <input class="search-box" placeholder="Filter results" data-filter-table="dir-table">
    </div>
    {status_chips}
    {source_chips}
    <div class="table-scroll">
    <table id="dir-table" class="data-table searchable">
      <thead><tr><th>Target</th><th>Status</th><th>Source</th><th>Result</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
    </div>
    {final_block}
    '''


def section_vulns(data):
    nuclei_rows = ""
    sev_counts = {}
    for f in data["nuclei"]:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
        nuclei_rows += f'''<tr class="{severity_class(f["severity"])}-row" data-severity="{esc(f["severity"])}">
            <td>{badge(f["severity"].upper(), severity_class(f["severity"]))}</td>
            <td class="mono">{esc(f["template"])}</td>
            <td class="mono">{esc(f["target"])}</td>
        </tr>'''

    sev_priority = ["critical", "high", "medium", "low", "info", "unknown"]
    sev_chip_values = [(s, sev_counts[s], severity_class(s)) for s in sev_priority if s in sev_counts]
    sev_chips = build_filter_chips("nuclei-table", "severity", sev_chip_values, "Severity")

    gf_html = ""
    for pat, urls in data["gf_patterns"].items():
        items = "".join(f'<li class="mono">{esc(u)}</li>' for u in urls)
        gf_html += f'''<div class="panel"><h3>{esc(pat.upper())} candidate URLs ({len(urls)})</h3>
            <ul class="plain-list">{items}</ul></div>'''
    if not gf_html:
        gf_html = "<p class='empty-note'>No pattern-matched URLs found.</p>"

    cors_html = ""
    if data["cors"]["all"]:
        flagged_set = set(data["cors"]["flagged"])
        rows = ""
        for c in data["cors"]["all"]:
            cls = "danger-row" if c in flagged_set else ""
            rows += f'<tr class="{cls}"><td class="mono">{esc(c)}</td></tr>'
        cors_html = f'''<div class="panel"><h3>CORS findings — {len(data["cors"]["all"])} checked, {len(data["cors"]["flagged"])} flagged</h3>
            <table class="data-table"><tbody>{rows}</tbody></table></div>'''

    bypass_html = ""
    if data["bypass403"]:
        items = "".join(f'<li class="mono">{esc(b)}</li>' for b in data["bypass403"])
        bypass_html = f'''<div class="panel"><h3>403 bypass results ({len(data["bypass403"])})</h3>
            <ul class="plain-list">{items}</ul></div>'''

    redirect_html = ""
    if data.get("redirect_smoke"):
        items = "".join(f'<li class="mono">{esc(r)}</li>' for r in data["redirect_smoke"])
        redirect_html = f'''<div class="panel"><h3>Open redirect smoke hits ({len(data["redirect_smoke"])})</h3>
            <ul class="plain-list">{items}</ul></div>'''

    traversal_html = ""
    if data.get("traversal_smoke"):
        items = "".join(f'<li class="mono">{esc(t)}</li>' for t in data["traversal_smoke"])
        traversal_html = f'''<div class="panel"><h3>Traversal / LFI smoke hits ({len(data["traversal_smoke"])})</h3>
            <ul class="plain-list">{items}</ul></div>'''

    other_html = ""
    for fname, lines in data["other_scanners"].items():
        label = fname.replace(".txt", "").replace("-", " ").replace("_", " ")
        items = "".join(f'<li class="mono">{esc(l)}</li>' for l in lines[:500])
        more = f"<p class='empty-note'>+{len(lines)-500} more lines</p>" if len(lines) > 500 else ""
        other_html += f'''<div class="panel"><h3>{esc(label)} ({len(lines)})</h3>
            <ul class="plain-list">{items}</ul>{more}</div>'''

    return f'''
    <div class="view-head"><h1>Vulnerability findings</h1></div>
    <div class="subtab-row" data-subtabs="vulns">
      <button class="subtab-btn active" data-subtab="vulns-nuclei">Nuclei <span class="count">{len(data["nuclei"])}</span></button>
      <button class="subtab-btn" data-subtab="vulns-gf">Pattern matches <span class="count">{sum(len(v) for v in data["gf_patterns"].values())}</span></button>
      <button class="subtab-btn" data-subtab="vulns-other">CORS / 403 / other</button>
    </div>
    <div class="subtab-pane active" id="vulns-nuclei">
      <div class="search-wrap">{icon("search","search-icon")}
        <input class="search-box" placeholder="Filter findings" data-filter-table="nuclei-table">
      </div>
      {sev_chips}
      <div class="table-scroll">
      <table id="nuclei-table" class="data-table searchable">
        <thead><tr><th>Severity</th><th>Template</th><th>Target</th></tr></thead>
        <tbody>{nuclei_rows}</tbody>
      </table>
      </div>
    </div>
    <div class="subtab-pane" id="vulns-gf">{gf_html}</div>
    <div class="subtab-pane" id="vulns-other">
      {cors_html}
      {bypass_html}
      {redirect_html}
      {traversal_html}
      {other_html}
    </div>
    '''


def section_secrets(data):
    gh = "".join(f'<li class="mono">{esc(s)}</li>' for s in data["github_secrets"])
    dvcs = "".join(f'<li class="mono">{esc(s)}</li>' for s in data["dvcs"])
    aws = "".join(f'<li class="mono">{esc(s)}</li>' for s in data["aws"])
    return f'''
    <div class="view-head"><h1>Secrets &amp; exposure</h1></div>
    <div class="panel"><h3>Source-control secrets ({len(data["github_secrets"])})</h3>
      <ul class="plain-list">{gh or "<li class='empty-row'>None found.</li>"}</ul></div>
    <div class="panel"><h3>Exposed version control (.git / .svn) ({len(data["dvcs"])})</h3>
      <ul class="plain-list">{dvcs or "<li class='empty-row'>None found.</li>"}</ul></div>
    <div class="panel"><h3>Open object storage ({len(data["aws"])})</h3>
      <ul class="plain-list">{aws or "<li class='empty-row'>None found.</li>"}</ul></div>
    '''


def section_intel(data):
    cves = "".join(f'<li class="mono">{esc(c)}</li>' for c in data["shodan_cves"])
    ports = "".join(f'<li class="mono">{esc(p)}</li>' for p in data["open_ports"])
    origin_checks = "".join(f'<li class="mono">{esc(o)}</li>' for o in data.get("origin_checks", []))
    origin_candidates = "".join(f'<span class="chip mono">{esc(ip)}</span>' for ip in data.get("origin_candidates", []))
    tls_rows = "".join(f'<li class="mono">{esc(t)}</li>' for t in data.get("tls_findings", []))

    shodan_info_html = ""
    if data["shodan_domain_info"]:
        pretty = json.dumps(data["shodan_domain_info"], indent=2)[:8000]
        shodan_info_html = f'<div class="panel"><h3>Domain intelligence</h3><pre class="raw-block json-block">{highlight_json_block(pretty)}</pre></div>'

    extra_html = ""
    for fname, content in data["shodan_extra"].items():
        extra_html += f'<div class="panel"><h3>{esc(fname)}</h3><pre class="raw-block">{esc(content)}</pre></div>'
    for fname, content in data["censys_extra"].items():
        extra_html += f'<div class="panel"><h3>{esc(fname)}</h3><pre class="raw-block">{esc(content)}</pre></div>'

    return f'''
    <div class="view-head"><h1>External intelligence</h1></div>
    <div class="panel"><h3>Origin-IP verification ({len(data.get("origin_checks", []))})</h3>
      <div class="chip-wrap" style="margin-bottom:10px">{origin_candidates}</div>
      <ul class="plain-list">{origin_checks or "<li class='empty-row'>No origin checks recorded.</li>"}</ul></div>
    <div class="panel"><h3>TLS / certificate findings ({len(data.get("tls_findings", []))})</h3>
      <ul class="plain-list">{tls_rows or "<li class='empty-row'>No TLS findings recorded.</li>"}</ul></div>
    <div class="panel"><h3>Open ports ({len(data["open_ports"])})</h3>
      <div class="search-wrap">{icon("search","search-icon")}
        <input class="search-box" placeholder="Filter ports" data-filter-list="ports-list">
      </div>
      <ul id="ports-list" class="plain-list searchable">{ports or "<li class='empty-row'>None recorded.</li>"}</ul></div>
    <div class="panel"><h3>Known CVEs ({len(data["shodan_cves"])})</h3>
      <ul class="plain-list">{cves or "<li class='empty-row'>None found.</li>"}</ul></div>
    {shodan_info_html}
    {extra_html}
    '''


def section_screenshots(data, output_dir, embed):
    if not data["screenshots"]:
        return "<div class='view-head'><h1>Screenshots</h1></div><p class='empty-note'>No screenshots captured.</p>"

    cards = ""
    for shot in data["screenshots"]:
        p = Path(shot)
        name = p.name
        if embed:
            try:
                b64 = base64.b64encode(p.read_bytes()).decode("ascii")
                ext = p.suffix.lower().lstrip(".")
                mime = "jpeg" if ext in ("jpg", "jpeg") else ext
                src = f"data:image/{mime};base64,{b64}"
            except Exception:
                src = ""
        else:
            try:
                rel = p.relative_to(output_dir)
                src = str(rel)
            except Exception:
                src = str(p)
        cards += f'''<div class="shot-card">
            <a href="{esc(src)}" target="_blank"><img src="{esc(src)}" loading="lazy" alt="{esc(name)}"></a>
            <div class="shot-label mono">{esc(name)}</div>
        </div>'''

    return f'''
    <div class="view-head"><h1>Screenshots</h1><p class="view-sub">{len(data["screenshots"])} hosts captured</p></div>
    <div class="shot-grid">{cards}</div>
    '''


def section_info(data):
    rows = ""
    for f in data["info_files"]:
        size_kb = round(f["size"] / 1024, 1)
        rows += f'''<tr>
            <td class="mono">{esc(f["rel"])}</td>
            <td class="mono">{size_kb} KB</td>
        </tr>'''
    return f'''
    <div class="view-head"><h1>Raw intelligence dumps</h1><p class="view-sub">WHOIS, ASN and crawl exports — open from disk to view full contents</p></div>
    <table class="data-table">
      <thead><tr><th>File</th><th>Size</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
    '''


def section_api(data, stats):
    """API endpoints dashboard — classified by category with source tabs."""
    endpoints = data["api_endpoints"]
    sources = data["api_sources"]

    # Category summary chips — these now double as clickable filters
    cats = stats.get("api_categories", {})
    cat_colors = {"auth": "sev-critical", "admin": "sev-high", "user": "sev-medium",
                  "payment": "sev-critical", "file": "sev-medium", "graphql": "sev-info",
                  "docs": "sev-low", "webhook": "sev-medium", "search": "sev-info", "other": "sev-unknown"}
    cat_chip_values = [(cat, cnt, cat_colors.get(cat, "")) for cat, cnt in sorted(cats.items(), key=lambda x: -x[1])]
    cat_chips = build_filter_chips("api-table", "category", cat_chip_values, "Category")

    # Endpoint table
    ep_rows = ""
    for ep in endpoints:
        ccls = cat_colors.get(ep["category"], "")
        ep_rows += f'''<tr data-category="{esc(ep["category"])}">
            <td class="mono">{esc(ep["endpoint"])}</td>
            <td>{badge(ep["category"].upper(), ccls)}</td>
        </tr>'''

    # Source breakdown tabs
    src_js = "".join(f'<li class="mono">{esc(e)}</li>' for e in sources.get("from_js", []))
    src_urls = "".join(f'<li class="mono">{esc(e)}</li>' for e in sources.get("from_urls", []))
    src_lf = "".join(f'<li class="mono">{esc(e)}</li>' for e in sources.get("from_linkfinder", []))
    jwt_rows = "".join(f'<li class="mono">{esc(e)}</li>' for e in data.get("jwt_findings", []))
    realtime_rows = "".join(f'<li class="mono">{esc(e)}</li>' for e in data.get("realtime_endpoints", []))

    return f'''
    <div class="view-head"><h1>API endpoint mapping</h1>
      <p class="view-sub">{len(endpoints)} endpoints discovered across {len(cats)} categories</p>
    </div>
    <div class="subtab-row" data-subtabs="api">
      <button class="subtab-btn active" data-subtab="api-all">All endpoints <span class="count">{len(endpoints)}</span></button>
      <button class="subtab-btn" data-subtab="api-js">From JS <span class="count">{len(sources.get("from_js",[]))}</span></button>
      <button class="subtab-btn" data-subtab="api-urls">From crawl <span class="count">{len(sources.get("from_urls",[]))}</span></button>
      <button class="subtab-btn" data-subtab="api-lf">From LinkFinder <span class="count">{len(sources.get("from_linkfinder",[]))}</span></button>
      <button class="subtab-btn" data-subtab="api-jwt">JWT <span class="count">{len(data.get("jwt_findings",[]))}</span></button>
      <button class="subtab-btn" data-subtab="api-realtime">Realtime <span class="count">{len(data.get("realtime_endpoints",[]))}</span></button>
    </div>
    <div class="subtab-pane active" id="api-all">
      <div class="search-wrap">{icon("search","search-icon")}
        <input class="search-box" placeholder="Filter endpoints" data-filter-table="api-table">
      </div>
      {cat_chips}
      <div class="table-scroll">
      <table id="api-table" class="data-table searchable">
        <thead><tr><th>Endpoint</th><th>Category</th></tr></thead>
        <tbody>{ep_rows or '<tr><td colspan="2" class="empty-row">No API endpoints discovered yet. Run --js and --spider modules to find them.</td></tr>'}</tbody>
      </table>
      </div>
    </div>
    <div class="subtab-pane" id="api-js">
      <ul class="plain-list">{src_js or "<li class='empty-row'>None found.</li>"}</ul>
    </div>
    <div class="subtab-pane" id="api-urls">
      <ul class="plain-list">{src_urls or "<li class='empty-row'>None found.</li>"}</ul>
    </div>
    <div class="subtab-pane" id="api-lf">
      <ul class="plain-list">{src_lf or "<li class='empty-row'>None found.</li>"}</ul>
    </div>
    <div class="subtab-pane" id="api-jwt">
      <p class='empty-note'>Decoded JWT headers/claims and obvious review flags such as alg=none or suspicious kid values.</p>
      <ul class="plain-list">{jwt_rows or "<li class='empty-row'>No JWT artifacts found.</li>"}</ul>
    </div>
    <div class="subtab-pane" id="api-realtime">
      <p class='empty-note'>Discovered or probed WebSocket/SSE endpoints.</p>
      <ul class="plain-list">{realtime_rows or "<li class='empty-row'>No realtime endpoints found.</li>"}</ul>
    </div>
    '''


def section_headers(data, stats):
    header_findings = data.get("security_headers", [])
    cookie_findings = data.get("cookie_issues", [])
    graphql = data.get("graphql_introspection", [])

    header_rows = ""
    for h in header_findings:
        issue_chips = "".join(badge(i, "sev-medium") for i in h["issues"])
        header_rows += f'''<tr>
            <td class="mono">{esc(h["host"])}</td>
            <td>{issue_chips}</td>
        </tr>'''

    cookie_rows = ""
    for c in cookie_findings:
        issue_chips = "".join(badge(i, "sev-high") for i in c["issues"])
        cookie_rows += f'''<tr>
            <td class="mono">{esc(c["host"])}</td>
            <td>{issue_chips}</td>
        </tr>'''

    graphql_rows = ""
    for g in graphql:
        cls = "sev-critical" if g["enabled"] else "sev-low"
        label = "INTROSPECTION ENABLED" if g["enabled"] else "INTROSPECTION DISABLED"
        graphql_rows += f'''<tr class="{'danger-row' if g["enabled"] else ''}">
            <td class="mono">{esc(g["url"])}</td>
            <td>{badge(label, cls)}</td>
        </tr>'''

    open_introspection = stats.get("graphql_introspection_open", 0)
    graphql_alert = ""
    if open_introspection:
        graphql_alert = f'''<div class="alert-box danger">
          {icon("warn","alert-icon")}
          <div><strong>{open_introspection} GraphQL endpoint(s) have introspection enabled</strong>
            <p style="margin:4px 0 0;font-size:12px;color:var(--text-dim)">
              Introspection exposes the full schema — types, fields, mutations — which is
              normally the first thing attackers pull when targeting a GraphQL API.
            </p>
          </div>
        </div>'''

    return f'''
    <div class="view-head"><h1>Security headers &amp; GraphQL</h1>
      <p class="view-sub">Clickjacking, transport security, cookie scope, and GraphQL introspection exposure</p>
    </div>
    {graphql_alert}
    <div class="subtab-row" data-subtabs="headers">
      <button class="subtab-btn active" data-subtab="headers-sec">Missing headers <span class="count">{len(header_findings)}</span></button>
      <button class="subtab-btn" data-subtab="headers-cookie">Cookie scope <span class="count">{len(cookie_findings)}</span></button>
      <button class="subtab-btn" data-subtab="headers-graphql">GraphQL <span class="count">{len(graphql)}</span></button>
    </div>
    <div class="subtab-pane active" id="headers-sec">
      <div class="table-scroll">
      <table class="data-table">
        <thead><tr><th>Host</th><th>Missing headers</th></tr></thead>
        <tbody>{header_rows or '<tr><td colspan="2" class="empty-row">No missing security headers detected.</td></tr>'}</tbody>
      </table>
      </div>
    </div>
    <div class="subtab-pane" id="headers-cookie">
      <div class="table-scroll">
      <table class="data-table">
        <thead><tr><th>Host</th><th>Cookie issues</th></tr></thead>
        <tbody>{cookie_rows or '<tr><td colspan="2" class="empty-row">No cookie scope issues detected.</td></tr>'}</tbody>
      </table>
      </div>
    </div>
    <div class="subtab-pane" id="headers-graphql">
      <div class="table-scroll">
      <table class="data-table">
        <thead><tr><th>Endpoint</th><th>Introspection</th></tr></thead>
        <tbody>{graphql_rows or '<tr><td colspan="2" class="empty-row">No GraphQL endpoints found.</td></tr>'}</tbody>
      </table>
      </div>
    </div>
    '''


def section_js_enhanced(data):
    """Enhanced JS section — files + secrets found in JS + LinkFinder output."""
    js_rows = "".join(f'<li class="mono">{esc(j)}</li>' for j in data["js_files"])
    secret_rows = "".join(f'<li class="mono">{esc(s)}</li>' for s in data.get("js_secrets", []))
    lf_entries = data.get("linkfinder_output", [])
    lf_rows = ""
    for item in lf_entries[:500]:
        source = esc(item.get("source", "unknown"))
        link = esc(item.get("link", ""))
        lf_rows += f'''<li class="mono"><span class="source-pill">{source}</span> <span class="mono">{link}</span></li>'''
    lf_more = f"<p class='empty-note'>+{len(lf_entries)-500} more</p>" if len(lf_entries) > 500 else ""

    secret_count = len(data.get("js_secrets", []))
    secret_alert = ""
    if secret_count:
        secret_alert = f'''<div class="alert-box danger">
          {icon("warn","alert-icon")}
          <div><strong>⚠ {secret_count} potential secret(s) found in JavaScript files</strong>
            <p style="margin:4px 0 0;font-size:12px;color:var(--text-dim)">Review these carefully — they may include API keys, tokens, or credentials exposed in client-side code.</p>
          </div>
        </div>'''

    return f'''
    <div class="view-head"><h1>JavaScript analysis</h1>
      <p class="view-sub">{len(data["js_files"])} JS files discovered, {secret_count} potential secrets</p>
    </div>
    {secret_alert}
    <div class="subtab-row" data-subtabs="js">
      <button class="subtab-btn active" data-subtab="js-files">JS files <span class="count">{len(data["js_files"])}</span></button>
      <button class="subtab-btn" data-subtab="js-secrets">Secrets <span class="count">{secret_count}</span></button>
      <button class="subtab-btn" data-subtab="js-linkfinder">LinkFinder <span class="count">{len(data.get("linkfinder_output",[]))}</span></button>
    </div>
    <div class="subtab-pane active" id="js-files">
      <div class="search-wrap">{icon("search","search-icon")}
        <input class="search-box" placeholder="Filter JS files" data-filter-list="js-list">
      </div>
      <ul id="js-list" class="plain-list searchable">{js_rows or "<li class='empty-row'>No JS files found.</li>"}</ul>
    </div>
    <div class="subtab-pane" id="js-secrets">
      <ul class="plain-list">{secret_rows or "<li class='empty-row'>No secrets detected.</li>"}</ul>
    </div>
    <div class="subtab-pane" id="js-linkfinder">
      <p class='empty-note'>Each discovered URL is grouped with the JavaScript source that led to it.</p>
      <ul class="plain-list">{lf_rows or "<li class='empty-row'>No LinkFinder output.</li>"}</ul>
      {lf_more}
    </div>
    '''


# ──────────────────────────────────────────────────────────────────────────
#  STYLE — Eagle Eye design system
# ──────────────────────────────────────────────────────────────────────────

CSS = '''
@import url('https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@500;600;700;800&display=swap');

:root {
  --bg:        #282a36;
  --bg-raised: #21222c;
  --surface:   #44475a;
  --surface-2: #6272a4;
  --border:    #6272a4;
  --border-soft: rgba(98,114,164,0.4);

  --text:      #f8f8f2;
  --text-dim:  #8b9bb4;
  --text-faint:#6272a4;

  --gold:      #8be9fd;
  --gold-dim:  rgba(139,233,253,0.14);
  --gold-line: rgba(139,233,253,0.35);

  --crit: #ff5555; --crit-bg: rgba(255,85,85,0.15);
  --high: #ffb86c; --high-bg: rgba(255,184,108,0.15);
  --med:  #f1fa8c; --med-bg:  rgba(241,250,140,0.15);
  --low:  #50fa7b; --low-bg:  rgba(80,250,123,0.15);
  --info: #ff79c6; --info-bg: rgba(255,121,198,0.15);
  --unk:  #bd93f9; --unk-bg:  rgba(189,147,249,0.15);

  --sans: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  --mono: 'Fira Code', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;

  --r-sm: 6px; --r-md: 10px; --r-lg: 14px;
}

* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font-family: var(--sans); font-size: 14px; line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}
.mono { font-family: var(--mono); }

.shell { display: flex; min-height: 100vh; }

.sidebar {
  width: 248px; flex: 0 0 248px;
  background: var(--bg-raised);
  border-right: 1px solid var(--border-soft);
  display: flex; flex-direction: column;
  position: sticky; top: 0; height: 100vh;
}

.brand {
  display: flex; align-items: center; gap: 11px;
  padding: 22px 22px 18px;
  border-bottom: 1px solid var(--border-soft);
}
.brand-mark { width: 26px; height: 26px; color: var(--gold); flex-shrink: 0; }
.brand-mark svg { width: 100%; height: 100%; }
.brand-text { display: flex; flex-direction: column; line-height: 1.15; }
.brand-name { font-weight: 800; font-size: 15.5px; letter-spacing: 0.2px; color: var(--text); }
.brand-name em { color: var(--gold); font-style: normal; }
.brand-tag { font-size: 10px; color: var(--text-faint); letter-spacing: 1.4px; text-transform: uppercase; margin-top: 2px; }

.nav { flex: 1; padding: 14px 12px; overflow-y: auto; }
.nav-item {
  display: flex; align-items: center; gap: 11px; width: 100%;
  padding: 9px 12px; margin-bottom: 2px; border: none; background: transparent;
  color: var(--text-dim); font-family: var(--sans); font-weight: 600; font-size: 13px;
  border-radius: var(--r-sm); cursor: pointer; text-align: left;
  transition: background .12s, color .12s;
}
.nav-item:hover { background: var(--surface); color: var(--text); }
.nav-item.active { background: var(--gold-dim); color: var(--gold); }
.nav-icon { width: 17px; height: 17px; flex-shrink: 0; display: flex; }
.nav-icon svg { width: 100%; height: 100%; }
.nav-item .count-pill {
  margin-left: auto; font-family: var(--mono); font-size: 10.5px; font-weight: 600;
  color: var(--text-faint); background: rgba(98,114,164,0.25); padding: 1px 7px; border-radius: 999px;
}
.nav-item.active .count-pill { color: var(--gold); background: rgba(139,233,253,0.15); }
.nav-item .count-pill-empty {
  margin-left: auto; font-family: var(--mono); font-size: 10.5px; font-weight: 600;
  color: var(--text-faint); opacity: 0.4; padding: 1px 7px; border-radius: 999px; background: transparent;
}
.nav-item.active .count-pill-empty { opacity: 0.6; color: var(--gold); }
.reach-unknown { color: var(--text-faint); font-family: var(--mono); font-size: 13px; }

.sidebar-foot {
  padding: 14px 22px 18px; border-top: 1px solid var(--border-soft);
  font-size: 11px; color: var(--text-faint);
}
.scan-dot { display:inline-block; width:6px; height:6px; border-radius:50%; background: var(--low);
  margin-right: 6px; box-shadow: 0 0 0 3px rgba(95,184,138,0.18); }

.main { flex: 1; min-width: 0; }

.topbar {
  display: flex; align-items: center; justify-content: flex-end; gap: 14px;
  padding: 16px 32px; border-bottom: 1px solid var(--border-soft);
  position: sticky; top: 0; background: rgba(10,14,22,0.88); backdrop-filter: blur(8px);
  z-index: 40;
}
.global-search-wrap { position: relative; width: 320px; }
.global-search-wrap .search-icon { position: absolute; left: 12px; top: 50%; transform: translateY(-50%);
  width: 15px; height: 15px; color: var(--text-faint); pointer-events: none; }
.global-search-wrap .search-icon svg { width: 100%; height: 100%; }
.global-search {
  width: 100%; padding: 9px 14px 9px 34px; border-radius: var(--r-md);
  border: 1px solid var(--border); background: var(--surface); color: var(--text);
  font-family: var(--sans); font-size: 13px;
}
.global-search:focus { outline: none; border-color: var(--gold-line); }
.global-search::placeholder { color: var(--text-faint); }

.view { display: none; padding: 32px 36px 60px; max-width: 1280px; }
.view.active { display: block; }

.view-head { margin-bottom: 22px; }
.view-head h1 { font-size: 21px; font-weight: 800; margin: 0 0 4px; letter-spacing: -0.2px; }
.view-sub { color: var(--text-dim); font-size: 13px; margin: 0; }

h3 { font-size: 12.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.6px;
  color: var(--text-dim); margin: 0 0 12px; }

.stat-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(168px,1fr)); gap: 10px; margin-bottom: 24px; }
.stat-card {
  background: var(--surface); border: 1px solid var(--border-soft); border-radius: var(--r-lg);
  padding: 16px 18px; cursor: pointer; text-align: left; font-family: inherit;
  transition: border-color .15s, background .15s;
}
.stat-card:hover { border-color: var(--gold-line); background: var(--surface-2); }
.stat-num { font-family: var(--mono); font-size: 26px; font-weight: 700; color: var(--text); letter-spacing: -0.5px; }
.stat-label { font-size: 12px; color: var(--text-dim); margin-top: 4px; font-weight: 600; }

.panel { background: var(--surface); border: 1px solid var(--border-soft); border-radius: var(--r-lg); padding: 20px; margin: 16px 0; }
.panel-risk { border-color: rgba(229,72,77,0.3); background: linear-gradient(180deg, rgba(229,72,77,0.06), var(--surface) 60%); }

.risk-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; }
.risk-link {
  display: flex; align-items: center; gap: 9px; width: 100%; text-align: left;
  background: transparent; border: none; padding: 7px 4px; color: var(--text);
  font-family: var(--sans); font-size: 13px; font-weight: 600; cursor: pointer; border-radius: var(--r-sm);
}
.risk-link:hover { background: rgba(229,72,77,0.08); }
.inline-icon { width: 15px; height: 15px; flex-shrink: 0; color: var(--crit); display: flex; }
.inline-icon svg { width: 100%; height: 100%; }

.sevbar-wrap { display: flex; flex-direction: column; gap: 11px; }
.sevbar-row { display: grid; grid-template-columns: 70px 1fr 36px; align-items: center; gap: 12px; }
.sevbar-label { font-size: 12px; color: var(--text-dim); font-weight: 600; }
.sevbar-track { height: 8px; background: var(--bg); border-radius: 4px; overflow: hidden; }
.sevbar-fill { height: 100%; border-radius: 4px; }
.sevbar-num { font-size: 12px; text-align: right; color: var(--text-dim); }

.subtab-row { display: flex; gap: 6px; margin-bottom: 16px; flex-wrap: wrap; }
.subtab-btn {
  padding: 7px 13px; background: var(--surface); border: 1px solid var(--border-soft); border-radius: 999px;
  color: var(--text-dim); cursor: pointer; font-family: var(--sans); font-size: 12.5px; font-weight: 600;
  display: flex; align-items: center; gap: 7px;
}
.subtab-btn .count { font-family: var(--mono); font-size: 11px; color: var(--text-faint); }
.subtab-btn.active { color: var(--gold); border-color: var(--gold-line); background: var(--gold-dim); }
.subtab-btn.active .count { color: var(--gold); }
.subtab-pane { display: none; }
.subtab-pane.active { display: block; }

/* Structured filter chips — clickable status/source/severity filters above a table */
.filter-row { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; flex-wrap: wrap; }
.filter-row-label { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px;
  color: var(--text-faint); margin-right: 2px; }
.filter-chip {
  padding: 5px 11px; background: var(--surface); border: 1px solid var(--border-soft); border-radius: 999px;
  color: var(--text-dim); cursor: pointer; font-family: var(--mono); font-size: 11.5px; font-weight: 600;
  display: flex; align-items: center; gap: 6px; transition: border-color .12s, background .12s, color .12s;
}
.filter-chip:hover { border-color: var(--gold-line); color: var(--text); }
.filter-chip.active { background: var(--gold-dim); border-color: var(--gold-line); color: var(--gold); }
.filter-chip .chip-count { font-size: 10px; opacity: 0.75; }
.filter-chip.st-2xx.active { background: var(--low-bg); border-color: var(--low); color: var(--low); }
.filter-chip.st-3xx.active { background: var(--info-bg); border-color: var(--info); color: var(--info); }
.filter-chip.st-4xx.active { background: var(--med-bg); border-color: var(--med); color: var(--med); }
.filter-chip.st-5xx.active { background: var(--crit-bg); border-color: var(--crit); color: var(--crit); }
.filter-chip.sev-critical.active { background: var(--crit-bg); border-color: var(--crit); color: var(--crit); }
.filter-chip.sev-high.active { background: var(--high-bg); border-color: var(--high); color: var(--high); }
.filter-chip.sev-medium.active { background: var(--med-bg); border-color: var(--med); color: var(--med); }
.filter-chip.sev-low.active { background: var(--low-bg); border-color: var(--low); color: var(--low); }
.filter-chip.sev-info.active { background: var(--info-bg); border-color: var(--info); color: var(--info); }

/* Wraps wide tables so they scroll horizontally on narrow viewports instead of clipping */
.table-scroll { width: 100%; overflow-x: auto; border-radius: var(--r-lg); }
.table-scroll .data-table { min-width: 560px; }


.data-table { width: 100%; border-collapse: collapse; background: var(--surface); border-radius: var(--r-lg); overflow: hidden; border: 1px solid var(--border-soft); }
.data-table th {
  text-align: left; padding: 11px 16px; background: var(--bg-raised); color: var(--text-faint);
  font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.7px; font-weight: 700;
  border-bottom: 1px solid var(--border-soft);
}
.data-table td { padding: 9px 16px; border-bottom: 1px solid var(--border-soft); font-size: 13px; word-break: break-all; }
.data-table tr:last-child td { border-bottom: none; }
.data-table tr:hover td { background: rgba(232,163,61,0.04); }
.data-table tr.danger-row td { background: var(--crit-bg); }

.plain-list {
  list-style: none; margin: 0; padding: 0; max-height: 520px; overflow-y: auto;
  background: var(--surface); border: 1px solid var(--border-soft); border-radius: var(--r-lg);
}
.plain-list li { padding: 10px 16px; border-bottom: 1px solid var(--border-soft); font-size: 12.5px; word-break: break-all; color: var(--text); }
.plain-list li:last-child { border-bottom: none; }
.plain-list li:hover { background: rgba(232,163,61,0.04); }
.plain-list li.empty-row { color: var(--text-faint); font-family: var(--sans); }
.empty-note { color: var(--text-faint); font-size: 13px; }

.chip-wrap { display: flex; flex-wrap: wrap; gap: 7px; }
.chip { background: var(--bg-raised); border: 1px solid var(--border-soft); border-radius: var(--r-sm); padding: 5px 11px; font-size: 12px; color: var(--text); }

.badge {
  display: inline-block; padding: 3px 9px; border-radius: 5px; font-size: 10.5px; font-weight: 700;
  letter-spacing: 0.5px; background: var(--surface-2); color: var(--text-dim); font-family: var(--mono);
}
.badge.ok { background: var(--low-bg); color: var(--low); }
.badge.muted { background: var(--surface-2); color: var(--text-faint); }

.sev-critical { color: var(--crit); } .badge.sev-critical { background: var(--crit-bg); }
.sev-high     { color: var(--high); } .badge.sev-high     { background: var(--high-bg); }
.sev-medium   { color: var(--med); }  .badge.sev-medium   { background: var(--med-bg); }
.sev-low      { color: var(--low); }  .badge.sev-low      { background: var(--low-bg); }
.sev-info     { color: var(--info); } .badge.sev-info     { background: var(--info-bg); }
.sev-unknown  { color: var(--unk); }  .badge.sev-unknown  { background: var(--unk-bg); }
tr.sev-critical-row td { background: rgba(229,72,77,0.05); }
tr.sev-high-row td     { background: rgba(240,136,62,0.04); }

.st-2xx { color: var(--low); font-weight: 700; }
.st-3xx { color: var(--info); font-weight: 700; }
.st-4xx { color: var(--med); font-weight: 700; }
.st-5xx { color: var(--crit); font-weight: 700; }

.alert-box {
  display: flex; gap: 12px; border-radius: var(--r-lg); padding: 16px 18px; margin-bottom: 18px;
}
.alert-box.danger { background: var(--crit-bg); border: 1px solid rgba(229,72,77,0.35); }
.alert-icon { width: 18px; height: 18px; flex-shrink: 0; color: var(--crit); margin-top: 1px; }
.alert-icon svg { width: 100%; height: 100%; }
.alert-box strong { font-size: 13px; }
.alert-box ul { margin: 8px 0 0 18px; font-size: 12.5px; }

.search-wrap { position: relative; margin-bottom: 12px; }
.search-wrap .search-icon { position: absolute; left: 13px; top: 50%; transform: translateY(-50%);
  width: 15px; height: 15px; color: var(--text-faint); pointer-events: none; }
.search-wrap .search-icon svg { width: 100%; height: 100%; }
.search-box {
  width: 100%; padding: 10px 14px 10px 36px; border-radius: var(--r-md); border: 1px solid var(--border-soft);
  background: var(--surface); color: var(--text); font-family: var(--sans); font-size: 13px;
}
.search-box:focus { outline: none; border-color: var(--gold-line); }
.search-box::placeholder { color: var(--text-faint); }

.shot-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px,1fr)); gap: 14px; }
.shot-card { background: var(--surface); border: 1px solid var(--border-soft); border-radius: var(--r-lg); overflow: hidden; }
.shot-card img { width: 100%; height: 158px; object-fit: cover; display: block; background: var(--bg); }
.shot-label { padding: 9px 12px; font-size: 11px; color: var(--text-dim); word-break: break-all; }

.raw-block {
  background: linear-gradient(180deg, rgba(16,20,31,0.95), rgba(8,12,20,0.98)); border: 1px solid var(--border-soft); border-radius: var(--r-md);
  padding: 14px; font-family: var(--mono); font-size: 12px; overflow-x: auto; max-height: 400px; white-space: pre-wrap; word-break: break-all; color: var(--text);
  box-shadow: inset 0 1px 0 rgba(255,255,255,0.03);
}
.json-key { color: #7bdff2; }
.json-string { color: #f5c66b; }
.json-number { color: #86efac; }
.json-literal { color: #f28bb1; }
.source-pill {
  display: inline-block; padding: 2px 8px; border-radius: 999px; background: var(--gold-dim); color: var(--gold);
  font-family: var(--mono); font-size: 10.5px; font-weight: 700; margin-right: 8px;
}

.hidden { display: none !important; }

::-webkit-scrollbar { width: 9px; height: 9px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: var(--border); border-radius: 5px; }
::-webkit-scrollbar-thumb:hover { background: var(--text-faint); }

@media (max-width: 880px) {
  .sidebar { display: none; }
  .view { padding: 16px 14px 84px; }
  .topbar { padding: 10px 14px; }
  .global-search-wrap { width: 100%; }
  .stat-grid { grid-template-columns: repeat(auto-fill, minmax(140px,1fr)); }
  .mobile-nav { display: flex; }
  .table-scroll .data-table { min-width: 480px; }
}

/* Mobile bottom nav — replaces the sidebar's nav role on narrow viewports.
   Hidden by default; shown only inside the 880px breakpoint above. */
.mobile-nav {
  display: none; position: fixed; bottom: 0; left: 0; right: 0; z-index: 60;
  background: var(--bg-raised); border-top: 1px solid var(--border-soft);
  padding: 6px 4px; gap: 2px; overflow-x: auto; -webkit-overflow-scrolling: touch;
}
.mobile-nav-item {
  display: flex; flex-direction: column; align-items: center; gap: 3px; flex: 0 0 auto;
  min-width: 64px; padding: 6px 8px; background: transparent; border: none;
  color: var(--text-faint); font-family: var(--sans); font-size: 9.5px; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.3px; cursor: pointer; border-radius: var(--r-sm);
}
.mobile-nav-item .nav-icon { width: 17px; height: 17px; }
.mobile-nav-item.active { color: var(--gold); }


.export-btn {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 6px 12px; border-radius: var(--r-sm); border: 1px solid var(--border-soft);
  background: var(--surface); color: var(--text-dim); cursor: pointer;
  font-family: var(--sans); font-size: 11px; font-weight: 600;
  transition: background .12s, color .12s;
}
.export-btn:hover { background: var(--surface-2); color: var(--gold); border-color: var(--gold-line); }
.export-actions { display: flex; gap: 8px; margin-bottom: 12px; }
'''

JS = r'''
document.querySelectorAll(".nav-item, .mobile-nav-item").forEach(btn => {
  btn.addEventListener("click", () => activateView(btn.dataset.view));
});
document.querySelectorAll("[data-goto]").forEach(el => {
  el.addEventListener("click", () => activateView(el.dataset.goto));
});
function activateView(viewId) {
  document.querySelectorAll(".nav-item, .mobile-nav-item").forEach(b => b.classList.toggle("active", b.dataset.view === viewId));
  document.querySelectorAll(".view").forEach(v => v.classList.toggle("active", v.id === viewId));
  window.scrollTo({top: 0, behavior: "instant"});
}

document.querySelectorAll(".subtab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    const group = btn.closest(".subtab-row");
    group.querySelectorAll(".subtab-btn").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    const pane = document.getElementById(btn.dataset.subtab);
    pane.parentElement.querySelectorAll(".subtab-pane").forEach(p => p.classList.remove("active"));
    pane.classList.add("active");
  });
});

function filterRows(input, getRows) {
  const q = input.value.toLowerCase();
  getRows().forEach(row => {
    row.classList.toggle("hidden", !row.textContent.toLowerCase().includes(q));
  });
}
document.querySelectorAll(".search-box[data-filter-table]").forEach(input => {
  const table = document.getElementById(input.dataset.filterTable);
  input.addEventListener("input", () => filterRows(input, () => table.querySelectorAll("tbody tr")));
});
document.querySelectorAll(".search-box[data-filter-list]").forEach(input => {
  const list = document.getElementById(input.dataset.filterList);
  input.addEventListener("input", () => filterRows(input, () => list.querySelectorAll("li")));
});

const globalSearch = document.getElementById("global-search");
if (globalSearch) {
  globalSearch.addEventListener("input", () => {
    const q = globalSearch.value.toLowerCase().trim();
    document.querySelectorAll(".searchable").forEach(container => {
      const rows = container.matches("table") ? container.querySelectorAll("tbody tr") : container.querySelectorAll("li");
      rows.forEach(row => {
        row.classList.toggle("hidden", q !== "" && !row.textContent.toLowerCase().includes(q));
      });
    });
  });
}

// ── Structured filter chips (status code / source tool / severity) ──────
// Each chip carries data-target (table id), data-filter-field (the row's
// data-* attribute to match), and data-filter-value ("" means "All").
// Multiple chip groups can apply to the same table at once (e.g. a status
// filter AND a source filter); a row stays visible only while it satisfies
// every active group, and the free-text search box on the same table.
const activeChipFilters = {}; // tableId -> { field: value }

function applyChipFilters(tableId) {
  const table = document.getElementById(tableId);
  if (!table) return;
  const filters = activeChipFilters[tableId] || {};
  const searchInput = document.querySelector(`.search-box[data-filter-table="${tableId}"]`);
  const q = searchInput ? searchInput.value.toLowerCase() : "";
  table.querySelectorAll("tbody tr").forEach(row => {
    let visible = true;
    for (const field in filters) {
      const want = filters[field];
      if (want && row.dataset[field] !== want) { visible = false; break; }
    }
    if (visible && q && !row.textContent.toLowerCase().includes(q)) visible = false;
    row.classList.toggle("hidden", !visible);
  });
}

document.querySelectorAll(".filter-chip").forEach(chip => {
  chip.addEventListener("click", () => {
    const tableId = chip.dataset.target;
    const field = chip.dataset.filterField;
    const value = chip.dataset.filterValue;
    const group = chip.dataset.chipGroup;

    document.querySelectorAll(`.filter-chip[data-chip-group="${group}"]`).forEach(c => c.classList.remove("active"));
    chip.classList.add("active");

    if (!activeChipFilters[tableId]) activeChipFilters[tableId] = {};
    activeChipFilters[tableId][field] = value;
    applyChipFilters(tableId);
  });
});

// Re-apply chip filters when the free-text search box for the same table changes,
// so search and chip filters compose instead of one undoing the other.
document.querySelectorAll(".search-box[data-filter-table]").forEach(input => {
  const tableId = input.dataset.filterTable;
  if (document.querySelectorAll(`.filter-chip[data-target="${tableId}"]`).length) {
    input.addEventListener("input", () => applyChipFilters(tableId));
  }
});
'''


# ──────────────────────────────────────────────────────────────────────────
#  TOP-LEVEL RENDER
# ──────────────────────────────────────────────────────────────────────────

def render_html(domain, output_dir, data, stats, generated_at, embed_screenshots=False):
    nav_items = [
        ("overview", "Overview", "overview", None),
        ("subdomains", "Subdomains", "subdomains", stats["subdomains"]),
        ("urls", "URLs", "urls", stats["urls"]),
        ("js", "JS analysis", "js", stats["js_files"]),
        ("api", "API endpoints", "api", stats["api_endpoints"] + stats.get("jwt_findings", 0) + stats.get("realtime_endpoints", 0)),
        ("headers", "Headers & GraphQL", "headers", stats.get("security_header_findings", 0) + stats.get("cookie_issues", 0) + stats.get("cache_findings", 0)),
        ("dirs", "Directories", "dirs", len(data["dirsearch"])),
        ("vulns", "Vulnerabilities", "vulns", stats["nuclei_total"]),
        ("secrets", "Secrets", "secrets", stats["github_secrets"] + stats["aws"]),
        ("intel", "Intel", "intel", stats["open_ports"] + stats.get("origin_checks", 0) + stats.get("tls_findings", 0)),
        ("screenshots", "Screenshots", "screenshots", stats["screenshots"]),
        ("info", "Raw dumps", "info", len(data["info_files"])),
    ]

    views = [
        ("overview", section_overview(stats, data, domain)),
        ("subdomains", section_subdomains(data)),
        ("urls", section_urls(data)),
        ("js", section_js_enhanced(data)),
        ("api", section_api(data, stats)),
        ("headers", section_headers(data, stats)),
        ("dirs", section_dirs(data)),
        ("vulns", section_vulns(data)),
        ("secrets", section_secrets(data)),
        ("intel", section_intel(data)),
        ("screenshots", section_screenshots(data, output_dir, embed_screenshots)),
        ("info", section_info(data)),
    ]

    nav_html = "\n".join(
        f'''<button class="nav-item{" active" if i == 0 else ""}" data-view="{vid}">
              {icon(ic)}<span>{esc(label)}</span>
              {f'<span class="count-pill">{count}</span>' if count is not None and count != 0 else (f'<span class="count-pill count-pill-empty">—</span>' if count == 0 else '')}
            </button>'''
        for i, (vid, label, ic, count) in enumerate(nav_items)
    )

    mobile_nav_html = "\n".join(
        f'''<button class="mobile-nav-item{" active" if i == 0 else ""}" data-view="{vid}">
              {icon(ic)}<span>{esc(label.split(" ")[0])}</span>
            </button>'''
        for i, (vid, label, ic, count) in enumerate(nav_items)
    )

    view_html = "\n".join(
        f'<div class="view{" active" if i == 0 else ""}" id="{vid}">{content}</div>'
        for i, (vid, content) in enumerate(views)
    )

    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Eagle Eye — {esc(domain)}</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%238be9fd' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M22 12A10 10 0 0 0 12 2a10 10 0 0 0-10 10'/%3E%3Cpath d='M12 12m-3 0a3 3 0 1 0 6 0 3 3 0 1 0-6 0' fill='%23ff5555' stroke='%23ff5555'/%3E%3C/svg%3E">
<style>{CSS}</style>
</head>
<body>
<div class="shell">
  <aside class="sidebar">
    <div class="brand">
      <div class="brand-mark">{ICONS["logo"]}</div>
      <div class="brand-text">
        <span class="brand-name">EAGLE <em>EYE</em></span>
        <span class="brand-tag">Recon Dashboard</span>
      </div>
    </div>
    <nav class="nav">
      {nav_html}
    </nav>
    <div class="sidebar-foot">
      <span class="scan-dot"></span>Last updated {esc(generated_at)}
    </div>
  </aside>

  <main class="main">
    <div class="topbar">
      <div class="global-search-wrap">
        {icon("search","search-icon")}
        <input id="global-search" class="global-search" placeholder="Search all findings">
      </div>
    </div>
    {view_html}
  </main>
</div>
<nav class="mobile-nav">
  {mobile_nav_html}
</nav>
<script>{JS}</script>
</body>
</html>'''
