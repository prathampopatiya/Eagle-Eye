#!/usr/bin/env python3
"""
Eagle Eye — HTML Report Generator
======================================
Walks a recon.sh OUTPUT_DIR and builds one self-contained, searchable
HTML dashboard (report.html) out of every tool's output files.

Usage:
    python3 gen_report.py <OUTPUT_DIR> [-o report.html]

Example:
    python3 gen_report.py ~/Recon/workflows/MyTarget -o myтarget_report.html

This does NOT run any scans. It only reads files recon.sh already wrote.
Safe to re-run any time — e.g. in a loop while recon.sh is still scanning:
    watch -n 30 python3 gen_report.py ~/Recon/workflows/MyTarget
"""
import argparse
import html
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

# ──────────────────────────────────────────────────────────────────────────
#  HELPERS
# ──────────────────────────────────────────────────────────────────────────

ANSI_RE = re.compile(r'\x1b\[[0-9;]*[a-zA-Z]')


def strip_ansi(s: str) -> str:
    """Remove ANSI escape codes from a string."""
    return ANSI_RE.sub('', s)


def read_lines(path: Path):
    """Read a text file, return non-empty stripped lines with ANSI codes removed. Never raises."""
    try:
        if not path.is_file() or path.stat().st_size == 0:
            return []
        with open(path, "r", errors="ignore") as f:
            return [strip_ansi(l.strip()) for l in f if l.strip()]
    except Exception:
        return []


def read_text(path: Path):
    """Read a text file contents with ANSI codes removed."""
    try:
        if not path.is_file() or path.stat().st_size == 0:
            return ""
        with open(path, "r", errors="ignore") as f:
            return strip_ansi(f.read())
    except Exception:
        return ""


def read_json(path: Path, default=None):
    try:
        if not path.is_file() or path.stat().st_size == 0:
            return default
        with open(path, "r", errors="ignore") as f:
            return json.load(f)
    except Exception:
        return default


def mtime_str(path: Path):
    try:
        return datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return "—"


def first_status_code(line: str):
    """Pull a leading 3-digit HTTP status code out of dirsearch/httpx style lines."""
    m = re.search(r"\b([1-5]\d{2})\b", line)
    return m.group(1) if m else None


def parse_live_host_line(line: str):
    """Parse a live host line into host/status/source fields."""
    raw = strip_ansi(line).strip()
    if not raw:
        return {"host": "", "status": None, "source": "live", "raw": raw}

    status = None
    if re.search(r"\b([1-5]\d{2})\b", raw):
        status = re.search(r"\b([1-5]\d{2})\b", raw).group(1)

    host = raw
    if re.search(r"https?://", raw):
        host_match = re.search(r"https?://([^/\s]+)", raw)
        host = host_match.group(1) if host_match else raw
    else:
        host = re.split(r"\s+", raw)[0]

    host = host.strip("[]")
    if host.startswith("http://") or host.startswith("https://"):
        host = host.split("//", 1)[1].split("/", 1)[0]
    source = "httpx" if status or "httpx" in raw.lower() else "live"
    return {"host": host, "status": status, "source": source, "raw": raw}


def parse_linkfinder_line(line: str):
    """Parse a LinkFinder style line into a source -> discovered link mapping."""
    raw = strip_ansi(line).strip()
    if not raw:
        return {"source": "", "link": "", "raw": raw}

    if " -> " in raw:
        source, link = raw.split(" -> ", 1)
    elif " => " in raw:
        source, link = raw.split(" => ", 1)
    elif " | " in raw:
        source, link = raw.split(" | ", 1)
    else:
        source = "unknown"
        link = raw

    return {"source": source.strip(), "link": link.strip(), "raw": raw}


def parse_feroxbuster_json(payload, target: str):
    """Extract directory discovery results from feroxbuster JSON output."""
    results = []
    if not payload:
        return results

    if isinstance(payload, dict):
        entries = payload.get("results") or payload.get("data") or []
    elif isinstance(payload, list):
        entries = payload
    else:
        return results

    for item in entries:
        if not isinstance(item, dict):
            continue
        url = item.get("url") or item.get("path") or ""
        if url and not re.match(r"https?://", url):
            url = f"https://{target}{url if url.startswith('/') else '/' + url}"
        status = item.get("status") or item.get("status_code") or item.get("statusCode")
        method = item.get("method") or "GET"
        results.append({
            "target": target,
            "url": url,
            "status": str(status) if status is not None else None,
            "method": method,
            "source": "feroxbuster",
        })
    return results


NUCLEI_SEVERITY_RE = re.compile(r"\[(critical|high|medium|low|info|unknown)\]", re.IGNORECASE)


def parse_nuclei_line(line: str):
    """
    nuclei default -o text format looks like:
    [template-id] [protocol] [severity] target [extra]
    e.g. [CVE-2021-12345] [http] [critical] https://target.com/path
    """
    parts = re.findall(r"\[([^\]]*)\]", line)
    severity = "unknown"
    for p in parts:
        if p.lower() in ("critical", "high", "medium", "low", "info", "unknown"):
            severity = p.lower()
    template = parts[0] if parts else "unknown-template"
    # whatever is left after stripping bracketed groups is usually the matched URL
    rest = re.sub(r"\[[^\]]*\]\s*", "", line).strip()
    return {"template": template, "severity": severity, "target": rest or line, "raw": line}


def parse_dns_line(line: str):
    """
    Parse a dnsx output line into structured fields.
    Format: 'hostname [TYPE] [VALUE]' or 'hostname [TYPE] [VALUE] [VALUE2]'
    """
    parts = re.findall(r'\[([^\]]*)\]', line)
    host = re.split(r'\s*\[', line)[0].strip()
    rtype = parts[0] if len(parts) >= 1 else "—"
    value = parts[1] if len(parts) >= 2 else "—"
    return {"host": host, "type": rtype, "value": value}


def parse_apidoc_line(line: str):
    """
    Parse a module_apidocs output line: 'https://host/path [200]'
    """
    m = re.match(r"^(\S+)\s*\[(\d{3})\]\s*$", line.strip())
    if m:
        return {"url": m.group(1), "status": m.group(2), "raw": line}
    return {"url": line.strip(), "status": None, "raw": line}


def parse_graphql_line(line: str):
    """
    Parse a module_apidocs GraphQL introspection line:
    'https://host/graphql -> introspection ENABLED (schema types exposed)'
    'https://host/graphql -> GraphQL endpoint confirmed, introspection appears disabled'
    """
    raw = line.strip()
    if " -> " not in raw:
        return {"url": raw, "enabled": None, "detail": "", "raw": raw}
    url, detail = raw.split(" -> ", 1)
    enabled = "enabled" in detail.lower()
    return {"url": url.strip(), "enabled": enabled, "detail": detail.strip(), "raw": raw}


def parse_headers_line(line: str):
    """
    Parse a module_headers output line. Two shapes:
    'host -> missing: X-Frame-Options,Content-Security-Policy'
    'host [cookie] missing-Secure,missing-HttpOnly'
    """
    raw = line.strip()
    if " -> missing: " in raw:
        host, rest = raw.split(" -> missing: ", 1)
        return {"host": host.strip(), "kind": "header", "issues": [i.strip() for i in rest.split(",") if i.strip()], "raw": raw}
    m = re.match(r"^(\S+)\s*\[cookie\]\s*(.+)$", raw)
    if m:
        return {"host": m.group(1), "kind": "cookie", "issues": [i.strip() for i in m.group(2).split(",") if i.strip()], "raw": raw}
    return {"host": raw, "kind": "other", "issues": [], "raw": raw}


def classify_api_endpoint(endpoint: str):
    """Classify an API endpoint by its likely function."""
    ep = endpoint.lower()
    if any(k in ep for k in ('/auth', '/login', '/oauth', '/token', '/session', '/sso')):
        return "auth"
    if any(k in ep for k in ('/user', '/account', '/profile', '/register', '/signup')):
        return "user"
    if any(k in ep for k in ('/admin', '/manage', '/dashboard', '/internal', '/private')):
        return "admin"
    if any(k in ep for k in ('/upload', '/file', '/media', '/asset', '/image')):
        return "file"
    if any(k in ep for k in ('/graphql', '/gql')):
        return "graphql"
    if any(k in ep for k in ('/webhook', '/callback', '/notify', '/event')):
        return "webhook"
    if any(k in ep for k in ('/search', '/query', '/filter', '/find')):
        return "search"
    if any(k in ep for k in ('/swagger', '/openapi', '/docs', '/api-docs')):
        return "docs"
    if any(k in ep for k in ('/pay', '/billing', '/invoice', '/checkout', '/stripe')):
        return "payment"
    return "other"


# ──────────────────────────────────────────────────────────────────────────
#  COLLECTORS — one per data category, all tolerant of missing files
# ──────────────────────────────────────────────────────────────────────────

def collect(output_dir: Path):
    d = output_dir
    data = {}

    sub_path = d / "subdomains"
    ip_path = d / "ips"
    url_path = d / "urls"
    js_path = d / "js"
    info_path = d / "info"
    cors_path = d / "cors"
    dns_path = d / "dns"
    waf_path = d / "waf"
    screenshot_path = d / "screenshots"
    directory_path = d / "directory"
    aws_path = d / "aws"
    github_path = d / "github"
    vhost_path = d / "vhost"
    scanners_path = d / "automation_scanners"
    intel_path = d / "intel"
    vuln_path = url_path / "vulnerable"
    api_path = d / "api"
    js_analysis_path = js_path / "analysis"
    headers_path = d / "headers"

    # ── Subdomains ──────────────────────────────────────────────────────
    final_subs = read_lines(sub_path / "final-subdomains.txt")
    live_hosts = read_lines(sub_path / "live-hosts.txt")
    live_details = [parse_live_host_line(h) for h in live_hosts]
    live_set = {h.rstrip("/") for h in [d["host"] for d in live_details if d["host"]]}
    takeover = read_lines(sub_path / "final-takeover.txt")

    sub_rows = []
    for s in sorted(set(final_subs)):
        parsed_live = next((d for d in live_details if d["host"] == s), None)
        is_live = bool(parsed_live) or any(s in h for h in live_set) or f"://{s}" in " ".join(live_set)
        sub_rows.append({"host": s, "live": is_live, "status": parsed_live["status"] if parsed_live else None})
    data["subdomains"] = sub_rows
    data["takeover"] = takeover
    data["live_hosts_detail"] = live_details

    # ── IPs ─────────────────────────────────────────────────────────────
    data["ips"] = sorted(set(read_lines(ip_path / "final-ips.txt")))

    # ── Live hosts detail (httpx raw line may include status/tech) ─────
    data["live_hosts_raw"] = live_hosts

    # ── URLs ────────────────────────────────────────────────────────────
    data["urls"] = read_lines(url_path / "final-urls.txt")
    data["broken_links"] = read_lines(url_path / "broken-links.txt")
    data["params"] = read_lines(url_path / "final-params.txt")
    raw_api_docs = read_lines(d / "api" / "api-docs.txt")
    data["api_docs"] = [parse_apidoc_line(l) for l in raw_api_docs]
    data["debug_params"] = read_lines(url_path / "debug-params.txt")
    data["tech_fingerprints"] = read_lines(info_path / "tech-detect.txt")
    data["cache_analysis"] = read_lines(headers_path / "cache-analysis.txt")
    data["service_workers"] = read_lines(headers_path / "service-workers.txt")
    data["redirect_smoke"] = read_lines(vuln_path / "redirect" / "open-redirect-smoke.txt")
    data["traversal_smoke"] = read_lines(vuln_path / "lfi" / "traversal-smoke.txt")

    # ── GraphQL introspection ────────────────────────────────────────────
    raw_graphql = read_lines(api_path / "graphql-introspection.txt")
    data["graphql_introspection"] = [parse_graphql_line(l) for l in raw_graphql]

    # ── Security headers / cookie scope ─────────────────────────────────
    raw_headers = read_lines(d / "headers" / "security-headers.txt")
    parsed_headers = [parse_headers_line(l) for l in raw_headers]
    data["security_headers"] = [h for h in parsed_headers if h["kind"] == "header"]
    data["cookie_issues"] = [h for h in parsed_headers if h["kind"] == "cookie"]

    # ── JS files ────────────────────────────────────────────────────────
    data["js_files"] = sorted(set(read_lines(js_path / "final-js.txt")))

    # ── JS analysis — secrets found in JS files ─────────────────────────
    data["js_secrets"] = read_lines(js_analysis_path / "js-secrets-found.txt")

    # ── Secrets module output (--secrets) ────────────────────────────────
    secrets_path = d / "secrets"
    def _parse_sourced(raw_lines):
        """Parse [TYPE] [SOURCE: x:y] match lines into structured dicts."""
        out = []
        for l in raw_lines:
            m = re.match(r'\[([A-Z0-9_-]+)\]\s*\[SOURCE:\s*([^\]]+)\]\s*(.*)', l)
            if m:
                out.append({'type': m.group(1), 'source': m.group(2).strip(), 'match': m.group(3).strip()})
            else:
                out.append({'type': 'SECRET', 'source': '', 'match': l})
        return out
    data["exposed_secrets"]    = _parse_sourced(read_lines(secrets_path / "hardcoded-keys.txt"))
    data["exposed_files"]      = _parse_sourced(read_lines(secrets_path / "exposed-files.txt"))
    data["oauth_leaks"]        = read_lines(secrets_path / "oauth-leaks.txt")
    data["internal_ips_leak"]  = read_lines(secrets_path / "internal-ips.txt")
    data["metadata_refs"]      = read_lines(secrets_path / "metadata-references.txt")
    data["secrets_summary"]    = read_text(secrets_path / "SUMMARY.txt")

    # ── JS analysis — words extracted ───────────────────────────────────
    data["js_words"] = read_lines(js_path / "js-words.txt")

    # ── JS analysis — LinkFinder output ─────────────────────────────────
    raw_linkfinder = read_lines(js_path / "linkfinder-output.txt")
    parsed_linkfinder = [parse_linkfinder_line(line) for line in raw_linkfinder if parse_linkfinder_line(line)["link"]]
    linkfinder_map = {}
    for item in parsed_linkfinder:
        linkfinder_map.setdefault(item["source"], []).append(item["link"])
    data["linkfinder_output"] = parsed_linkfinder
    data["linkfinder_map"] = linkfinder_map
    data["linkfinder_raw"] = raw_linkfinder

    # ── API endpoints ──────────────────────────────────────────────────
    all_endpoints = read_lines(api_path / "all-endpoints.txt")
    endpoints_from_js = read_lines(api_path / "endpoints-from-js.txt")
    endpoints_from_urls = read_lines(api_path / "endpoints-from-urls.txt")
    endpoints_from_lf = read_lines(api_path / "endpoints-from-linkfinder.txt")

    # Classify endpoints
    classified = []
    for ep in all_endpoints:
        classified.append({
            "endpoint": ep,
            "category": classify_api_endpoint(ep),
        })
    data["api_endpoints"] = classified
    data["api_sources"] = {
        "from_js": endpoints_from_js,
        "from_urls": endpoints_from_urls,
        "from_linkfinder": endpoints_from_lf,
    }
    data["jwt_findings"] = read_lines(api_path / "jwt-findings.txt")
    data["realtime_endpoints"] = read_lines(api_path / "realtime-endpoints.txt")

    # ── Vulnerable-pattern URLs (gf patterns: ssrf/sqli/xss/lfi/idor/redirect/rce) ──
    gf_patterns = {}
    if vuln_path.is_dir():
        for pat_dir in sorted(vuln_path.iterdir()):
            if pat_dir.is_dir():
                lines = read_lines(pat_dir / "urls.txt")
                if lines:
                    gf_patterns[pat_dir.name] = lines
    data["gf_patterns"] = gf_patterns

    # 403 bypass results live in vuln/denied/bypass.txt
    data["bypass403"] = read_lines(vuln_path / "denied" / "bypass.txt")

    # ── CORS ────────────────────────────────────────────────────────────
    cors_lines = read_lines(cors_path / "final-cors.txt")
    cors_flagged = [l for l in cors_lines if re.search(r"(wildcard|origin.*null|http://)", l, re.I)]
    data["cors"] = {"all": cors_lines, "flagged": cors_flagged}

    # ── DNS ─────────────────────────────────────────────────────────────
    raw_dns = read_lines(dns_path / "final-dns.txt")
    data["dns_raw"] = raw_dns
    data["dns"] = [parse_dns_line(line) for line in raw_dns]

    # ── WAF ─────────────────────────────────────────────────────────────
    data["waf"] = read_lines(waf_path / "final-wafs.txt")

    # ── Vhosts ──────────────────────────────────────────────────────────
    data["vhosts"] = read_lines(vhost_path / "final-vhosts.txt")

    # ── Directory fuzzing (dirsearch + feroxbuster + ffuf reports) ─────
    dir_results = []
    dsearch_dir = directory_path / "dirsearch"
    if dsearch_dir.is_dir():
        for f in sorted(dsearch_dir.glob("*.txt")):
            target = f.stem
            for line in read_lines(f):
                code = first_status_code(line)
                dir_results.append({"target": target, "line": line, "status": code, "source": "dirsearch"})

    ferox_dir = directory_path / "feroxbuster"
    if ferox_dir.is_dir():
        for f in sorted(ferox_dir.glob("*.json")):
            target = f.stem
            payload = read_json(f, {})
            for item in parse_feroxbuster_json(payload, target):
                dir_results.append({
                    "target": target,
                    "line": item["url"],
                    "status": item["status"],
                    "source": item["source"],
                })

    for f in sorted(directory_path.glob("ffuf-*.json")):
        target = f.name[len("ffuf-"): -5]
        payload = read_json(f, {})
        if isinstance(payload, dict) and isinstance(payload.get("results"), list):
            for item in payload["results"]:
                if isinstance(item, dict):
                    url = item.get("url") or item.get("input") or ""
                    status = item.get("status") or item.get("status_code")
                    dir_results.append({"target": target, "line": url, "status": str(status) if status is not None else None, "source": "ffuf"})

    data["dirsearch"] = dir_results
    data["final_dirs"] = read_lines(directory_path / "final-directories.txt")

    # ── AWS S3 buckets ──────────────────────────────────────────────────
    aws_findings = []
    if aws_path.is_dir():
        for f in sorted(aws_path.glob("*")):
            if f.is_file():
                aws_findings.extend(read_lines(f))
    data["aws"] = aws_findings

    # ── GitHub secrets / dvcs exposure ──────────────────────────────────
    github_secrets = []
    secrets_dir = github_path / "secrets"
    if secrets_dir.is_dir():
        for f in sorted(secrets_dir.glob("*")):
            if f.is_file():
                github_secrets.extend(read_lines(f))
    dvcs_findings = []
    dvcs_dir = github_path / "dvcs"
    if dvcs_dir.is_dir():
        for f in sorted(dvcs_dir.glob("*")):
            if f.is_file():
                dvcs_findings.extend(read_lines(f))
    data["github_secrets"] = github_secrets
    data["dvcs"] = dvcs_findings

    # ── Screenshots ─────────────────────────────────────────────────────
    shots = []
    if screenshot_path.is_dir():
        for f in sorted(screenshot_path.rglob("*")):
            if f.suffix.lower() in (".png", ".jpg", ".jpeg") and f.is_file():
                shots.append(str(f))
    data["screenshots"] = shots

    # ── Nuclei results ───────────────────────────────────────────────────
    nuclei_findings = []
    nuclei_file = scanners_path / "nuclei-results.txt"
    for line in read_lines(nuclei_file):
        nuclei_findings.append(parse_nuclei_line(line))
    # passive loop also drops timestamped nuclei files — merge those too
    if scanners_path.is_dir():
        for f in sorted(scanners_path.glob("passive-*.txt")):
            for line in read_lines(f):
                nuclei_findings.append(parse_nuclei_line(line))
    data["nuclei"] = nuclei_findings

    # ── Other scanners (struts, joomscan, wpscan, bfac, changeme) ───────
    other_scanners = {}
    if scanners_path.is_dir():
        skip_names = {"nuclei-results.txt"}
        for f in sorted(scanners_path.glob("*.txt")):
            if f.name in skip_names or f.name.startswith("passive-"):
                continue
            lines = read_lines(f)
            if lines:
                other_scanners[f.name] = lines
    data["other_scanners"] = other_scanners

    # ── Intel: Shodan / Censys ──────────────────────────────────────────
    shodan_out = intel_path / "shodan"
    censys_out = intel_path / "censys"
    data["shodan_cves"] = read_lines(shodan_out / "cves.txt")
    data["shodan_domain_info"] = read_json(shodan_out / "domain-info.json")
    data["open_ports"] = read_lines(intel_path / "all-open-ports.txt")
    data["origin_checks"] = read_lines(intel_path / "origin" / "origin-direct-checks.txt")
    data["origin_candidates"] = read_lines(intel_path / "origin" / "origin-candidates.txt")
    data["tls_findings"] = read_lines(intel_path / "tls" / "tls-findings.txt")

    # gather any extra shodan/censys json/text artifacts for raw display
    shodan_extra = {}
    if shodan_out.is_dir():
        for f in sorted(shodan_out.glob("*")):
            if f.is_file() and f.name not in ("cves.txt", "domain-info.json"):
                content = read_text(f)
                if content:
                    shodan_extra[f.name] = content[:20000]
    data["shodan_extra"] = shodan_extra

    censys_extra = {}
    if censys_out.is_dir():
        for f in sorted(censys_out.glob("*")):
            if f.is_file():
                content = read_text(f)
                if content:
                    censys_extra[f.name] = content[:20000]
    data["censys_extra"] = censys_extra

    # ── WHOIS / ASN / info dumps (just list files, show on demand) ─────
    info_files = []
    if info_path.is_dir():
        for f in sorted(info_path.rglob("*")):
            if f.is_file() and f.stat().st_size > 0:
                info_files.append({
                    "rel": str(f.relative_to(info_path)),
                    "path": str(f),
                    "size": f.stat().st_size,
                })
    data["info_files"] = info_files

    return data


# ──────────────────────────────────────────────────────────────────────────
#  STATS
# ──────────────────────────────────────────────────────────────────────────

def severity_counts(nuclei_findings):
    order = ["critical", "high", "medium", "low", "info", "unknown"]
    counts = {k: 0 for k in order}
    for f in nuclei_findings:
        sev = f["severity"] if f["severity"] in counts else "unknown"
        counts[sev] += 1
    return counts


def build_stats(data):
    sev = severity_counts(data["nuclei"])

    # Count API endpoint categories
    api_categories = {}
    for ep in data["api_endpoints"]:
        cat = ep["category"]
        api_categories[cat] = api_categories.get(cat, 0) + 1

    return {
        "subdomains": len(data["subdomains"]),
        "live_hosts": sum(1 for s in data["subdomains"] if s["live"]) or len(data["live_hosts_raw"]),
        "ips": len(data["ips"]),
        "urls": len(data["urls"]),
        "js_files": len(data["js_files"]),
        "params": len(data["params"]),
        "open_ports": len(data["open_ports"]),
        "screenshots": len(data["screenshots"]),
        "nuclei_total": len(data["nuclei"]),
        "nuclei_critical": sev["critical"],
        "nuclei_high": sev["high"],
        "nuclei_medium": sev["medium"],
        "nuclei_low": sev["low"],
        "nuclei_info": sev["info"],
        "takeover": len(data["takeover"]),
        "cors_flagged": len(data["cors"]["flagged"]),
        "aws": len(data["aws"]),
        "github_secrets": len(data["github_secrets"]),
        "dvcs": len(data["dvcs"]),
        "bypass403": len(data["bypass403"]),
        "shodan_cves": len(data["shodan_cves"]),
        "gf_total": sum(len(v) for v in data["gf_patterns"].values()),
        # New stats
        "api_endpoints": len(data["api_endpoints"]),
        "api_categories": api_categories,
        "js_secrets": len(data.get("js_secrets", [])),
        "exposed_secrets": len(data.get("exposed_secrets", [])),
        "exposed_files_count": len(data.get("exposed_files", [])),
        "oauth_leaks": len(data.get("oauth_leaks", [])),
        "internal_ips_leak": len(data.get("internal_ips_leak", [])),
        "total_secrets": len(data.get("exposed_secrets", [])) + len(data.get("exposed_files", [])) + len(data.get("js_secrets", [])),
        "linkfinder_entries": len(data.get("linkfinder_output", [])),
        "api_docs": len(data.get("api_docs", [])),
        "graphql_introspection_open": sum(1 for g in data.get("graphql_introspection", []) if g["enabled"]),
        "graphql_endpoints": len(data.get("graphql_introspection", [])),
        "security_header_findings": len(data.get("security_headers", [])),
        "cookie_issues": len(data.get("cookie_issues", [])),
        "debug_params": len(data.get("debug_params", [])),
        "tech_fingerprints": len(data.get("tech_fingerprints", [])),
        "cache_findings": len(data.get("cache_analysis", [])) + len(data.get("service_workers", [])),
        "origin_checks": len(data.get("origin_checks", [])),
        "jwt_findings": len(data.get("jwt_findings", [])),
        "realtime_endpoints": len(data.get("realtime_endpoints", [])),
        "redirect_smoke": len(data.get("redirect_smoke", [])),
        "traversal_smoke": len(data.get("traversal_smoke", [])),
        "tls_findings": len(data.get("tls_findings", [])),
    }


# ──────────────────────────────────────────────────────────────────────────
#  MAIN
# ──────────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(description="Generate an HTML recon dashboard from recon.sh output.")
    ap.add_argument("output_dir", help="Path to recon.sh OUTPUT_DIR (the -o / company workflow folder)")
    ap.add_argument("-o", "--out", default="report.html", help="Path to write the HTML report (default: report.html)")
    ap.add_argument("--embed-screenshots", action="store_true",
                     help="Base64-embed screenshots into the HTML (portable single file, but larger). "
                          "Default: link to screenshot files on disk (smaller, needs files alongside report).")
    args = ap.parse_args()

    out_dir = Path(args.output_dir).expanduser().resolve()
    if not out_dir.is_dir():
        print(f"[!] Not a directory: {out_dir}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Scanning recon output: {out_dir}")
    data = collect(out_dir)
    stats = build_stats(data)

    print(f"[*] Found: {stats['subdomains']} subdomains, {stats['urls']} urls, "
          f"{stats['nuclei_total']} nuclei findings, {stats['screenshots']} screenshots, "
          f"{stats['api_endpoints']} API endpoints, {stats['js_secrets']} JS secrets")

    from render import render_html  # local module, see render.py
    html_out = render_html(
        domain=out_dir.name,
        output_dir=out_dir,
        data=data,
        stats=stats,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        embed_screenshots=args.embed_screenshots,
    )

    out_path = Path(args.out).expanduser().resolve()
    out_path.write_text(html_out, encoding="utf-8")
    print(f"[+] Report written to: {out_path}")
    print(f"[+] Open it in a browser: file://{out_path}")


if __name__ == "__main__":
    main()
