# Recon HTML Dashboard — for PRATHAM RECON (recon.sh)

Turns your `recon.sh` output folder into one searchable HTML dashboard, so you
stop grepping through 15 different tool output formats by hand.

This does **not** run any scans and does **not** touch your existing `recon.sh`.
It only reads the files `recon.sh` already writes, then builds a report.

## Files

- `gen_report.py` — the generator. Walks your OUTPUT_DIR, parses every tool's
  output format (nuclei, dirsearch, gowitness/aquatone screenshots, gf
  patterns, Shodan/Censys JSON, CORS, takeover, WAF, etc.) and writes one
  `report.html`.
- `render.py` — HTML/CSS/JS templates used by `gen_report.py`. Keep it next
  to `gen_report.py`.
- `report.sh` — convenience wrapper (generate, optionally open in browser,
  optionally auto-refresh every 20s while a scan is still running).

No third-party packages required — pure Python 3 standard library.

## Usage

```bash
# Direct
python3 gen_report.py ~/Recon/workflows/MyTarget -o myT_report.html

# Wrapper (recommended) — also opens it in your default browser
./report.sh ~/Recon/workflows/MyTarget --open

# Fully portable single file (screenshots embedded as base64, larger file,
# can be emailed / moved anywhere without bringing the OUTPUT_DIR along)
./report.sh ~/Recon/workflows/MyTarget --embed -o myT_report.html

# Live mode — regenerate every 20s while recon.sh is still scanning in
# another terminal, so the dashboard fills in as modules finish
./report.sh ~/Recon/workflows/MyTarget --watch
```

By default (without `--embed`) the report links to screenshot files on disk
using relative paths, so keep `report.html` sitting next to (or able to
reach) the `screenshots/` folder inside your OUTPUT_DIR. Easiest: just run
`report.sh` so it drops `report.html` in your current directory and use
`--embed` if you want to move the file elsewhere.

## What's in the dashboard

| Tab | Source files |
|---|---|
| **Overview** | All stats + nuclei severity bar chart |
| **Subdomains** | `subdomains/final-subdomains.txt`, `live-hosts.txt`, `final-takeover.txt`, `ips/final-ips.txt`, `vhost/final-vhosts.txt`, `dns/final-dns.txt`, `waf/final-wafs.txt` |
| **URLs** | `urls/final-urls.txt`, `final-params.txt`, `broken-links.txt`, `api/api-docs.txt`, `urls/debug-params.txt`, `info/tech-detect.txt`, `headers/cache-analysis.txt`, `headers/service-workers.txt` |
| **JS Files** | `js/final-js.txt`, `js/analysis/js-secrets-found.txt`, `js/linkfinder-output.txt` |
| **API endpoints** | `api/all-endpoints.txt`, `api/endpoints-from-*.txt`, `api/jwt-findings.txt`, `api/realtime-endpoints.txt`, `api/graphql-introspection.txt` |
| **Headers & GraphQL** | `headers/security-headers.txt`, `api/graphql-introspection.txt` |
| **Directories** | `directory/dirsearch/*.txt` (color-coded by HTTP status), `final-directories.txt` |
| **Vulnerabilities** | `automation_scanners/nuclei-results.txt` (parsed & severity-colored), `urls/vulnerable/{ssrf,sqli,xss,lfi,idor,redirect,rce}/urls.txt`, `urls/vulnerable/redirect/open-redirect-smoke.txt`, `urls/vulnerable/lfi/traversal-smoke.txt`, CORS findings, 403 bypass results, struts/wpscan/joomscan/bfac/changeme outputs |
| **Secrets** | `github/secrets/*`, `github/dvcs/*`, `aws/*` |
| **Intel** | `intel/all-open-ports.txt`, `intel/origin/origin-direct-checks.txt`, `intel/tls/tls-findings.txt`, `intel/shodan/cves.txt` + `domain-info.json`, any other Shodan/Censys artifact files |
| **Screenshots** | `screenshots/*.png/jpg` (gowitness or aquatone) |
| **Raw Dumps** | File listing for `info/` (WHOIS/ASN/FinalRecon dumps — opened from disk, not embedded) |

Every tab has search/filter. There's also a global search box in the top bar
that filters across every visible table/list at once.

CORS findings with `wildcard`, `origin null`, or `http://` get a red
highlight automatically (same heuristic your script already uses to build
`final-cors-flagged`, just made visible). Takeover hits get a banner alert
at the top of the Subdomains tab. Nuclei findings are color-coded by
severity (critical/high/medium/low/info).

## Re-running mid-scan

Because `recon.sh` writes incrementally (`anew`, `tee -a`), you can safely
regenerate the report while a scan is still running — partial/missing files
are handled gracefully (empty sections just don't render, nothing crashes).
That's what `--watch` is for.

## Hooking it into recon.sh directly (optional)

If you want recon.sh to auto-generate the report at the end of every run,
add this near the end of `print_summary()` in recon.sh, right before
`success "Happy hunting! 🎯"`:

```bash
  if command -v python3 &>/dev/null && [[ -f "/path/to/gen_report.py" ]]; then
    python3 "/path/to/gen_report.py" "${OUTPUT_DIR}" -o "${OUTPUT_DIR}/report.html" \
      && success "HTML report → ${OUTPUT_DIR}/report.html"
  fi
```

Adjust `/path/to/gen_report.py` to wherever you keep this tool (e.g.
`${RECON_DIR}/report-tool/gen_report.py`). This keeps `recon.sh` itself
unmodified in terms of scanning logic — it just adds one optional step at
the very end.

## Extending it

Each data category is parsed by a small, isolated function in
`gen_report.py`'s `collect()`. If you add a new module to `recon.sh` that
writes to a new file, add a few lines there to read it, then a matching
`section_*()` function in `render.py` to display it. Everything is plain
Python — no build step, no framework.
