# Eagle Eye — Bug Bounty Recon Framework

Eagle Eye is a fully automated reconnaissance framework built for bug bounty hunters and penetration testers. It chains together 40+ industry-standard tools into a single, opinionated workflow — from passive OSINT and subdomain enumeration all the way through to vulnerability exploitation — and surfaces everything through a real-time web dashboard you can watch while scans run in the background.

The goal was simple: stop copy-pasting commands between terminals and start spending time on actual findings.

---

## Installation

Clone the repo and run the one-shot installer. It handles everything — Go binaries, apt packages, Python dependencies, git-cloned tools, wordlists — so you don't have to chase down individual install instructions for 30 different projects.

```bash
git clone https://github.com/prathampopatiya/Eagle-Eye
cd Eagle-Eye
chmod +x install.sh
./install.sh
```

The installer puts all tools under `~/Recon/tools/`, symlinks Go binaries into `/usr/local/bin/`, and patches the tool paths inside `recon.sh` automatically. A full install log is written to `~/Recon/install.log` if anything goes sideways.

Once it finishes, reload your shell so the updated `PATH` takes effect:

```bash
source ~/.bashrc   # or ~/.zshrc if you use zsh
```

### Skipping parts of the install

If you already have some things set up (Go toolchain, apt packages, etc.), you can skip individual phases so the installer doesn't clobber your existing setup:

| Flag | What it skips |
|------|--------------|
| `--skip-apt` | System package installation via apt |
| `--skip-go` | Go binary compilation and install |
| `--skip-pip` | Python package installation |
| `--skip-npm` | npm package installation |
| `--skip-git` | Cloning tool repositories from GitHub |
| `--only-paths` | Everything — only patches tool paths in `recon.sh` |

---

## Running a Scan

Every scan requires a target domain (`-d`) and a project name (`-c`). The project name is used to organise output under `~/Recon/workflows/<ProjectName>/` so different targets never mix together.

```bash
# Full scan — runs everything
./recon.sh -d example.com -c "MyTarget" --full

# Subdomain discovery only
./recon.sh -d example.com -c "MyTarget" --enum

# Web scanning + endpoint discovery with more threads
./recon.sh -d example.com -c "MyTarget" --web-host --endpoint -t 50

# Cherry-pick specific modules
./recon.sh -d example.com -c "MyTarget" --brt --nuclei --js --cors
```

On first run, Eagle Eye checks that required tools are present before doing anything. If something is missing it tells you exactly what and aborts cleanly. You can bypass this check with `--skip-check` if you know what you're doing.

### Output directory

By default, output goes into `~/Recon/workflows/<ProjectName>/`. If you want it somewhere else, either pass `-o /path/to/dir` on the command line, or Eagle Eye will interactively ask you at startup. All module results are written to well-organised subdirectories (subdomains, urls, js, intel, screenshots, etc.) so you can find things easily after the scan.

### Workflow shortcuts

These bundle common module combinations so you don't have to remember which flags to combine:

| Flag | What runs |
|------|-----------|
| `--full` | Everything — the complete kitchen sink |
| `--enum` | The full subdomain enumeration suite |
| `--web-host` | HTTP scanning (live probing, WAF, tech fingerprint, screenshots) |
| `--endpoint` | URL/param/API discovery pipeline |
| `--exploit` | Vulnerability exploitation modules |

### Running against all subdomains

By default, web scans run against your primary domain only. Add `--all` to run them against every subdomain discovered during enumeration — useful for broad programs with wide scope.

---

## Module Reference

Eagle Eye's modules are grouped by phase. Mix and match flags however you need.

### Passive Intel

These pull data from third-party APIs without touching the target directly.

- **`--shodan`** — Queries the Shodan API for your target domain: exposed services, open ports, banners, CVEs associated with discovered IPs. Requires a Shodan API key (prompted at runtime, never stored).
- **`--censys`** — Searches Censys certificate data to find subdomains via cert SANs, then queries discovered IPs for port and service details. Requires a Censys API ID + secret.
- **`--ports`** — Full port sweep combining Shodan, Censys, masscan (fast initial sweep), and nmap (service/version detection on interesting ports).

### Subdomain Enumeration

The core of most recon workflows. Run `--enum` to get all of these together, or pick individually.

- **`--info`** — Pulls WHOIS records, ASN information, and DNS data for the target domain using FinalRecon. Good for understanding the attack surface before diving into active scanning.
- **`--brt`** — Active subdomain bruteforce combining subfinder, assetfinder, and certificate transparency lookups via crt.sh. Results are deduplicated and written to a single `final-subdomains.txt`.
- **`--gen`** — Uses altdns to generate subdomain permutations from the discovered list (e.g. `api`, `staging`, `dev`, `internal` variants). Helps uncover non-obvious subdomains that passive tools miss.
- **`--resolve`** — Runs massdns to do fast bulk DNS resolution on the permuted subdomain list, filtering out those that don't resolve.
- **`--dns`** — Full DNS enumeration via dnsx: zone transfer attempts, AXFR, common record types. Feeds more hostnames back into the subdomain list.
- **`--vhost`** — Bruteforces virtual hosts on discovered IPs using ffuf/gobuster with the SecLists subdomain wordlist. Useful for finding apps that don't have public DNS entries.
- **`--takeover`** — Checks all discovered subdomains for takeover vulnerabilities using subjack. Looks for dangling CNAMEs pointing at unclaimed cloud services.
- **`--passive`** — Runs a continuous passive discovery loop: subfinder → httprobe → nuclei. Designed for long-running background monitoring rather than one-shot scans.

### Web Scanning

Runs against live HTTP/HTTPS hosts discovered during enumeration.

- **`--cors`** — Tests for CORS misconfigurations using CORScanner. Checks for wildcard origins, credentialed CORS with arbitrary origins, and null origin bypasses.
- **`--crlf`** — Tests for CRLF injection across discovered URLs using crlfuzz. Catches HTTP response splitting and header injection issues.
- **`--visual`** — Takes screenshots of all live hosts using gowitness (falls back to aquatone). Essential for quickly triaging large subdomain lists — you can spot login pages, admin panels, and interesting apps at a glance.
- **`--waf`** — Fingerprints WAF/CDN presence using wafw00f. Knowing what's in front of a target changes how you approach testing.
- **`--tech`** — Technology fingerprinting via httpx, WhatWeb, and webanalyze. Identifies frameworks, CMS platforms, server software, and third-party services — all useful context before exploiting.
- **`--origin`** — Attempts to identify the real origin IP behind CDN/WAF layers by testing common IP candidates directly. Sometimes you can bypass WAF rules by hitting the origin server directly.
- **`--cache`** — Analyses CDN caching behaviour, cache key manipulation, and service worker endpoints. Helps identify web cache poisoning opportunities.
- **`--xss`** — Runs dalfox against URLs with parameters to find reflected and DOM XSS. dalfox handles blind XSS payloads too if you set a callback endpoint.
- **`--ssrf`** — Fuzzes endpoints for SSRF using ffuf with a Burp Collaborator payload (or interactsh as a fallback). Looks for callbacks in HTTP requests, DNS lookups, and response bodies.

### URL & Parameter Discovery

Builds up the list of endpoints and parameters to attack.

- **`--known`** — Pulls historical URLs from Wayback Machine (waybackurls) and GAU, then runs them through gf pattern matching to extract interesting ones (redirect params, SQLi indicators, SSRF patterns, etc.).
- **`--spider`** — Crawls live hosts with hakrawler to discover endpoints not indexed in archives. Good for newer targets or apps that haven't been around long.
- **`--katana`** — Alternative crawler using Katana, which handles JavaScript-heavy SPAs better than traditional spiders.
- **`--broken`** — Runs a broken link checker across discovered URLs. Broken links to external domains can sometimes be hijacked.
- **`--params`** — Runs arjun against discovered endpoints to find hidden query parameters that aren't visible in existing URLs.

### Content Discovery

Looks for hidden files, exposed secrets, and misconfigured services.

- **`--dir`** — Directory and file fuzzing with feroxbuster against live hosts, using the SecLists raft-medium wordlist. Eagle Eye asks whether you want to provide a custom wordlist or use the default.
- **`--js`** — JavaScript reconnaissance: downloads JS files from live hosts, extracts endpoints and secrets using LinkFinder and getjswords, and checks for hardcoded credentials or API keys.
- **`--subjs`** — Uses subjs to extract subdomains and endpoints specifically from JavaScript files. Complements `--js` with a different extraction approach.
- **`--aws`** — Enumerates AWS S3 buckets using permutation-based wordlists derived from the target company name. Checks for public read/write access.
- **`--github`** — Searches GitHub for secrets and sensitive data related to the target using gitGraber and git-hound. Looks for API keys, credentials, and internal tooling accidentally committed to public repos.
- **`--dvcs`** — Checks for exposed version control metadata (`.git`, `.svn`, `.hg` directories) on web servers using dvcs-ripper. An exposed `.git` directory means you can reconstruct the entire source code.
- **`--apidocs`** — Discovers API documentation endpoints: Swagger/OpenAPI JSON, GraphQL introspection endpoints, WSDL files, and common API versioning patterns. A fully exposed API spec is a massive head start.
- **`--headers`** — Audits security-related HTTP headers across all live hosts: missing HSTS, weak CSP, missing X-Frame-Options (clickjacking), SameSite cookie attributes, and CORS headers. Output goes to a structured report.
- **`--debug-params`** — Probes common debug query parameters (`debug=true`, `test=1`, `admin=1`, etc.) and looks for response differences that might indicate special behaviour.

### Exploitation

Targeted vulnerability checks. Most of these are smoke tests rather than full exploitation — they identify findings for you to investigate further.

- **`--nuclei`** — Runs the full Nuclei template library against live hosts. Covers CVEs, misconfigurations, exposed panels, default credentials, and hundreds of other checks. The most comprehensive single module in the framework.
- **`--redirect`** — Tests URL parameters that look redirect-related (`redirect=`, `url=`, `next=`, etc.) for open redirect vulnerabilities.
- **`--traversal`** — Tests file-like parameters for path traversal and LFI using common payload patterns.
- **`--jwt`** — Finds JWT tokens in URLs and JavaScript files, inspects their headers and claims, and checks for weak algorithm configurations (e.g. `alg: none`).
- **`--realtime`** — Discovers WebSocket (`ws://`, `wss://`) and Server-Sent Events endpoints from crawled URLs and JS files.
- **`--tls`** — Full TLS/SSL audit using testssl.sh (falls back to sslscan and openssl). Catches expired certs, weak cipher suites, BEAST, POODLE, Heartbleed, and similar issues.
- **`--changeme`** — Scans for default credentials on login panels and management interfaces using the changeme database.
- **`--wpscan`** — WordPress-specific scan: plugin/theme enumeration, user enumeration, known CVEs, and config file exposure.
- **`--joom`** — Same idea as wpscan but for Joomla installations.
- **`--backups`** — Looks for backup files (`.bak`, `.old`, `.zip`, `.tar.gz`, etc.) on web servers using bfac. Developers often leave these around with no access controls.
- **`--denied`** — Tries to bypass 403 Forbidden responses using byp4xx: path normalisation tricks, case manipulation, header spoofing, and method overrides.
- **`--sqli`** — Runs sqlmap against parameter URLs discovered during the enumeration phase.
- **`--ssti`** — Tests endpoints for Server-Side Template Injection using common payload patterns.
- **`--smuggling`** — Tests for HTTP request smuggling vulnerabilities using CL.TE and TE.CL payloads.

### OSINT

- **`--osint`** — Runs the full OSINT suite below in one go.
- **`--emails`** — Searches for email addresses and leaked credentials associated with the target organisation (theHarvester, breach databases).
- **`--dorks`** — Generates and tests Google and GitHub dorks tailored to the target domain to surface accidentally exposed files, config leaks, and sensitive pages.
- **`--spoof`** — Checks SPF and DMARC DNS records to determine whether the domain can be spoofed for phishing. Weak or missing records are a valid bug in many programs.
- **`--cloud`** — Enumerates cloud storage buckets across AWS S3, Google Cloud Storage, and Azure Blob Storage using permutations of the company name.

---

## Configuration File

`eagle-eye.cfg` is sourced automatically at startup (no flag needed) and is the right place to set things you don't want to type every run. It controls pretty much everything:

**Proxy routing** — set `PROXY_URL` to route all tool traffic through Burp Suite or any other proxy. `PROXY_INSECURE=true` disables certificate verification, which you'll want if you're intercepting with Burp. You can control which tools go through the proxy with `PROXY_TOOLS`.

**Custom HTTP headers** — `CUSTOM_HEADER` injects headers into every supported tool. The most common use is setting an X-Bug-Bounty identifier or a custom User-Agent. Multiple headers are separated by semicolons.

**Authenticated sessions** — `TARGET_COOKIES` lets you paste a full browser Cookie header so all tools run in an authenticated context. This is invaluable for testing apps that require login. Never commit this file with cookies populated.

**Rate limiting** — per-tool rate limits and thread counts (`HTTPX_RATELIMIT`, `NUCLEI_RATELIMIT`, `FFUF_THREADS`, etc.) so you can tune Eagle Eye to respect program-specific rate limits without touching `recon.sh`.

**Scope control** — `SCOPE_FILE` accepts a file of regex patterns defining in-scope targets, and `OOS_PATTERN` lets you exclude specific domains from all scans.

**Module toggles** — every major module can be permanently disabled in the config file (`MOD_NUCLEI=false`, `MOD_SHODAN=false`, etc.) so `--full` doesn't run things you never want.

**Deep mode** — `DEEP=true` disables the default subdomain count safety limits and enables heavier scans. Use with caution on large programs.

---

## Real-Time Dashboard

Eagle Eye ships with a web UI that shows you what's happening as scans run. Start it separately from your terminal session:

```bash
python3 ui/server.py
```

Then open **http://localhost:7777** in your browser. The dashboard automatically discovers all your workflow directories under `~/Recon/workflows/` so you can switch between targets without restarting.

```bash
# Point it at a specific target from the start
python3 ui/server.py --workflow ~/Recon/workflows/MyTarget

# Change the port if 7777 is taken
python3 ui/server.py --port 8888
```

The dashboard uses Server-Sent Events to stream live CLI output directly to the browser — you can watch tool output scroll in real time without switching back to a terminal. It also has a task queue panel that shows running and pending modules, and you can launch new background scans directly from the UI without opening another terminal window.

The interface uses a Dracula-inspired dark theme with Fira Code for monospace output and Plus Jakarta Sans for everything else — readable for long sessions.

---

## HTML Reports

Once a scan is complete (or even while it's still running), you can generate a self-contained HTML report from the workflow output:

```bash
python3 gen_report.py ~/Recon/workflows/MyTarget -o report.html

# Embed screenshots directly into the HTML file (bigger file, but fully portable)
python3 gen_report.py ~/Recon/workflows/MyTarget --embed-screenshots -o report.html

# Regenerate every 30 seconds while a scan is live
watch -n 30 python3 gen_report.py ~/Recon/workflows/MyTarget
```

The report collects subdomain counts, live host tables, vulnerability findings from nuclei, CORS/CRLF/XSS results, JS secrets, and open ports into a single shareable file.

---

## API Keys

API keys are **never stored in `recon.sh`** or committed anywhere. When you run a module that needs one, Eagle Eye prompts you interactively with hidden input (like a password field). Press Enter to skip any key — the corresponding module will be disabled for that run rather than erroring out.

| Module flag | What's needed |
|-------------|--------------|
| `--shodan` | Shodan API key — get one at account.shodan.io |
| `--censys` | Censys API ID + Secret — get them at search.censys.io/account/api |
| `--ports` | Both Shodan and Censys (optional, but improves results) |
| `--github` | GitHub personal access token with `repo` scope |
| `--ssrf` | Burp Collaborator host (e.g. `abc123.oastify.com`) — falls back to interactsh if skipped |

Alternatively, set them in `eagle-eye.cfg` if you want them available automatically without being prompted every run. Make sure that file is in your `.gitignore`.

---

## Tool Inventory

Eagle Eye pulls from a broad ecosystem of tools. Here's what gets installed and used:

**Go binaries** (installed to `~/go/bin/`, symlinked to `/usr/local/bin/`):
`anew` · `qsreplace` · `gf` · `waybackurls` · `httprobe` · `assetfinder` · `httpx` · `subfinder` · `dnsx` · `nuclei` · `naabu` · `katana` · `hakrawler` · `dalfox` · `gospider` · `s3scanner` · `ssrfuzz` · `ffuf` · `gau` · `crlfuzz` · `byp4xx` · `gowitness` · `interactsh-client` · `subzy` · `webanalyze` · `notify` · `subjs`

**APT packages:**
`gobuster` · `wfuzz` · `wafw00f` · `nikto` · `whatweb` · `sslscan` · `nmap` · `masscan` · `feroxbuster`

**Git-cloned tools** (under `~/Recon/tools/`):
`SecLists` · `dirsearch` · `LinkFinder` · `CORScanner` · `altdns` · `FinalRecon` · `gitGraber` · `git-hound` · `nuclei-templates` · `Gf-Patterns` · `dvcs-ripper` · `bfac` · `joomscan` · `changeme` · `aws-s3-bucket-wordlist`

---

## Debugging

If something isn't working the way you expect, run with `DEBUG=1` to get full bash trace output showing every command Eagle Eye executes and its exact arguments:

```bash
DEBUG=1 ./recon.sh -d example.com -c "MyTarget" --brt
```

Set `SHOW_COMMANDS=true` in `eagle-eye.cfg` for a slightly less verbose version that only prints the commands being run, not every internal shell operation.

The full install log at `~/Recon/install.log` is worth checking if a tool seems to be missing after installation — it will tell you exactly which step failed and why.
