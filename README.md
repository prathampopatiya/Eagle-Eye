# Eagle Eye — Bug Bounty Recon Framework

> Professional automated reconnaissance framework with a real-time live dashboard.

---

## Directory Structure

```
Eagle-Eye/
├── install.sh          ← One-shot installer (all tools → ~/Recon/)
├── recon.sh            ← Main recon engine (40+ modules)
├── gen_report.py       ← Static HTML report generator
├── render.py           ← HTML renderer helpers
├── ui/
│   └── server.py       ← Real-time web dashboard & Task Orchestrator
└── README.md
```

After install, tools live under:

```
~/Recon/
├── tools/              ← All git-cloned & downloaded tools
├── wordlists/          ← SecLists symlink + AWS wordlist
├── workflows/          ← Per-target output (auto-created by recon.sh)
│   └── <Company>/
│       ├── subdomains/
│       ├── urls/
│       ├── js/
│       ├── intel/      ← Shodan / Censys
│       ├── api/
│       ├── headers/
│       ├── screenshots/
│       └── ...
└── install.log         ← Full install log
```

---

## 1. Installation

```bash
git clone https://github.com/prathampopatiya/Eagle-Eye
cd Eagle-Eye
chmod +x install.sh
./install.sh
```

### Install options

| Flag | Effect |
|------|--------|
| `--skip-apt` | Skip apt package install |
| `--skip-go`  | Skip Go tool install |
| `--skip-pip` | Skip Python package install |
| `--skip-npm` | Skip npm package install |
| `--skip-git` | Skip git clones |
| `--only-paths` | Only patch tool paths in recon.sh |

After install, reload your shell:

```bash
source ~/.bashrc   # or ~/.zshrc
```

---

## 2. Running Recon

```bash
# Full scan
./recon.sh -d example.com -c "MyTarget" --full

# Subdomain enumeration only
./recon.sh -d example.com -c "MyTarget" --enum

# Web + endpoint scan with 50 threads
./recon.sh -d example.com -c "MyTarget" --web-host --endpoint -t 50

# Specific modules
./recon.sh -d example.com -c "MyTarget" --brt --nuclei --js --cors
```

### Workflow shortcuts

| Flag | Modules included |
|------|-----------------|
| `--full` | All modules |
| `--enum` | Subdomain enumeration suite |
| `--web-host` | HTTP scanning suite |
| `--endpoint` | URL/param/API discovery |
| `--exploit` | Vulnerability exploitation |

### Module flags (select any combination)

**Passive Intel:** `--shodan` `--censys` `--ports`

**Subdomain Enum:** `--info` `--brt` `--gen` `--resolve` `--vhost` `--dns` `--takeover` `--passive`

**Web Scans:** `--cors` `--crlf` `--visual` `--waf` `--tech` `--origin` `--cache` `--xss` `--ssrf`

**URL/Param Discovery:** `--known` `--spider` `--broken` `--params`

**Content Discovery:** `--dir` `--aws` `--github` `--js` `--dvcs` `--apidocs` `--headers`

**Exploits:** `--nuclei` `--redirect` `--traversal` `--jwt` `--realtime` `--tls` `--changeme` `--wpscan` `--joom` `--backups` `--denied`

---

## 3. Real-Time Dashboard & Task Orchestrator

Start the live dashboard (now handles background task queueing and live log streaming):

```bash
python3 ui/server.py
```

Then open **http://localhost:7777** in your browser.

### Dashboard Options

```bash
# Point to a specific target
python3 ui/server.py --workflow ~/Recon/workflows/MyTarget

# Custom port
python3 ui/server.py --port 8888
```

### Dashboard Features:
- **Interactive Scan Launching**: Launch new background scans directly from the UI without touching the terminal.
- **Background Task Queue**: Real-time polling of your running/queued modules.
- **Auto-discovery**: Discovers all workflow dirs in `~/Recon/workflows/` automatically.
- **Dracula Theme**: Premium dark-mode interface built with professional cyber-security typography.
- **Live Event Stream**: Server-Sent Events stream live CLI logs right to the browser console.
- **Universal Export API**: A fully decoupled SPA design allowing you to query `/api/export` for integrations.

---

## 4. Static HTML Report

Generate a self-contained HTML report from completed recon output:

```bash
python3 gen_report.py ~/Recon/workflows/MyTarget -o report.html

# Embed screenshots into the HTML
python3 gen_report.py ~/Recon/workflows/MyTarget --embed-screenshots -o report.html

# Watch mode (re-generate every 30s while recon runs)
watch -n 30 python3 gen_report.py ~/Recon/workflows/MyTarget
```

---

## 5. API Keys (prompted at runtime)

Keys are **never hardcoded**. They are prompted interactively only for relevant modules:

| Module | Key needed |
|--------|-----------|
| `--shodan` | Shodan API key |
| `--censys` | Censys API ID + Secret |
| `--github` | GitHub personal token |
| `--ssrf` | Burp Collaborator host |

---

## 6. Tool Inventory

### Go binaries (`~/go/bin/` → `/usr/local/bin/`)
`anew` · `qsreplace` · `gf` · `waybackurls` · `httprobe` · `assetfinder` · `httpx` · `subfinder` · `dnsx` · `nuclei` · `naabu` · `katana` · `hakrawler` · `dalfox` · `gospider` · `s3scanner` · `ssrfuzz` · `ffuf` · `gau` · `crlfuzz` · `byp4xx` · `gowitness` · `interactsh-client` · `subzy` · `webanalyze` · `notify`

### APT packages
`gobuster` · `wfuzz` · `wafw00f` · `nikto` · `whatweb` · `sslscan` · `nmap` · `masscan`

### Git-cloned tools (`~/Recon/tools/`)
`SecLists` · `dirsearch` · `LinkFinder` · `CORScanner` · `altdns` · `FinalRecon` · `gitGraber` · `git-hound` · `nuclei-templates` · `Gf-Patterns` · `dvcs-ripper` · `bfac` · `joomscan` · `changeme` · `aws-s3-bucket-wordlist`

---

## 7. Debug

```bash
# Enable bash trace
DEBUG=1 ./recon.sh -d example.com -c "MyTarget" --brt

# Check install log
cat ~/Recon/install.log
```
