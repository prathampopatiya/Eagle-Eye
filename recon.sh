#!/usr/bin/env bash
# Eagle Eye — Bug Bounty Recon Framework
set -euo pipefail
[[ "${DEBUG:-0}" == "1" ]] && set -x

RED=$'\033[0;31m';  GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'
BLUE=$'\033[0;34m'; CYAN=$'\033[0;36m';  BOLD=$'\033[1m'; NC=$'\033[0m'

banner() {
cat << 'EOF'

  ███████╗ █████╗  ██████╗ ██╗     ███████╗
  ██╔════╝██╔══██╗██╔════╝ ██║     ██╔════╝
  █████╗  ███████║██║  ███╗██║     █████╗
  ██╔══╝  ██╔══██║██║   ██║██║     ██╔══╝
  ███████╗██║  ██║╚██████╔╝███████╗███████╗
  ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚══════╝
  ███████╗██╗   ██╗███████╗
  ██╔════╝╚██╗ ██╔╝██╔════╝
  █████╗   ╚████╔╝ █████╗
  ██╔══╝    ╚██╔╝  ██╔══╝
  ███████╗   ██║   ███████╗
  ╚══════╝   ╚═╝   ╚══════╝
         Bug Bounty Recon Framework
EOF
}

info()    { echo -e "${CYAN}[*]${NC} $*"; }
success() { echo -e "${GREEN}[+]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
error()   { echo -e "${RED}[✗]${NC} $*" >&2; }
section() {
  echo -e "\n${BOLD}${BLUE}╔══════════════════════════════════════════════════╗${NC}"
  echo -e "${BOLD}${BLUE}║  $*${NC}"
  echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════╝${NC}"
}
skip() { echo -e "${YELLOW}[~]${NC} Already scanned — skipping: $*"; }

HOME_DIR="${HOME}"
RECON_DIR="${HOME_DIR}/Recon"
SECLISTS="${HOME_DIR}/Recon/wordlists/SecLists"

CORSSCANNER="${RECON_DIR}/CORScanner/cors_scan.py"
DIRSEARCH="${RECON_DIR}/dirsearch/dirsearch.py"
FINALRECON="${RECON_DIR}/FinalRecon/finalrecon.py"
GETSRC="${RECON_DIR}/getsrc.py"
GETJSWORDS="${RECON_DIR}/getjswords.py"
LINKFINDER="${RECON_DIR}/LinkFinder/linkfinder.py"
NUCLEI_TPL="${RECON_DIR}/nuclei-templates"
GITGRABER="${RECON_DIR}/gitGraber/gitGraber.py"
GITHOUND="${RECON_DIR}/git-hound"
SUBJACK_FP="${RECON_DIR}/subjack/fingerprints.json"
AWS_WL_DIR="${HOME_DIR}/Recon/aws-s3-bucket-wordlist"
# Prefer the larger named list; fall back to list.txt
if [[ -f "${AWS_WL_DIR}/common-s3-bucket-names-list.txt" ]]; then
  AWS_WL="${AWS_WL_DIR}/common-s3-bucket-names-list.txt"
elif [[ -f "${AWS_WL_DIR}/list.txt" ]]; then
  AWS_WL="${AWS_WL_DIR}/list.txt"
else
  AWS_WL="${AWS_WL_DIR}"  # will be caught at runtime and a generated list used
fi
ALTDNS="${RECON_DIR}/altdns"
DVCS_RIPPER="${RECON_DIR}/dvcs-ripper"

# Subdomain wordlists: prefer SecLists if installed, fall back to altdns words.txt
WL_SUBS="${SECLISTS}/Discovery/DNS/subdomains-top1million-110000.txt"
[[ ! -f "$WL_SUBS" ]] && WL_SUBS="${HOME_DIR}/Recon/altdns/words.txt"
WL_SUBS_5K="${SECLISTS}/Discovery/DNS/subdomains-top1million-5000.txt"
[[ ! -f "$WL_SUBS_5K" ]] && WL_SUBS_5K="${HOME_DIR}/Recon/altdns/words.txt"
# Directory wordlist: prefer SecLists raft-medium, fall back to dirsearch built-in
WL_DIR_MED="${SECLISTS}/Discovery/Web-Content/raft-medium-directories.txt"
[[ ! -f "$WL_DIR_MED" ]] && WL_DIR_MED="${HOME_DIR}/Recon/dirsearch/db/dicc.txt"
WL_PASSWD="${SECLISTS}/Passwords/Common-Credentials/10-million-password-list-top-1000.txt"
[[ ! -f "$WL_PASSWD" ]] && WL_PASSWD="${HOME_DIR}/Recon/dirsearch/db/categories/common.txt"
GITHUB_WL="${RECON_DIR}/gitGraber/wordlists/keywords.txt"

# ── Workflow output base ─────────────────────────────────────
WORKFLOW_BASE="${HOME_DIR}/Recon/workflows"

DOMAIN=""
COMPANY=""
OUTPUT_DIR=""
THREADS=25
ALL_SUBS=false
WORDLIST=""
WL_VHOST="${WL_SUBS_5K}"
WL_FUZZ="${WL_DIR_MED}"
WL_PASS="${WL_PASSWD}"
WL_AWS="${AWS_WL}"
WL_GITHUB="${GITHUB_WL}"

SHODAN_API_KEY=""
CENSYS_PAT=""
GITHUB_TOKEN=""
BURP_COLLAB=""

DO_INFO=false;     DO_BRT=false;       DO_GEN=false
DO_RESOLVE=false;  DO_PORTS=false;     DO_VHOST=false;     DO_TAKEOVER=false
DO_CORS=false;     DO_CRLF=false;      DO_VISUAL=false;    DO_WAF=false
DO_XSS=false;      DO_SSRF=false;      DO_KNOWN=false;     DO_SPIDER=false
DO_BROKEN=false;   DO_PARAMS=false;    DO_AWS=false;       DO_DIR=false
DO_GITHUB=false;   DO_JS=false;        DO_NUCLEI=false;    DO_CHANGEME=false
DO_WPSCAN=false;   DO_JOOM=false;      DO_APACHE=false;    DO_BACKUPS=false
DO_DVCS=false;     DO_DNS=false;       DO_DENIED=false;    DO_PASSIVE=false
DO_SHODAN=false;   DO_CENSYS=false;
DO_APIDOCS=false;  DO_DEBUGPARAMS=false; DO_HEADERS=false
DO_TECH=false;     DO_ORIGIN=false;      DO_CACHE=false;   DO_REDIRECT=false
DO_TRAVERSAL=false; DO_JWT=false;        DO_REALTIME=false; DO_TLS=false
DO_FULL=false;     DO_FULL_ENUM=false; DO_FULL_WEB=false
DO_FULL_ENDPOINT=false; DO_FULL_EXPLOIT=false

# ── New modules ───────────────────────────────────────────────────
DO_OSINT=false        # Full OSINT suite (emails, dorks, cloud, SPF/DMARC)
DO_EMAILS=false       # Email enumeration / leak search
DO_DORKS=false        # Google/GitHub dork generation
DO_SPOOF=false        # SPF/DMARC spoofability
DO_CLOUD=false        # Cloud storage enum (S3/GCS/Azure)
DO_SQLI=false         # SQLMap scan on param URLs
DO_SSTI=false         # SSTI detection
DO_SMUGGLING=false    # HTTP request smuggling
DO_WEBCACHE=false     # Web cache poisoning
DO_FUZZ=false         # Directory + param fuzzing with ffuf
DO_KATANA=false       # Katana crawler
DO_SUBJS=false        # subjs — JS-based subdomain extraction
DO_SECRETS=false      # Deep secret/exposure scan (source maps, env files, config leaks, hardcoded keys)

# ── Proxy & header runtime vars ───────────────────────────────────
# These can also be set in eagle-eye.cfg
PROXY_URL="${PROXY_URL:-}"
PROXY_INSECURE="${PROXY_INSECURE:-true}"
CUSTOM_HEADER="${CUSTOM_HEADER:-User-Agent: Mozilla/5.0 (Eagle-Eye) ReconBot}"
SHOW_COMMANDS="${SHOW_COMMANDS:-false}"
SKIP_CHECK=false

usage() {
cat << EOF
${BOLD}Eagle Eye${NC} — Bug Bounty Framework

${BOLD}USAGE:${NC}
  $0 -d <domain> -c <company> [modules] [options]

${BOLD}REQUIRED:${NC}
  -d, --domain      Target domain (e.g. example.com)
  -c, --company     Target company / project name

${BOLD}OUTPUT:${NC}
  -o, --output      Custom output dir  (default: ~/Recon/workflows/<company>)

${BOLD}GENERAL:${NC}
  -t, --threads     Threads (default: 25)
  --all             Run scans against ALL discovered subdomains
  --skip-check      Bypass required tools pre-flight check

${BOLD}WORDLISTS:${NC}
  --w-subs          Subdomain wordlist
  --w-vhost         Vhost bruteforce wordlist
  --w-fuzz          Directory fuzzing wordlist
  --w-passwd        Password wordlist
  --w-aws           AWS bucket wordlist
  --w-github        GitHub keywords wordlist

${BOLD}WORKFLOW SHORTCUTS:${NC}
  --full            Run ALL modules
  --enum            Full subdomain enumeration
  --web-host        Full web host workflow
  --endpoint        Full endpoint discovery
  --exploit         Full exploitation workflow

${BOLD}INTEL / PASSIVE (uses Shodan + Censys):${NC}
  --shodan          Shodan lookup — IPs, ports, banners, vulns for domain
  --censys          Censys lookup — certs, IPs, open ports, services
  --ports           Full port scan (Shodan + Censys + masscan + nmap)

${BOLD}SUBDOMAIN ENUMERATION:${NC}
  --info            WHOIS, ASN, DNS info (FinalRecon)
  --brt             Subdomain bruteforce (subfinder, assetfinder, crt.sh)
  --gen             AltDNS permutations
  --resolve         Resolve subdomains (massdns)
  --vhost           Vhost bruteforce (ffuf/gobuster)
  --dns             DNS enumeration (dnsx)
  --takeover        Subdomain takeover check (subjack)
  --passive         Passive continuous loop (subfinder|httprobe|nuclei)

${BOLD}WEB SCANS:${NC}
  --cors            CORS misconfiguration (CORScanner)
  --crlf            CRLF injection (crlfuzz)
  --visual          Screenshots (gowitness/aquatone)
  --waf             WAF detection (wafw00f)
  --tech            Technology fingerprinting (httpx/whatweb/webanalyze fallback)
  --origin          Origin-IP/CDN/WAF verification using known IP candidates
  --cache           Cache, CDN key, and service-worker behavior checks
  --xss             XSS scan (dalfox)
  --ssrf            SSRF scan (ffuf + Burp Collaborator)

${BOLD}URL & PARAM DISCOVERY:${NC}
  --known           Waybackurls + GAU + gf patterns
  --spider          Web spider (hakrawler)
  --broken          Broken link checker (blc)
  --params          Parameter discovery (arjun)

${BOLD}CONTENT DISCOVERY:${NC}
  --dir             Directory fuzzing (dirsearch + ffuf)
  --aws             AWS S3 bucket enum
  --github          GitHub secrets (gitGraber + git-hound)
  --js              JS recon (LinkFinder, getjswords)
  --dvcs            DVCS exposure (.git/.svn)
  --apidocs         API documentation discovery (Swagger/OpenAPI/GraphQL/WSDL)
  --debug-params    Probe common debug query parameters for response diffs
  --headers         Security header & cookie-scope check (clickjacking, HSTS, CSP, SameSite)

${BOLD}EXPLOITS:${NC}
  --nuclei          Nuclei full vulnerability scan
  --redirect        Open-redirect smoke tests on redirect-like parameters
  --traversal       Path traversal/LFI smoke tests on file-like parameters
  --jwt             JWT discovery and claim/header inspection from URLs/JS
  --realtime        WebSocket and SSE endpoint discovery
  --tls             TLS/certificate/security scan (testssl/sslscan/openssl)
  --secrets         Default credential scanner
  --wpscan          WordPress scanner
  --joom            Joomla scanner
  --apache          Apache Struts CVE-2017-5638
  --backups         Backup file finder (bfac)
  --denied          403 bypass (byp4xx)

${BOLD}CREDENTIALS:${NC}
  Prompted interactively at runtime — nothing hardcoded.
  Keys needed per module:
    --shodan          → Shodan API key
    --censys          → Censys API ID + Secret
    --ports           → Shodan + Censys (optional, enhances results)
    --github          → GitHub token
    --ssrf            → Burp Collaborator host

${BOLD}DEBUG:${NC}
  DEBUG=1 $0 ...    Enable bash -x trace

${BOLD}EXAMPLES:${NC}
  $0 -d example.com -c "MyTarget" --full
  $0 -d example.com -c "MyTarget" --shodan --censys --ports
  $0 -d example.com -c "MyTarget" --brt --nuclei --all -t 50
  DEBUG=1 $0 -d example.com -c "MyTarget" --enum

EOF
exit 0
}

[[ $# -eq 0 ]] && usage

while [[ $# -gt 0 ]]; do
  case "$1" in
    -d|--domain)       DOMAIN="$2";       shift 2 ;;
    -c|--company)      COMPANY="$2";      shift 2 ;;
    -o|--output)       OUTPUT_DIR="$2";   shift 2 ;;
    -t|--threads)      THREADS="$2";      shift 2 ;;
    --all)             ALL_SUBS=true;     shift ;;
    # ── Proxy & header flags ──────────────────────────────────────
    --proxy)           PROXY_URL="$2";    shift 2 ;;
    --header)          CUSTOM_HEADER="$2"; shift 2 ;;
    --no-proxy)        PROXY_URL="";      shift ;;
    # ── Config file override ──────────────────────────────────────
    --config)          source "$2";       shift 2 ;;
    # ── Wordlists ─────────────────────────────────────────────────
    --w-subs)          WORDLIST="$2";     shift 2 ;;
    --w-vhost)         WL_VHOST="$2";     shift 2 ;;
    --w-fuzz)          WL_FUZZ="$2";      shift 2 ;;
    --w-passwd)        WL_PASS="$2";      shift 2 ;;
    --w-aws)           WL_AWS="$2";       shift 2 ;;
    --w-github)        WL_GITHUB="$2";    shift 2 ;;
    # ── Workflow shortcuts ────────────────────────────────────────
    --full)            DO_FULL=true;          shift ;;
    --enum)            DO_FULL_ENUM=true;     shift ;;
    --web-host)        DO_FULL_WEB=true;      shift ;;
    --endpoint)        DO_FULL_ENDPOINT=true; shift ;;
    --exploit)         DO_FULL_EXPLOIT=true;  shift ;;
    # ── Intel ─────────────────────────────────────────────────────
    --shodan)          DO_SHODAN=true;    shift ;;
    --censys)          DO_CENSYS=true;    shift ;;
    --info)            DO_INFO=true;      shift ;;
    --ports)           DO_PORTS=true;     shift ;;
    # ── Subdomain enumeration ────────────────────────────────────
    --brt)             DO_BRT=true;       shift ;;
    --gen)             DO_GEN=true;       shift ;;
    --resolve)         DO_RESOLVE=true;   shift ;;
    --vhost)           DO_VHOST=true;     shift ;;
    --dns)             DO_DNS=true;       shift ;;
    --takeover)        DO_TAKEOVER=true;  shift ;;
    --passive)         DO_PASSIVE=true;   shift ;;
    # ── Web scans ────────────────────────────────────────────────
    --cors)            DO_CORS=true;      shift ;;
    --crlf)            DO_CRLF=true;      shift ;;
    --visual)          DO_VISUAL=true;    shift ;;
    --waf)             DO_WAF=true;       shift ;;
    --xss)             DO_XSS=true;       shift ;;
    --ssrf)            DO_SSRF=true;      shift ;;
    --tech)            DO_TECH=true;      shift ;;
    --origin)          DO_ORIGIN=true;    shift ;;
    --cache)           DO_CACHE=true;     shift ;;
    # ── URL & param discovery ────────────────────────────────────
    --known)           DO_KNOWN=true;     shift ;;
    --spider)          DO_SPIDER=true;    shift ;;
    --broken)          DO_BROKEN=true;    shift ;;
    --params)          DO_PARAMS=true;    shift ;;
    --katana)          DO_KATANA=true;    shift ;;
    --subjs)           DO_SUBJS=true;     shift ;;
    --secrets)         DO_SECRETS=true;   shift ;;
    # ── Content discovery ────────────────────────────────────────
    --dir)             DO_DIR=true;       shift ;;
    --fuzz)            DO_FUZZ=true;      shift ;;
    --aws)             DO_AWS=true;       shift ;;
    --github)          DO_GITHUB=true;    shift ;;
    --js)              DO_JS=true;        shift ;;
    --dvcs)            DO_DVCS=true;      shift ;;
    --apidocs)         DO_APIDOCS=true;   shift ;;
    --debug-params)    DO_DEBUGPARAMS=true; shift ;;
    --headers)         DO_HEADERS=true;   shift ;;
    # ── Exploits ─────────────────────────────────────────────────
    --nuclei)          DO_NUCLEI=true;    shift ;;
    --redirect)        DO_REDIRECT=true;  shift ;;
    --traversal)       DO_TRAVERSAL=true; shift ;;
    --jwt)             DO_JWT=true;       shift ;;
    --realtime)        DO_REALTIME=true;  shift ;;
    --tls)             DO_TLS=true;       shift ;;
    --changeme)        DO_CHANGEME=true;  shift ;;
    --wpscan)          DO_WPSCAN=true;    shift ;;
    --joom)            DO_JOOM=true;      shift ;;
    --apache)          DO_APACHE=true;    shift ;;
    --backups)         DO_BACKUPS=true;   shift ;;
    --denied)          DO_DENIED=true;    shift ;;
    --sqli)            DO_SQLI=true;      shift ;;
    --ssti)            DO_SSTI=true;      shift ;;
    --smuggling)       DO_SMUGGLING=true; shift ;;
    --webcache)        DO_WEBCACHE=true;  shift ;;
    # ── OSINT ────────────────────────────────────────────────────
    --osint)           DO_OSINT=true;     shift ;;
    --emails)          DO_EMAILS=true;    shift ;;
    --dorks)           DO_DORKS=true;     shift ;;
    --spoof)           DO_SPOOF=true;     shift ;;
    --cloud)           DO_CLOUD=true;     shift ;;
    --skip-check)      SKIP_CHECK=true;   shift ;;
    -h|--help)         usage ;;
    *) error "Unknown option: $1"; usage ;;
  esac
done

need_tool() {
  if ! command -v "$1" &>/dev/null; then
    warn "Tool not found: $1 — skipping this step."
    return 1
  fi
  return 0
}

# ── Tool pre-flight check ─────────────────────────────────────────────
check_tools() {
  $SKIP_CHECK && { info "Tool check skipped (--skip-check)."; return; }

  section "Pre-flight: Checking Required Tools"

  # Core binaries required for most modules
  local required=(
    anew httpx subfinder dnsx nuclei gau waybackurls
    nmap curl python3 git
  )
  # Optional but recommended
  local optional=(
    katana ffuf dalfox crlfuzz gowitness subzy
    assetfinder naabu gf s3scanner sqlmap
    theHarvester subjs gitleaks trufflehog
  )

  local missing_req=() missing_opt=()

  for t in "${required[@]}"; do
    if ! command -v "$t" &>/dev/null; then
      missing_req+=("$t")
    fi
  done

  for t in "${optional[@]}"; do
    if ! command -v "$t" &>/dev/null; then
      missing_opt+=("$t")
    fi
  done

  if [[ ${#missing_req[@]} -gt 0 ]]; then
    echo ""
    error "Missing REQUIRED tools: ${missing_req[*]}"
    error "Run: ./install.sh   or use --skip-check to proceed anyway."
    echo ""
    exit 1
  else
    success "All required tools present."
  fi

  if [[ ${#missing_opt[@]} -gt 0 ]]; then
    warn "Missing optional tools (some modules will be skipped): ${missing_opt[*]}"
  else
    success "All optional tools present."
  fi
  echo ""
}

run() {
  [[ "${SHOW_COMMANDS:-false}" == "true" ]] && info "CMD: $*"
  eval "$@" || warn "Non-zero exit (continuing): $*"
}

# ── Proxy helpers ─────────────────────────────────────────────────
# Returns proxy flags for curl/wget style tools
curl_proxy_args() {
  if [[ -n "${PROXY_URL:-}" ]]; then
    local args="--proxy '${PROXY_URL}'"
    [[ "${PROXY_INSECURE:-true}" == "true" ]] && args+=' -k'
    echo "$args"
  fi
}

# Returns proxy flags for httpx
httpx_proxy_args() {
  [[ -n "${PROXY_URL:-}" ]] && echo "-http-proxy '${PROXY_URL}'" || echo ''
}

# Returns proxy flags for ffuf
ffuf_proxy_args() {
  [[ -n "${PROXY_URL:-}" ]] && echo "-x '${PROXY_URL}'" || echo ''
}

# Returns proxy flags for nuclei
nuclei_proxy_args() {
  [[ -n "${PROXY_URL:-}" ]] && echo "-proxy '${PROXY_URL}'" || echo ''
}

# Returns proxy flags for dalfox
dalfox_proxy_args() {
  [[ -n "${PROXY_URL:-}" ]] && echo "--proxy '${PROXY_URL}'" || echo ''
}

# Returns -H flags for httpx from CUSTOM_HEADER (semicolon-separated)
httpx_header_args() {
  local hdr="${CUSTOM_HEADER:-}"
  [[ -z "$hdr" ]] && return
  # Split on semicolons and emit one -H per header
  while IFS=';' read -ra parts; do
    for part in "${parts[@]}"; do
      part="${part## }"; part="${part%% }"
      [[ -n "$part" ]] && printf " -H '%s'" "$part"
    done
  done <<< "$hdr"
}

# Returns --header flags for ffuf
ffuf_header_args() {
  local hdr="${CUSTOM_HEADER:-}"
  [[ -z "$hdr" ]] && return
  while IFS=';' read -ra parts; do
    for part in "${parts[@]}"; do
      part="${part## }"; part="${part%% }"
      [[ -n "$part" ]] && printf " -H '%s'" "$part"
    done
  done <<< "$hdr"
}

# Returns -H flags for nuclei
nuclei_header_args() {
  local hdr="${CUSTOM_HEADER:-}"
  [[ -z "$hdr" ]] && return
  while IFS=';' read -ra parts; do
    for part in "${parts[@]}"; do
      part="${part## }"; part="${part%% }"
      [[ -n "$part" ]] && printf " -H '%s'" "$part"
    done
  done <<< "$hdr"
}

# Print active proxy/header config at startup
print_proxy_config() {
  echo ""
  if [[ -n "${PROXY_URL:-}" ]]; then
    echo -e "  ${CYAN}Proxy${NC}   : ${BOLD}${PROXY_URL}${NC}  (insecure=${PROXY_INSECURE})"
  else
    echo -e "  ${CYAN}Proxy${NC}   : ${YELLOW}disabled${NC}"
  fi
  if [[ -n "${CUSTOM_HEADER:-}" ]]; then
    echo -e "  ${CYAN}Header${NC}  : ${BOLD}${CUSTOM_HEADER}${NC}"
  fi
  echo ""
}

# Strip ANSI escape codes from piped data
strip_ansi() {
  sed 's/\x1b\[[0-9;]*[a-zA-Z]//g'
}

pd_httpx_bin() {
  if command -v "${HOME_DIR}/go/bin/httpx" &>/dev/null; then
    printf '%s\n' "${HOME_DIR}/go/bin/httpx"
  elif command -v httpx &>/dev/null && httpx -version 2>&1 | grep -qi "projectdiscovery"; then
    printf '%s\n' "httpx"
  fi
}

prompt_secret() {
  local var_name="$1"
  local prompt_text="$2"
  local allow_skip="${3:-true}"

  echo ""
  if [[ "$allow_skip" == "true" ]]; then
    echo -e "  ${CYAN}${prompt_text}${NC}"
    echo -n "  (press Enter to skip): "
  else
    echo -e "  ${CYAN}${prompt_text}${NC}"
    echo -n "  : "
  fi
  local value=""
  IFS= read -rs value
  echo ""   # newline after hidden input
  printf -v "$var_name" '%s' "$value"
}

collect_credentials() {
  # Work out which creds are actually needed
  local need_shodan=false need_censys=false need_github=false need_burp=false

  $DO_SHODAN                              && need_shodan=true
  $DO_PORTS                               && need_shodan=true && need_censys=true
  $DO_CENSYS                              && need_censys=true
  $DO_GITHUB                              && need_github=true
  $DO_SSRF                                && need_burp=true
  $DO_FULL && need_shodan=true && need_censys=true && need_github=true && need_burp=true
  $DO_FULL_ENDPOINT && need_github=true
  $DO_FULL_EXPLOIT  && need_burp=true

  # Only show the credentials section if something is needed
  if ! $need_shodan && ! $need_censys && ! $need_github && ! $need_burp; then
    return
  fi

  echo ""
  echo -e "${BOLD}${BLUE}╔══════════════════════════════════════════════════╗${NC}"
  echo -e "${BOLD}${BLUE}║  API CREDENTIALS REQUIRED                        ║${NC}"
  echo -e "${BOLD}${BLUE}║  Input is hidden. Press Enter to skip any key.   ║${NC}"
  echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════╝${NC}"

  if $need_shodan; then
    prompt_secret SHODAN_API_KEY \
      "Shodan API key  (https://account.shodan.io)"
    if [[ -z "$SHODAN_API_KEY" ]]; then
      warn "Shodan key skipped — Shodan modules will be disabled."
      DO_SHODAN=false
    else
      success "Shodan key accepted."
    fi
  fi

  if $need_censys; then
    prompt_secret CENSYS_PAT \
      "Censys Personal Access Token  (https://accounts.censys.io/settings/personal-access-tokens)"
    if [[ -z "$CENSYS_PAT" ]]; then
      warn "Censys PAT skipped — Censys modules will be disabled."
      DO_CENSYS=false
    else
      success "Censys PAT accepted."
    fi
  fi

  if $need_github; then
    prompt_secret GITHUB_TOKEN \
      "GitHub Token    (https://github.com/settings/tokens — repo scope)"
    if [[ -z "$GITHUB_TOKEN" ]]; then
      warn "GitHub token skipped — GitHub secret search will be limited."
    else
      success "GitHub token accepted."
    fi
  fi

  if $need_burp; then
    prompt_secret BURP_COLLAB \
      "Burp Collaborator host (e.g. abc123.oastify.com)"
    if [[ -z "$BURP_COLLAB" ]]; then
      warn "No Collaborator host — SSRF module will use interactsh fallback."
      BURP_COLLAB="oast.pro"
    else
      success "Collaborator host accepted."
    fi
  fi

  echo ""
}

validate() {
  [[ -z "$DOMAIN" ]]  && { error "Domain is required (-d)";  exit 1; }
  [[ -z "$COMPANY" ]] && { error "Company is required (-c)"; exit 1; }

  DOMAIN="${DOMAIN,,}"
  DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN#https://}"; DOMAIN="${DOMAIN%/}"
  ROOT_DOMAIN="$(echo "$DOMAIN" | rev | cut -d. -f1-2 | rev)"
  COMPANY_SAFE="$(echo "$COMPANY" | tr ' ' '_' | tr -cd '[:alnum:]_-')"

  [[ -z "$WORDLIST" ]] && WORDLIST="$WL_SUBS"
}

setup_output() {
  local default_out="${WORKFLOW_BASE}/${COMPANY_SAFE}"

  if [[ -z "$OUTPUT_DIR" ]]; then
    echo ""
    echo -e "${BOLD}Where should output be saved?${NC}"
    echo -e "  ${CYAN}[1]${NC} Default  : ${default_out}"
    echo -e "  ${CYAN}[2]${NC} Custom path"
    echo -e "  ${CYAN}[3]${NC} Current dir : $(pwd)/${COMPANY_SAFE}"
    echo -n "  Choice [1]: "
    read -r choice
    case "${choice:-1}" in
      2)
        echo -n "  Path: "
        read -r OUTPUT_DIR
        [[ -z "$OUTPUT_DIR" ]] && OUTPUT_DIR="$default_out"
        ;;
      3) OUTPUT_DIR="$(pwd)/${COMPANY_SAFE}" ;;
      *) OUTPUT_DIR="$default_out" ;;
    esac
  fi

  WORKFLOW="${OUTPUT_DIR}"
  SUB_PATH="${WORKFLOW}/subdomains"
  IP_PATH="${WORKFLOW}/ips"
  URL_PATH="${WORKFLOW}/urls"
  JS_PATH="${WORKFLOW}/js"
  SWF_PATH="${WORKFLOW}/swf"
  INFO_PATH="${WORKFLOW}/info"
  CORS_PATH="${WORKFLOW}/cors"
  DNS_PATH="${WORKFLOW}/dns"
  WAF_PATH="${WORKFLOW}/waf"
  PORTSCAN_PATH="${WORKFLOW}/portscan"
  SCREENSHOT_PATH="${WORKFLOW}/screenshots"
  DIRECTORY_PATH="${WORKFLOW}/directory"
  AWS_PATH="${WORKFLOW}/aws"
  GITHUB_PATH="${WORKFLOW}/github"
  VHOST_PATH="${WORKFLOW}/vhost"
  PATTERNS_PATH="${WORKFLOW}/patterns"
  SPF_PATH="${WORKFLOW}/spf"
  SCANNERS_PATH="${WORKFLOW}/automation_scanners"
  INTEL_PATH="${WORKFLOW}/intel"
  VULN_PATH="${URL_PATH}/vulnerable"
  API_PATH="${WORKFLOW}/api"
  JS_ANALYSIS_PATH="${JS_PATH}/analysis"
  HEADERS_PATH="${WORKFLOW}/headers"
  ORIGIN_PATH="${INTEL_PATH}/origin"
  TLS_PATH="${INTEL_PATH}/tls"

  FINAL_SUBS="${SUB_PATH}/final-subdomains.txt"
  FINAL_IPS="${IP_PATH}/final-ips.txt"
  FINAL_URLS="${URL_PATH}/final-urls.txt"
  FINAL_JS="${JS_PATH}/final-js.txt"
  FINAL_SWF="${SWF_PATH}/final-swf.txt"
  FINAL_PARAMS="${URL_PATH}/final-params.txt"
  FINAL_TAKEOVER="${SUB_PATH}/final-takeover.txt"
  FINAL_VHOSTS="${VHOST_PATH}/final-vhosts.txt"
  FINAL_CORS="${CORS_PATH}/final-cors.txt"
  FINAL_DIRS="${DIRECTORY_PATH}/final-directories.txt"
  FINAL_DNS="${DNS_PATH}/final-dns.txt"
  FINAL_WAF="${WAF_PATH}/final-wafs.txt"
  SHODAN_OUT="${INTEL_PATH}/shodan"
  CENSYS_OUT="${INTEL_PATH}/censys"

  mkdir -p \
    "${SUB_PATH}/raw" "${IP_PATH}" "${URL_PATH}/wayback" "${URL_PATH}/links/raw" \
    "${JS_PATH}" "${JS_ANALYSIS_PATH}" "${SWF_PATH}" \
    "${INFO_PATH}/whois" "${INFO_PATH}/asn" "${INFO_PATH}/dns" \
    "${CORS_PATH}/raw" "${DNS_PATH}" "${WAF_PATH}" "${PORTSCAN_PATH}/raw" \
    "${SCREENSHOT_PATH}" "${DIRECTORY_PATH}/dirsearch" "${AWS_PATH}" \
    "${GITHUB_PATH}/secrets" "${GITHUB_PATH}/dvcs" "${VHOST_PATH}" \
    "${PATTERNS_PATH}" "${SPF_PATH}" "${SCANNERS_PATH}" \
    "${SHODAN_OUT}" "${CENSYS_OUT}" "${ORIGIN_PATH}" "${TLS_PATH}" \
    "${API_PATH}" "${HEADERS_PATH}" \
    "${VULN_PATH}/ssrf" "${VULN_PATH}/sqli" "${VULN_PATH}/xss" \
    "${VULN_PATH}/lfi"  "${VULN_PATH}/idor" "${VULN_PATH}/rce" \
    "${VULN_PATH}/redirect" "${VULN_PATH}/cors" "${VULN_PATH}/crlf" \
    "${VULN_PATH}/denied"

  touch "$FINAL_SUBS" "$FINAL_URLS" "$FINAL_DIRS" "$FINAL_IPS" "$FINAL_JS" \
    "$FINAL_PARAMS" "$FINAL_TAKEOVER" "$FINAL_CORS" "$FINAL_VHOSTS" "$FINAL_DNS" "$FINAL_WAF" \
    "${INTEL_PATH}/all-open-ports.txt" "${SHODAN_OUT}/cves.txt" \
    "${API_PATH}/all-endpoints.txt" "${API_PATH}/api-docs.txt" "${API_PATH}/graphql-introspection.txt" \
    "${API_PATH}/jwt-findings.txt" "${API_PATH}/realtime-endpoints.txt" \
    "${URL_PATH}/debug-params.txt" "${HEADERS_PATH}/security-headers.txt" \
    "${HEADERS_PATH}/cache-analysis.txt" "${INFO_PATH}/tech-detect.txt" \
    "${ORIGIN_PATH}/origin-direct-checks.txt" "${TLS_PATH}/tls-findings.txt" \
    "${JS_ANALYSIS_PATH}/js-secrets-found.txt" "${SCANNERS_PATH}/nuclei-results.txt"
  echo "${DOMAIN}"         | anew -q "$FINAL_SUBS" 2>/dev/null || true
  echo "https://${DOMAIN}" | anew -q "$FINAL_URLS" 2>/dev/null || true

  success "Output: ${OUTPUT_DIR}"
}

module_shodan() {
  section "Shodan Intelligence"

  if [[ -z "$SHODAN_API_KEY" ]]; then
    warn "No Shodan key — skipping."; return
  fi

  # ── Host/domain lookup via Shodan API ─────────────────────────────────────
  info "Querying Shodan for domain: ${ROOT_DOMAIN}"

  local SHODAN_DOMAIN_OUT="${SHODAN_OUT}/domain-info.json"
  curl -s "https://api.shodan.io/dns/domain/${ROOT_DOMAIN}?key=${SHODAN_API_KEY}" \
    -o "$SHODAN_DOMAIN_OUT" 2>/dev/null || true

  if [[ -s "$SHODAN_DOMAIN_OUT" ]]; then
    # Extract subdomains from Shodan DNS data
    info "Extracting subdomains from Shodan..."
    jq -r '.subdomains[]? // empty' "$SHODAN_DOMAIN_OUT" 2>/dev/null \
      | sed "s/\$/.${ROOT_DOMAIN}/" \
      | sort -u | anew "$FINAL_SUBS" || true

    # Extract IPs
    jq -r '.data[]?.value // empty' "$SHODAN_DOMAIN_OUT" 2>/dev/null \
      | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' \
      | sort -u | anew "$FINAL_IPS" || true

    local sub_count
    sub_count=$(jq '.subdomains | length' "$SHODAN_DOMAIN_OUT" 2>/dev/null || echo 0)
    success "Shodan found ${sub_count} subdomains."
  fi

  # ── Per-IP detailed lookup ─────────────────────────────────────────────────
  if [[ -s "$FINAL_IPS" ]]; then
    info "Querying Shodan for each discovered IP..."
    local ip_detail_dir="${SHODAN_OUT}/hosts"
    mkdir -p "$ip_detail_dir"

    while IFS= read -r ip; do
      [[ -z "$ip" ]] && continue
      local ip_file="${ip_detail_dir}/${ip}.json"
      [[ -f "$ip_file" ]] && { skip "$ip (shodan host)"; continue; }

      info "  Shodan host lookup: ${ip}"
      curl -s "https://api.shodan.io/shodan/host/${ip}?key=${SHODAN_API_KEY}" \
        -o "$ip_file" 2>/dev/null || true

      if [[ -s "$ip_file" ]]; then
        # Extract open ports
        jq -r '.ports[]? // empty' "$ip_file" 2>/dev/null \
          | sed "s/^/${ip}:/" \
          | anew "${SHODAN_OUT}/open-ports.txt" || true

        # Extract hostnames
        jq -r '.hostnames[]? // empty' "$ip_file" 2>/dev/null \
          | sort -u | anew "$FINAL_SUBS" || true

        # Extract CVEs / vulns
        jq -r '.vulns // {} | keys[]' "$ip_file" 2>/dev/null \
          | anew "${SHODAN_OUT}/cves.txt" || true

        # Extract banners / service info
        jq -r '.data[]? | "\(.port)/\(.transport) \(.product // "unknown") \(.version // "")"' \
          "$ip_file" 2>/dev/null \
          | sed "s/^/${ip} /" \
          | anew "${SHODAN_OUT}/services.txt" || true
      fi
    done < "$FINAL_IPS"
  fi

  # ── Shodan search query for org/domain ────────────────────────────────────
  info "Running Shodan search query for: hostname:${ROOT_DOMAIN}"
  curl -s "https://api.shodan.io/shodan/host/search?key=${SHODAN_API_KEY}&query=hostname:${ROOT_DOMAIN}&facets=port,org" \
    -o "${SHODAN_OUT}/search-results.json" 2>/dev/null || true

  if [[ -s "${SHODAN_OUT}/search-results.json" ]]; then
    # Pull IPs from search
    jq -r '.matches[]?.ip_str // empty' "${SHODAN_OUT}/search-results.json" 2>/dev/null \
      | sort -u | anew "$FINAL_IPS" || true
    # Pull hostnames from search
    jq -r '.matches[]?.hostnames[]? // empty' "${SHODAN_OUT}/search-results.json" 2>/dev/null \
      | sort -u | anew "$FINAL_SUBS" || true
    # Ports from search
    jq -r '.matches[]? | "\(.ip_str):\(.port)"' "${SHODAN_OUT}/search-results.json" 2>/dev/null \
      | sort -u | anew "${SHODAN_OUT}/open-ports.txt" || true
  fi

  # ── CVE summary ───────────────────────────────────────────────────────────
  if [[ -f "${SHODAN_OUT}/cves.txt" ]] && [[ -s "${SHODAN_OUT}/cves.txt" ]]; then
    local cve_count
    cve_count=$(wc -l < "${SHODAN_OUT}/cves.txt" | tr -d ' ')
    warn "Shodan found ${cve_count} CVE(s) → ${SHODAN_OUT}/cves.txt"
  fi

  local port_count
  port_count=$(wc -l < "${SHODAN_OUT}/open-ports.txt" 2>/dev/null | tr -d ' ')
  success "Shodan done — ${port_count} open ports discovered → ${SHODAN_OUT}/"
}

module_censys() {
  section "Censys Intelligence"

  if [[ -z "$CENSYS_PAT" ]]; then
    warn "No Censys Personal Access Token -- skipping."; return
  fi

  # Censys Platform API v3
  # Docs:  https://docs.censys.com/reference/get-started
  # Auth:  Authorization: Bearer <PAT>
  #
  # FREE-TIER REALITY (confirmed via live API testing):
  #   POST /v3/global/search/query      -> 403 Forbidden (requires paid plan + Org ID)
  #   GET  /v3/global/asset/host/{ip}   -> works for all accounts
  #
  # Strategy: seed IPs from DNS resolution + crt.sh, then enrich each IP
  # via the free host-lookup endpoint to pull dns.names (subdomains),
  # open ports, service banners, and software fingerprints.
  local CENSYS_BASE="https://api.platform.censys.io/v3/global"
  local CENSYS_AUTH="Authorization: Bearer ${CENSYS_PAT}"

  # -- Step 1: Seed IPs from DNS resolution + crt.sh -----------------------
  info "Censys: seeding IPs via DNS resolution and crt.sh..."
  local seed_ips_file="${CENSYS_OUT}/seed-ips.txt"
  : > "$seed_ips_file"

  # Resolve subdomains already known
  if [[ -s "$FINAL_SUBS" ]]; then
    while IFS= read -r sub; do
      [[ -z "$sub" ]] && continue
      dig +short "$sub" A 2>/dev/null \
        | grep -oE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' \
        | anew "$seed_ips_file" || true
    done < "$FINAL_SUBS"
  fi

  # Extra names from crt.sh, then resolve
  curl -s "https://crt.sh/?q=%.${ROOT_DOMAIN}&output=json" 2>/dev/null \
    | jq -r '.[].name_value' 2>/dev/null \
    | sed 's/\*\.//' | grep -v '\*' | sort -u \
    | while IFS= read -r name; do
        dig +short "$name" A 2>/dev/null \
          | grep -oE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
      done \
    | sort -u | anew "$seed_ips_file" || true

  # Merge seeds into global IP list
  [[ -s "$seed_ips_file" ]] && sort -u "$seed_ips_file" | anew "$FINAL_IPS" || true
  local seed_count
  seed_count=$(wc -l < "$seed_ips_file" 2>/dev/null | tr -d ' ')
  info "Censys: ${seed_count} IPs seeded for enrichment."

  # -- Step 2: Per-IP enrichment -- GET /v3/global/asset/host/{ip} ---------
  # Free for all users. Verified response schema:
  #   result.resource.ip
  #   result.resource.dns.names[]              <- all hostnames seen on this IP
  #   result.resource.dns.reverse_dns.names[]
  #   result.resource.services[].{port, transport_protocol, protocol}
  #   result.resource.services[].software[].product
  #   result.resource.services[].endpoints[].http.{status_code, uri}
  if [[ ! -s "$FINAL_IPS" ]]; then
    warn "Censys: no IPs to enrich -- run subdomain enum (--brt) or --shodan first."
    return
  fi

  info "Censys v3: enriching IPs via GET /asset/host/{ip}..."
  local host_detail_dir="${CENSYS_OUT}/hosts"
  mkdir -p "$host_detail_dir"

  local count=0
  while IFS= read -r ip; do
    [[ -z "$ip" ]] && continue
    [[ $count -ge 50 ]] && { info "Censys: 50 IP limit reached."; break; }
    local ip_file="${host_detail_dir}/${ip}.json"

    if [[ -f "$ip_file" ]]; then
      skip "$ip (censys cached)"
      ((count++)); continue
    fi

    curl -s "${CENSYS_BASE}/asset/host/${ip}" \
      -H "${CENSYS_AUTH}" \
      -o "$ip_file" 2>/dev/null || true
    sleep 0.3  # respect rate limits

    if [[ ! -s "$ip_file" ]]; then
      ((count++)); continue
    fi

    local rec_ip
    rec_ip=$(jq -r '.result.resource.ip // empty' "$ip_file" 2>/dev/null)
    if [[ -z "$rec_ip" ]]; then
      warn "  Censys ${ip}: $(jq -r '.detail // .title // "no data"' "$ip_file" 2>/dev/null)"
      ((count++)); continue
    fi

    info "  Censys enriched: ${ip}"

    # dns.names: primary subdomain source (all hostnames Censys observed on this IP)
    jq -r '.result.resource.dns.names[]? // empty' \
      "$ip_file" 2>/dev/null \
      | grep -F ".${ROOT_DOMAIN}" \
      | sed 's/^\*\.//' \
      | sort -u | anew "$FINAL_SUBS" || true

    # reverse_dns names as secondary source
    jq -r '.result.resource.dns.reverse_dns.names[]? // empty' \
      "$ip_file" 2>/dev/null \
      | grep -F ".${ROOT_DOMAIN}" \
      | sed 's/^\*\.//' \
      | sort -u | anew "$FINAL_SUBS" || true

    # Services: port/protocol/transport
    jq -r '.result.resource.services[]? | "\(.port)/\(.transport_protocol) \(.protocol)"' \
      "$ip_file" 2>/dev/null \
      | sed "s/^/${ip} /" \
      | anew "${CENSYS_OUT}/services.txt" || true

    # Open ports in ip:port/proto format (for port merging)
    jq -r '.result.resource.services[]? | "\(.port)/\(.transport_protocol)"' \
      "$ip_file" 2>/dev/null \
      | sed "s/^/${ip}:/" \
      | anew "${CENSYS_OUT}/open-ports.txt" || true

    # HTTP info from endpoint scans (v3 has no html_title; use status_code + uri)
    jq -r '.result.resource.services[]?.endpoints[]?.http | select(. != null) | "\(.status_code) \(.uri // "")"' \
      "$ip_file" 2>/dev/null \
      | grep -v '^$' \
      | sed "s/^/${ip}: /" \
      | anew "${CENSYS_OUT}/http-info.txt" || true

    # Software fingerprints
    jq -r '.result.resource.services[]?.software[]?.product? // empty | select(length > 0)' \
      "$ip_file" 2>/dev/null \
      | sort -u \
      | sed "s/^/${ip}: /" \
      | anew "${CENSYS_OUT}/software.txt" || true

    ((count++))
  done < "$FINAL_IPS"

  local enriched_subs
  enriched_subs=$(wc -l < "$FINAL_SUBS" 2>/dev/null | tr -d ' ')
  success "Censys enrichment: ${count} IPs processed, ${enriched_subs} total subdomains."

  # -- Merge Censys + Shodan port data -------------------------------------
  if [[ -f "${SHODAN_OUT}/open-ports.txt" ]] && [[ -f "${CENSYS_OUT}/open-ports.txt" ]]; then
    info "Merging Shodan + Censys port data..."
    cat "${SHODAN_OUT}/open-ports.txt" "${CENSYS_OUT}/open-ports.txt" 2>/dev/null \
      | sort -u > "${INTEL_PATH}/all-open-ports.txt"
    local total_ports
    total_ports=$(wc -l < "${INTEL_PATH}/all-open-ports.txt" | tr -d ' ')
    success "Merged intel: ${total_ports} unique IP:port entries -> ${INTEL_PATH}/all-open-ports.txt"
  elif [[ -f "${CENSYS_OUT}/open-ports.txt" ]]; then
    cp "${CENSYS_OUT}/open-ports.txt" "${INTEL_PATH}/all-open-ports.txt" 2>/dev/null || true
  fi

  success "Censys done -> ${CENSYS_OUT}/"
}

module_ports() {
  section "Port Scanning (Shodan + Censys + masscan + nmap)"

  # Step 1: Pull ports from Shodan if key is present
  if [[ -n "$SHODAN_API_KEY" ]]; then
    info "Pulling port data from Shodan (no active scanning)..."
    [[ ! -d "$SHODAN_OUT" ]] && mkdir -p "$SHODAN_OUT"

    curl -s "https://api.shodan.io/shodan/host/search?key=${SHODAN_API_KEY}&query=hostname:${ROOT_DOMAIN}" \
      -o "${SHODAN_OUT}/ports-search.json" 2>/dev/null || true

    jq -r '.matches[]? | "\(.ip_str):\(.port)"' \
      "${SHODAN_OUT}/ports-search.json" 2>/dev/null \
      | sort -u | tee "${PORTSCAN_PATH}/shodan-ports.txt" \
      | anew "${INTEL_PATH}/all-open-ports.txt" 2>/dev/null || true

    local sh_count
    sh_count=$(wc -l < "${PORTSCAN_PATH}/shodan-ports.txt" 2>/dev/null | tr -d ' ')
    success "Shodan: ${sh_count} IP:port pairs."
  fi

  # Step 2: Pull ports from Censys if PAT is present
  if [[ -n "$CENSYS_PAT" ]]; then
    info "Pulling port data from Censys (no active scanning)..."
    [[ -f "${CENSYS_OUT}/open-ports.txt" ]] && \
      cat "${CENSYS_OUT}/open-ports.txt" | anew "${PORTSCAN_PATH}/censys-ports.txt" || true

    local cs_count
    cs_count=$(wc -l < "${PORTSCAN_PATH}/censys-ports.txt" 2>/dev/null | tr -d ' ')
    success "Censys: ${cs_count} IP:port pairs."
  fi

  # Step 3: Active masscan sweep
  if need_tool masscan && [[ -s "$FINAL_IPS" ]]; then
    info "Masscan active sweep on discovered IPs..."
    if [[ ! -f "${PORTSCAN_PATH}/masscan.xml" ]]; then
      run "masscan -p 1-65535 --rate 10000 --wait 0 --open \
        -iL '${FINAL_IPS}' -oX '${PORTSCAN_PATH}/masscan.xml'"
    else
      skip "masscan.xml (already exists)"
    fi

    # Extract open ports from masscan
    grep 'portid' "${PORTSCAN_PATH}/masscan.xml" 2>/dev/null \
      | cut -d'"' -f10 | sort -n | uniq \
      | paste -s | sed 's/\s\+/,/g' \
      > "${PORTSCAN_PATH}/masscan-open-ports.txt" || true
  fi

  # Step 4: Merge all discovered ports → drive nmap
  local MERGED_PORTS=""
  if [[ -f "${PORTSCAN_PATH}/masscan-open-ports.txt" ]]; then
    MERGED_PORTS=$(cat "${PORTSCAN_PATH}/masscan-open-ports.txt")
  fi

  # Also collect port numbers from Shodan/Censys intel files
  local INTEL_PORTS=""
  if [[ -f "${INTEL_PATH}/all-open-ports.txt" ]]; then
    INTEL_PORTS=$(grep -oE ':[0-9]+' "${INTEL_PATH}/all-open-ports.txt" 2>/dev/null \
      | tr -d ':' | sort -n | uniq | paste -s | sed 's/\s\+/,/g' || true)
  fi

  # Merge both port lists
  local ALL_PORTS
  ALL_PORTS=$(echo "${MERGED_PORTS},${INTEL_PORTS}" | tr ',' '\n' \
    | grep -E '^[0-9]+$' | sort -n | uniq | paste -s | sed 's/\s\+/,/g' | sed 's/^,//;s/,$//')

  [[ -z "$ALL_PORTS" ]] && ALL_PORTS="21,22,23,25,53,80,110,143,443,445,3306,3389,8080,8443,8888"

  info "Consolidated open ports: ${ALL_PORTS}"
  echo "$ALL_PORTS" > "${PORTSCAN_PATH}/all-open-ports-merged.txt"

  # Step 5: Nmap service + version detection on merged port set
  if need_tool nmap && [[ -s "$FINAL_SUBS" ]]; then
    info "Nmap service scan on merged port list..."
    run "nmap -sVC -p '${ALL_PORTS}' -v -T4 -Pn \
      -iL '${FINAL_SUBS}' -oX '${PORTSCAN_PATH}/nmap-full.xml' \
      -oN '${PORTSCAN_PATH}/nmap-full.txt'" || true

    # Lightweight nmap per-subdomain fallback when no IPs/masscan
    if [[ ! -f "${PORTSCAN_PATH}/nmap-full.txt" ]] && $ALL_SUBS; then
      while IFS= read -r sub; do
        [[ -z "$sub" ]] && continue
        [[ -f "${PORTSCAN_PATH}/raw/${sub}.txt" ]] && { skip "$sub (nmap)"; continue; }
        run "nmap -T4 -sV '${sub}' \
          | sed '/^\(Nmap scan\|PORT\|[0-9]\)/!d' \
          | tee '${PORTSCAN_PATH}/raw/${sub}.txt'" || true
      done < "$FINAL_SUBS"
    fi
  fi

  success "Port scan complete → ${PORTSCAN_PATH}/"
}

module_bruteforce() {
  section "Subdomain Enumeration"

  if need_tool subfinder; then
    info "Subfinder..."
    if $ALL_SUBS && [[ -s "$FINAL_SUBS" ]]; then
      while IFS= read -r sub; do
        [[ -z "$sub" ]] && continue
        local out="${SUB_PATH}/raw/${sub}/subfinder.txt"
        [[ -f "$out" ]] && { skip "$sub (subfinder)"; continue; }
        mkdir -p "$(dirname "$out")"
        run "subfinder -d '${sub}' -t ${THREADS} -silent | sort -u | anew '${out}'"
      done < "$FINAL_SUBS"
    else
      run "subfinder -d '${DOMAIN}' -t ${THREADS} -silent | sort -u | anew '${FINAL_SUBS}'"
    fi
  fi

  if need_tool assetfinder; then
    info "Assetfinder..."
    run "assetfinder --subs-only '${DOMAIN}' | sort -u | grep -v '\\\\' | anew '${FINAL_SUBS}'"
  fi

  info "crt.sh passive enum..."
  curl -s "https://crt.sh/?q=%.${DOMAIN}&output=json" 2>/dev/null \
    | jq -r '.[].name_value' 2>/dev/null \
    | sed 's/\*\.//g' | sort -u | grep -v '\\' \
    | anew "$FINAL_SUBS" || true

  info "CertSpotter passive enum..."
  curl -s "https://api.certspotter.com/v1/issuances?domain=${DOMAIN}&expand=dns_names&expand=issuer" 2>/dev/null \
    | jq -r '.[].dns_names[]' 2>/dev/null \
    | sed 's/\*\.//g' | sort -u \
    | anew "$FINAL_SUBS" || true

  # Prefer Go httpx (ProjectDiscovery) over Python httpx (/usr/bin/httpx)
  local HTTPX_BIN=""
  if command -v "${HOME_DIR}/go/bin/httpx" &>/dev/null; then
    HTTPX_BIN="${HOME_DIR}/go/bin/httpx"
  elif httpx -version 2>&1 | grep -qi "projectdiscovery" 2>/dev/null; then
    HTTPX_BIN="httpx"
  fi
  if [[ -n "$HTTPX_BIN" ]]; then
    info "Probing live hosts with httpx (status-code + title)..."
    # -status-code and -title give the UI the '[200]' and page title it needs.
    # live-hosts.txt stores the rich lines (url [status] [title]);
    # FINAL_URLS gets only the clean URL (no brackets) so other tools aren't confused.
    cat "$FINAL_SUBS" \
      | "$HTTPX_BIN" -silent -threads "${THREADS}" -status-code -title \
      | strip_ansi \
      | tee "${SUB_PATH}/live-hosts.txt" \
      | awk '{print $1}' \
      | anew "$FINAL_URLS" || true
  else
    warn "ProjectDiscovery httpx not found — using curl-based probing..."
    while IFS= read -r sub; do
      [[ -z "$sub" ]] && continue
      local code
      code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "https://${sub}" 2>/dev/null || true)
      if [[ "$code" =~ ^[23] ]]; then
        # Write 'url [code]' format so the UI can parse the status
        printf 'https://%s [%s]\n' "$sub" "$code" \
          | tee -a "${SUB_PATH}/live-hosts.txt" > /dev/null || true
        echo "https://${sub}" | anew "$FINAL_URLS" || true
      fi
    done < "$FINAL_SUBS"
  fi

  success "Subdomain enum done — $(wc -l < "$FINAL_SUBS" | tr -d ' ') subdomains."
}

module_info() {
  section "WHOIS / ASN / DNS Info"
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"

  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    [[ -f "${INFO_PATH}/dns/${target}.txt" ]] && { skip "${target} (info)"; continue; }
    info "Recon on: ${target}"
    need_tool whois && run "whois '${target}' > '${INFO_PATH}/whois/${target}.txt' 2>/dev/null"
    need_tool asn   && run "asn -n '${target}' | anew '${INFO_PATH}/asn/${target}.txt'"
    if [[ -f "$FINALRECON" ]]; then
      run "python3 '${FINALRECON}' --url 'https://${target}' \
        -T ${THREADS} --headers --sslinfo --crawl --dns -o txt 2>/dev/null" || true
      find "${HOME_DIR}/.local/share/finalrecon/dumps/" -name "*${target}*" \
        -mindepth 1 -maxdepth 2 \
        -exec mv -f {} "${INFO_PATH}/dns/" \; 2>/dev/null || true
    fi
  done
  grep -roh 'https\?://[^"[:space:]]*' "${INFO_PATH}/" 2>/dev/null \
    | sort -u | anew "$FINAL_URLS" || true
  success "Info done → ${INFO_PATH}/"
}

module_dns() {
  section "DNS Enumeration (dnsx)"
  need_tool dnsx || return
  run "cat '${FINAL_SUBS}' | dnsx -silent -a -cname -mx -txt -resp | strip_ansi | tee '${FINAL_DNS}'"
  success "DNS done → ${FINAL_DNS}"
}

module_gen() {
  section "AltDNS Permutation"
  local bin="altdns"
  if ! command -v altdns &>/dev/null; then
    [[ -f "${ALTDNS}/altdns.py" ]] && bin="python3 ${ALTDNS}/altdns.py" || { warn "altdns not found."; return; }
  fi
  local OUT="${PATTERNS_PATH}/altdns-resolved.txt"
  run "${bin} -i '${FINAL_SUBS}' -o '${PATTERNS_PATH}/altdns-output.txt' \
    -w '${WL_SUBS_5K}' -r -s '${OUT}'"
  [[ -f "$OUT" ]] && cat "$OUT" | anew "$FINAL_SUBS" || true
  success "AltDNS done."
}

module_resolve() {
  section "Resolving Hosts (massdns)"
  local MASSDNS="${RECON_DIR}/massdns/bin/massdns"
  local RESOLVERS="${RECON_DIR}/massdns/lists/resolvers.txt"
  [[ ! -f "$MASSDNS" ]] && { warn "massdns not found."; return; }

  local RAW="${IP_PATH}/massdns.raw"
  run "cat '${FINAL_SUBS}' | sort -u | sed '/^$/d' \
    | '${MASSDNS}' -r '${RESOLVERS}' -q -t A -o S -w '${RAW}'"
  grep ' A ' "$RAW" | cut -d'A' -f2 | tr -d ' ' | sort -u | anew "$FINAL_IPS" || true
  grep ' A ' "$RAW" | cut -d'A' -f1 | tr -d ' ' | sed 's/.$//' \
    | sort -u | anew "${SUB_PATH}/massdns.txt" || true
  success "Resolve done → ${FINAL_IPS}"
}

module_vhost() {
  section "Vhost Bruteforce"
  local DOMAIN_IP
  # Filter to a real IPv4 address -- dig can return CNAMEs before IPs which
  # would cause ffuf to reject the URL and print its help menu.
  DOMAIN_IP=$(dig +short "$DOMAIN" 2>/dev/null \
    | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1)

  if need_tool ffuf && [[ -n "$DOMAIN_IP" ]]; then
    info "ffuf vhost bruteforce against ${DOMAIN_IP} (Host: FUZZ.${ROOT_DOMAIN})"
    # Call ffuf directly (not via run/eval) to avoid nested-quoting issues.
    # -noninteractive is required in ffuf v2.x when there is no TTY -- without
    # it the interactive console detects no terminal and exits with the help menu.
    ffuf \
      -w "${WL_VHOST}" \
      -u "http://${DOMAIN_IP}" \
      -H "Host: FUZZ.${ROOT_DOMAIN}" \
      -t "${THREADS}" \
      -mc 200,301,302,401,403 \
      -o "${VHOST_PATH}/ffuf-vhosts.json" \
      -of json \
      -noninteractive \
      -s \
      2>/dev/null || true
    jq -r '.results[].input.FUZZ' "${VHOST_PATH}/ffuf-vhosts.json" 2>/dev/null \
      | sed "s/$/.${ROOT_DOMAIN}/" | anew "$FINAL_VHOSTS" || true
  elif need_tool gobuster; then
    run "gobuster vhost -u 'https://${DOMAIN}' -w '${WL_VHOST}' \
      -t ${THREADS} --append-domain -o '${FINAL_VHOSTS}'"
  else
    warn "Neither ffuf nor gobuster available -- skipping vhost bruteforce."
  fi
  success "Vhost done → ${FINAL_VHOSTS}"
}

module_takeover() {
  section "Subdomain Takeover (subjack)"
  need_tool subjack || return
  local TMP="${SUB_PATH}/subjack-raw.txt"
  local CMD="subjack -w '${FINAL_SUBS}' -a -ssl -t ${THREADS} -v -o '${TMP}'"

  if [[ -f "$SUBJACK_FP" ]] && subjack -h 2>&1 | grep -q -- '-c'; then
    CMD+=" -c '${SUBJACK_FP}'"
  elif [[ -f "$SUBJACK_FP" ]]; then
    warn "subjack does not support the -c flag in this environment; using built-in fingerprints."
  fi

  run "$CMD" || true
  grep -v 'Not Vulnerable' "$TMP" 2>/dev/null | anew "$FINAL_TAKEOVER" || true
  [[ -f "$TMP" ]] && rm -f "$TMP"
  success "Takeover done → ${FINAL_TAKEOVER}"
}

module_waf() {
  section "WAF Detection (wafw00f)"
  need_tool wafw00f || return
  if $ALL_SUBS && [[ -s "$FINAL_SUBS" ]]; then
    while IFS= read -r sub; do
      [[ -z "$sub" ]] && continue
      run "wafw00f 'https://${sub}' 2>/dev/null | anew '${FINAL_WAF}'"
    done < "$FINAL_SUBS"
  else
    run "wafw00f 'https://${DOMAIN}' | tee '${FINAL_WAF}'"
  fi
  success "WAF done → ${FINAL_WAF}"
}

module_visual() {
  section "Screenshots"
  if need_tool gowitness; then
    run "gowitness file -f '${FINAL_SUBS}' \
      --screenshot-path '${SCREENSHOT_PATH}' --threads ${THREADS} --log-level error"
  elif need_tool aquatone; then
    run "cat '${FINAL_SUBS}' | aquatone -out '${SCREENSHOT_PATH}' \
      -threads ${THREADS} -silent"
  fi
  success "Screenshots → ${SCREENSHOT_PATH}"
}

module_known() {
  section "Known URL Discovery (Wayback + GAU + gf)"
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"

  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    local WB_OUT="${URL_PATH}/wayback/${target}.txt"
    [[ -f "$WB_OUT" ]] && { skip "${target} (known-urls)"; continue; }
    local TMP="${URL_PATH}/wb_tmp_${target}.txt"
    need_tool waybackurls && \
      echo "$target" | waybackurls 2>/dev/null \
        | grep -Ev '\.(css|jpg|jpeg|png|ico|svg|gif|woff|ttf)$' \
        | sort -u > "$TMP" || true
    need_tool gau && \
      echo "$target" | gau --subs 2>/dev/null \
        | grep -Ev '\.(css|jpg|jpeg|png|ico|svg|gif|woff|ttf)$' \
        | sort -u | anew "$TMP" || true
    [[ -f "$TMP" ]] && { sort -u "$TMP" | anew "$WB_OUT"; cat "$WB_OUT" | anew "$FINAL_URLS"; rm -f "$TMP"; }
  done

  if need_tool gf; then
    for pat in ssrf sqli xss lfi idor redirect rce; do
      cat "$FINAL_URLS" 2>/dev/null | grep '=' \
        | gf "$pat" 2>/dev/null | sort -u \
        | anew "${VULN_PATH}/${pat}/urls.txt" || true
    done
  fi
  success "Known URLs done → ${FINAL_URLS}"
}

module_spider() {
  section "Web Spidering (hakrawler)"
  need_tool hakrawler || return

  # Build target list from live-hosts.txt (already HTTP-probed) so we only
  # crawl targets that actually responded. Fall back to final-subs or root domain.
  local targets=()
  if [[ -s "${SUB_PATH}/live-hosts.txt" ]]; then
    while IFS= read -r line; do
      local url; url=$(echo "$line" | awk '{print $1}')
      [[ -n "$url" ]] && targets+=("$url")
    done < "${SUB_PATH}/live-hosts.txt"
  elif $ALL_SUBS && [[ -s "$FINAL_SUBS" ]]; then
    while IFS= read -r sub; do
      [[ -n "$sub" ]] && targets+=("https://${sub}")
    done < "$FINAL_SUBS"
  else
    targets=("https://${DOMAIN}")
  fi

  info "Crawling ${#targets[@]} live target(s) with hakrawler..."
  for url in "${targets[@]}"; do
    [[ -z "$url" ]] && continue
    # Pass a real browser User-Agent so WAF/CDN bot-filters are bypassed.
    # -insecure skips TLS errors on internal/staging hosts.
    echo "$url" | hakrawler -d 2 -subs -insecure \
      -h "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36" \
      -t "${THREADS}" 2>/dev/null \
      | strip_ansi | grep -Ev '^[[:space:]]*$' | anew "$FINAL_URLS" || true
  done

  # Harvest JS URLs discovered during crawl
  grep -iE '\.js(\?|$)' "$FINAL_URLS" 2>/dev/null | sort -u | anew "$FINAL_JS" || true

  # Extract API endpoints from discovered URLs
  if [[ -s "$FINAL_URLS" ]]; then
    info "Extracting API endpoints from crawled URLs..."
    grep -iE '(/api/|/v[0-9]+/|/graphql|/rest/|/swagger|/openapi|/webhook)' \
      "$FINAL_URLS" 2>/dev/null | sort -u | anew "${API_PATH}/endpoints-from-urls.txt" || true
  fi
  success "Spider done → ${FINAL_URLS}"
}

module_broken() {
  section "Broken Link Checker (blc)"
  need_tool blc || return
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"
  local BROKEN_OUT="${URL_PATH}/broken-links.txt"
  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    local RAW="${URL_PATH}/links/raw/${target}.txt"
    [[ -f "$RAW" ]] && { skip "${target} (blc)"; continue; }
    blc "https://${target}" --filter-level 3 2>/dev/null \
      | sort -u | tee -a "$RAW" || true
    grep 'BROKEN' "$RAW" 2>/dev/null \
      | grep -oE 'https?://[^ ]+' | sort -u | anew "$BROKEN_OUT" || true
    grep -oE 'https?://[^ ]+\.js' "$RAW" 2>/dev/null \
      | sort -u | anew "$FINAL_JS" || true
  done
  success "Broken links done → ${BROKEN_OUT}"
}

module_params() {
  section "Parameter Discovery (arjun)"
  need_tool arjun || return
  run "arjun -i '${FINAL_URLS}' -t ${THREADS} -m GET,POST -d 2 -oT '${FINAL_PARAMS}'"
  success "Arjun done → ${FINAL_PARAMS}"
}

module_dir() {
  section "Directory Fuzzing (feroxbuster)"
  need_tool feroxbuster || { warn "feroxbuster not found — skipping directory brute-force."; return; }

  # ── Interactive wordlist selection ────────────────────────────────────────
  local ACTIVE_WL="$WL_FUZZ"

  # Only prompt when we're attached to a real terminal (not piped/CI).
  if [[ -t 0 ]]; then
    echo ""
    echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════════╗${NC}"
    echo -e "${BOLD}${CYAN}║  Directory Wordlist Selection                    ║${NC}"
    echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════════════╝${NC}"
    echo -e "${CYAN}[*]${NC} Default wordlist: ${BOLD}${ACTIVE_WL}${NC}"
    echo ""
    echo -e "  ${BOLD}[1]${NC} Use default wordlist (recommended)"
    echo -e "  ${BOLD}[2]${NC} Enter a custom wordlist path"
    echo ""
    local CHOICE
    while true; do
      printf "%b" "${YELLOW}[?]${NC} Your choice [1/2]: "
      read -r CHOICE < /dev/tty
      case "$CHOICE" in
        1)
          info "Using default wordlist: ${ACTIVE_WL}"
          break
          ;;
        2)
          printf "%b" "${YELLOW}[?]${NC} Enter full path to custom wordlist: "
          read -r CUSTOM_WL < /dev/tty
          if [[ -z "$CUSTOM_WL" ]]; then
            warn "No path entered — falling back to default wordlist."
          elif [[ ! -f "$CUSTOM_WL" ]]; then
            warn "File not found: '${CUSTOM_WL}' — falling back to default wordlist."
          else
            ACTIVE_WL="$CUSTOM_WL"
            info "Using custom wordlist: ${ACTIVE_WL}"
          fi
          break
          ;;
        *)
          warn "Invalid choice '${CHOICE}'. Please enter 1 or 2."
          ;;
      esac
    done
    echo ""
  fi

  if [[ ! -f "$ACTIVE_WL" ]]; then
    warn "Wordlist not found: ${ACTIVE_WL} — skipping directory brute-force."
    return
  fi

  # ── Build target list ─────────────────────────────────────────────────────
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"

  mkdir -p "${DIRECTORY_PATH}/feroxbuster"

  # ── Run feroxbuster per target ────────────────────────────────────────────
  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue

    local OUT_JSON="${DIRECTORY_PATH}/feroxbuster/${target}.json"
    local ERR_LOG="${DIRECTORY_PATH}/feroxbuster/${target}.err"

    if [[ -s "$OUT_JSON" ]]; then
      skip "${target} (feroxbuster)"
      # Still harvest any previously found URLs into FINAL_DIRS
      jq -r 'select(.type=="response") | "\(.status) \(.url)"' "$OUT_JSON" 2>/dev/null \
        | anew "$FINAL_DIRS" || true
      continue
    fi

    info "feroxbuster → https://${target}  (wordlist: ${ACTIVE_WL})"
    # Notes on flags:
    #   --insecure   : ignore TLS cert errors (self-signed / staging hosts)
    #   --timeout 10 : per-request timeout in seconds
    #   --no-state   : don't write a resume-state file alongside the JSON
    #   --json / -o  : write NDJSON results to the output file
    #   stderr → ERR_LOG so errors are visible after the run instead of /dev/null
    feroxbuster \
      -u "https://${target}" \
      -w "$ACTIVE_WL" \
      -t "${THREADS}" \
      -s 200,204,301,302,307,401,403,405 \
      --insecure \
      --timeout 10 \
      --no-state \
      --json \
      -o "$OUT_JSON" \
      2>"$ERR_LOG" || true

    # Show any feroxbuster errors so silent failures are obvious
    if [[ -s "$ERR_LOG" ]]; then
      warn "feroxbuster stderr for ${target}:"
      cat "$ERR_LOG" >&2
    fi

    # Extract discovered URLs (status + URL) into final-directories.txt
    if [[ -f "$OUT_JSON" ]] && [[ -s "$OUT_JSON" ]]; then
      jq -r 'select(.type=="response") | "\(.status) \(.url)"' "$OUT_JSON" 2>/dev/null \
        | anew "$FINAL_DIRS" || true
    else
      warn "No output JSON produced for ${target} — check ${ERR_LOG} for details."
    fi
  done

  local dir_count
  dir_count=$(wc -l < "$FINAL_DIRS" 2>/dev/null | tr -d ' ')
  success "Dir fuzzing done — ${dir_count:-0} paths found → ${FINAL_DIRS}"
}

module_aws() {
  section "AWS S3 Bucket Enumeration"

  # ── Build / validate the wordlist ─────────────────────────────────────────
  # WL_AWS may point to a file that doesn't exist yet.
  # Always append company-derived guesses so we have at minimum a useful list.
  local aws_wl="${AWS_PATH}/aws-targets.txt"
  {
    # Seed from the configured wordlist if it actually exists
    [[ -f "$WL_AWS" ]] && cat "$WL_AWS"
    # Always include company-name derived bucket guesses
    local co="${COMPANY_SAFE,,}"
    local rd="${ROOT_DOMAIN%%.*}"
    for prefix in "$co" "$rd" "${co}-dev" "${co}-prod" "${co}-staging" \
                  "${co}-backup" "${co}-assets" "${co}-static" "${co}-data" \
                  "${co}-cdn" "${co}-uploads" "${co}-media" "${co}-logs" \
                  "${rd}-dev" "${rd}-prod" "${rd}-staging" "${rd}-backup"; do
      echo "$prefix"
    done
  } | sort -u > "$aws_wl"

  if [[ -f "${RECON_DIR}/bucket_finder/bucket_finder.rb" ]]; then
    # Valid regions: us (Standard), ie (Ireland), nc (N. California), si (Singapore), to (Tokyo)
    run "ruby '${RECON_DIR}/bucket_finder/bucket_finder.rb' \
      '$aws_wl' --region us --region ie 2>/dev/null \
      | tee '${AWS_PATH}/bucket-finder.txt'" || true
  fi
  # Keep org-guesses as a plain reference list (independent of bucket_finder)
  cp "$aws_wl" "${AWS_PATH}/org-guesses.txt" 2>/dev/null || true
  success "AWS enum done → ${AWS_PATH}/"
}

module_github() {
  section "GitHub Secret Search (gitGraber + git-hound)"

  # ── gitGraber ────────────────────────────────────────────────────────────
  # gitGraber has NO -g/--github-token CLI flag. Authentication is done via
  # the GITHUB_TOKENS list in its config.py. We patch the list in-place,
  # run the scan, then restore the original to avoid leaking tokens in the file.
  if [[ -f "$GITGRABER" ]] && [[ -n "$GITHUB_TOKEN" ]]; then
    local GRABER_CFG; GRABER_CFG="$(dirname "$GITGRABER")/config.py"
    local GRABER_CFG_BAK="${GRABER_CFG}.bak"
    if [[ -f "$GRABER_CFG" ]]; then
      cp "$GRABER_CFG" "$GRABER_CFG_BAK" 2>/dev/null || true
      # Inject token as the sole entry in GITHUB_TOKENS
      sed -i "s|GITHUB_TOKENS = \[.*\]|GITHUB_TOKENS = ['${GITHUB_TOKEN}']|" \
        "$GRABER_CFG" 2>/dev/null || true
    fi
    run "python3 '${GITGRABER}' -t ${THREADS} -k '${WL_GITHUB}' \
      -q '${ROOT_DOMAIN}' 2>/dev/null \
      | anew '${GITHUB_PATH}/secrets/gitgraber.txt'" || true
    # Restore original config
    [[ -f "$GRABER_CFG_BAK" ]] && mv "$GRABER_CFG_BAK" "$GRABER_CFG" 2>/dev/null || true
  elif [[ -f "$GITGRABER" ]]; then
    run "python3 '${GITGRABER}' -t ${THREADS} -k '${WL_GITHUB}' \
      -q '${ROOT_DOMAIN}' 2>/dev/null \
      | anew '${GITHUB_PATH}/secrets/gitgraber.txt'" || true
  fi

  # ── git-hound ─────────────────────────────────────────────────────────────
  local GITHOUND_BIN="${GITHOUND}/git-hound"
  if [[ -f "$GITHOUND_BIN" ]]; then
    local GITHOUND_CFG="${GITHOUND}/config.yml"
    local GITHOUND_EXAMPLE="${GITHOUND}/config.example.yml"

    # Auto-create config.yml from the bundled example template if absent
    if [[ ! -f "$GITHOUND_CFG" ]] && [[ -f "$GITHOUND_EXAMPLE" ]]; then
      cp "$GITHOUND_EXAMPLE" "$GITHOUND_CFG" 2>/dev/null || true
    fi

    # Inject GitHub token into the config (correct key: github_access_token)
    if [[ -n "$GITHUB_TOKEN" ]] && [[ -f "$GITHOUND_CFG" ]]; then
      sed -i "s|github_access_token:.*|github_access_token: \"${GITHUB_TOKEN}\"|" \
        "$GITHOUND_CFG" 2>/dev/null || true
    fi

    # Also export as env var fallback
    export GITHOUND_GITHUB_TOKEN="${GITHUB_TOKEN:-}"

    # IMPORTANT: pass --rules as an absolute path.
    # git-hound defaults to 'rules/' (relative to CWD), which breaks when the
    # script is not run from inside the git-hound install directory.
    local githound_cfg_arg=""
    [[ -f "$GITHOUND_CFG" ]] && githound_cfg_arg="--config-file '${GITHOUND_CFG}'"

    run "cat '${FINAL_SUBS}' \
      | '${GITHOUND_BIN}' ${githound_cfg_arg} \
        --rules '${GITHOUND}/rules/' \
        --dig-files --dig-commits 2>/dev/null \
      | tee '${GITHUB_PATH}/secrets/githound.txt'" || true
  fi

  if [[ -d "$DVCS_RIPPER" ]] && $ALL_SUBS && [[ -s "$FINAL_SUBS" ]]; then
    info "DVCS Ripper: .git/.svn exposure check..."
    while IFS= read -r sub; do
      [[ -z "$sub" ]] && continue
      run "'${DVCS_RIPPER}/rip-git.pl' -v -u 'https://${sub}/.git' \
        -d '${GITHUB_PATH}/dvcs/${sub}-git' 2>/dev/null" || true
    done < "$FINAL_SUBS"
  fi
  success "GitHub recon done → ${GITHUB_PATH}/secrets/"
}

module_js() {
  section "JavaScript Research"
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"

  # ── Step 1: Discover JS files from live hosts by scraping HTML ──────────
  info "Discovering JS files from live hosts..."
  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    # Extract <script src="..."> references from the page
    curl -s --max-time 10 "https://${target}" 2>/dev/null \
      | grep -oEi 'src=["\x27][^"\x27]*\.js[^"\x27]*["\x27]' \
      | sed "s/src=[\"']//;s/[\"']$//" \
      | sed "s|^//|https://|;s|^/|https://${target}/|" \
      | grep -E '^https?://' | sort -u | anew "$FINAL_JS" || true
  done

  # ── Step 2: Pull JS URLs from previously collected URLs (wayback/gau) ──
  if [[ -s "$FINAL_URLS" ]]; then
    info "Extracting JS URLs from URL corpus..."
    grep -iE '\.js(\?|$)' "$FINAL_URLS" 2>/dev/null \
      | sort -u | anew "$FINAL_JS" || true
  fi

  # ── Step 3: Use getsrc.py for deeper JS extraction ─────────────────────
  if [[ -f "$GETSRC" ]]; then
    info "Running getsrc.py..."
    for target in "${targets[@]}"; do
      [[ -z "$target" ]] && continue
      python3 "$GETSRC" "https://${target}" 2>/dev/null \
        | grep -oE 'https?://[^ ]+' | tr -d '()[]' | sed '/^$/d' \
        | sort -u | anew "$FINAL_JS" || true
    done
  fi

  local js_count
  js_count=$(wc -l < "$FINAL_JS" 2>/dev/null | tr -d ' ')
  info "Total JS files discovered: ${js_count}"

  # ── Step 4: Fetch JS file contents and analyze ─────────────────────────
  if [[ -s "$FINAL_JS" ]]; then
    info "Fetching JS file contents for analysis..."
    local js_fetched=0
    while IFS= read -r jsurl; do
      [[ -z "$jsurl" ]] && continue

      # Create a safe filename from the URL
      local safe_name
      safe_name=$(echo "$jsurl" | sed 's|https\?://||;s|[/:?&=]|_|g' | cut -c1-200)
      local js_file="${JS_ANALYSIS_PATH}/${safe_name}.js"

      # Skip if already fetched
      [[ -f "$js_file" ]] && { ((js_fetched++)); continue; }

      # Fetch with timeout
      curl -s --max-time 15 -L "$jsurl" -o "$js_file" 2>/dev/null || true

      # Only keep non-empty files that look like JavaScript (not HTML error pages)
      if [[ -s "$js_file" ]]; then
        local first_line
        first_line=$(head -c 100 "$js_file")
        if echo "$first_line" | grep -q '<!DOCTYPE\|<html' 2>/dev/null; then
          rm -f "$js_file"  # HTML error page, not JS
        else
          ((js_fetched++))
        fi
      else
        rm -f "$js_file" 2>/dev/null
      fi
    done < "$FINAL_JS"
    info "Fetched ${js_fetched} JS files."

    # ── Step 5: Extract API endpoints from JS contents ─────────────────
    info "Extracting API endpoints from JS files..."
    local API_FROM_JS="${API_PATH}/endpoints-from-js.txt"

    # Pattern: /api/... or /v1/... or /v2/... etc paths in strings
    grep -rohE '["'"'"']/?(api|v[0-9]+|graphql|rest|internal|private|admin|auth|oauth|users?|accounts?|webhook)[/][a-zA-Z0-9/_-]{2,}["'"'"']' \
      "${JS_ANALYSIS_PATH}/"*.js 2>/dev/null \
      | tr -d "\"'" | sort -u | anew "$API_FROM_JS" || true

    # Pattern: full URLs pointing to API endpoints
    grep -rohE 'https?://[a-zA-Z0-9._-]+(/api/|/v[0-9]+/|/graphql|/rest/)[a-zA-Z0-9/_?&=.-]*' \
      "${JS_ANALYSIS_PATH}/"*.js 2>/dev/null \
      | sort -u | anew "$API_FROM_JS" || true

    # Pattern: fetch/axios/XMLHttpRequest URL arguments
    grep -rohE '(fetch|axios\.(get|post|put|delete|patch)|\.open)\s*\(\s*['"'"'"`][^'"'"'"`]{5,}['"'"'"`]' \
      "${JS_ANALYSIS_PATH}/"*.js 2>/dev/null \
      | grep -oE '['"'"'"`][^'"'"'"`]+['"'"'"`]' | tr -d "\"'\`" \
      | sort -u | anew "$API_FROM_JS" || true

    local api_count
    api_count=$(wc -l < "$API_FROM_JS" 2>/dev/null | tr -d ' ')
    success "Found ${api_count} API endpoints from JS files."

    # ── Step 6: Extract secrets/tokens/keys from JS ──────────────────
    info "Scanning JS files for exposed secrets..."
    local JS_SECRETS="${JS_ANALYSIS_PATH}/js-secrets-found.txt"

    # Common secret patterns
    grep -rohnE \
      '(api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|bearer|secret[_-]?key|private[_-]?key|client[_-]?secret|password|passwd|aws[_-]?access|aws[_-]?secret|AKIA[0-9A-Z]{16})\s*[:=]\s*['"'"'"][^'"'"'"]{8,}['"'"'"]' \
      "${JS_ANALYSIS_PATH}/"*.js 2>/dev/null \
      | sort -u | anew "$JS_SECRETS" || true

    # AWS keys pattern
    grep -rohnE 'AKIA[0-9A-Z]{16}' \
      "${JS_ANALYSIS_PATH}/"*.js 2>/dev/null \
      | sort -u | anew "$JS_SECRETS" || true

    # Google API keys
    grep -rohnE 'AIza[0-9A-Za-z_-]{35}' \
      "${JS_ANALYSIS_PATH}/"*.js 2>/dev/null \
      | sort -u | anew "$JS_SECRETS" || true

    # JWT tokens
    grep -rohnE 'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}' \
      "${JS_ANALYSIS_PATH}/"*.js 2>/dev/null \
      | sort -u | anew "$JS_SECRETS" || true

    if [[ -s "$JS_SECRETS" ]]; then
      local secret_count
      secret_count=$(wc -l < "$JS_SECRETS" | tr -d ' ')
      warn "⚠ Found ${secret_count} potential secrets in JS files! → ${JS_SECRETS}"
    fi
  fi

  # ── Step 7: LinkFinder for deeper endpoint extraction ──────────────────
  # IMPORTANT: LinkFinder's own CLI output does not echo back which JS file
  # it was given, so each line is tagged here with "source -> link" before
  # it's written. Without this tag, every discovered endpoint becomes
  # impossible to trace back to the JS file it came from once merged into
  # one flat file — gen_report.py / render.py rely on this exact delimiter
  # (parse_linkfinder_line) to rebuild that mapping for the UI.
  if [[ -f "$LINKFINDER" ]] && [[ -s "$FINAL_JS" ]]; then
    info "Running LinkFinder..."
    local LF_OUT="${JS_PATH}/linkfinder-output.txt"
    while IFS= read -r jsurl; do
      [[ -z "$jsurl" ]] && continue
      python3 "$LINKFINDER" -i "$jsurl" -o cli 2>/dev/null \
        | strip_ansi \
        | grep -v '^\[' \
        | sed '/^[[:space:]]*$/d' \
        | while IFS= read -r found; do
            printf '%s -> %s\n' "$jsurl" "$found"
          done \
        | anew "$LF_OUT" || true
    done < "$FINAL_JS"
    grep -oE 'https?://[^ ]+$' "$LF_OUT" 2>/dev/null | anew "$FINAL_URLS" || true
    # Relative-path discoveries (e.g. "/api/v2/users") get resolved against
    # their source JS file's host before merging in, so they're still
    # captured as full URLs rather than silently dropped.
    awk -F' -> ' '$2 !~ /^https?:\/\// { print $1 "\t" $2 }' "$LF_OUT" 2>/dev/null \
      | while IFS=$'\t' read -r src rel; do
          [[ -z "$rel" ]] && continue
          local host
          host=$(echo "$src" | sed -E 's#^https?://##; s#/.*$##')
          [[ -z "$host" ]] && continue
          if [[ "$rel" == /* ]]; then
            printf 'https://%s%s\n' "$host" "$rel"
          fi
        done | sort -u | anew "$FINAL_URLS" || true
    # Also extract API endpoints from LinkFinder output (source tag preserved on the line)
    grep -iE '(/api/|/v[0-9]+/|/graphql|/rest/)' "$LF_OUT" 2>/dev/null \
      | sort -u | anew "${API_PATH}/endpoints-from-linkfinder.txt" || true
    local lf_count
    lf_count=$(wc -l < "$LF_OUT" 2>/dev/null | tr -d ' ')
    success "LinkFinder done — ${lf_count} endpoints mapped to their source JS files → ${LF_OUT}"
  fi

  # ── Step 8: getjswords (word extraction for custom wordlists) ──────────
  if [[ -f "$GETJSWORDS" ]] && [[ -s "$FINAL_JS" ]]; then
    python3 "$GETJSWORDS" "$FINAL_JS" 2>/dev/null \
      | anew "${JS_PATH}/js-words.txt" || true
  fi

  # ── Step 9: repo-supervisor for leaks ──────────────────────────────────
  if [[ -d "${RECON_DIR}/repo-supervisor" ]]; then
    node "${RECON_DIR}/repo-supervisor/dist/cli.js" "$JS_PATH" 2>/dev/null \
      | anew "${JS_PATH}/js-secrets.txt" || true
  fi

  # ── Step 10: Merge all API endpoints into a single file ────────────────
  info "Merging all discovered API endpoints..."
  cat "${API_PATH}"/endpoints-from-*.txt 2>/dev/null \
    | sort -u > "${API_PATH}/all-endpoints.txt" || true
  local total_api
  total_api=$(wc -l < "${API_PATH}/all-endpoints.txt" 2>/dev/null | tr -d ' ')
  success "JS done — ${total_api} API endpoints total → ${API_PATH}/"
}

module_apidocs() {
  section "API Documentation Discovery (Swagger/OpenAPI/GraphQL/WSDL)"
  need_tool curl || return
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"

  local DOCS_OUT="${API_PATH}/api-docs.txt"
  local GRAPHQL_OUT="${API_PATH}/graphql-introspection.txt"

  # Common paths where API contracts/specs are exposed. Per fast-checking.md:
  # "Check API Documentation (Public, Swagger/OpenAPI)" and
  # "Capture API contracts (OpenAPI/GraphQL) and diff against observed traffic".
  local -a doc_paths=(
    "swagger.json" "swagger.yaml" "swagger.yml"
    "openapi.json" "openapi.yaml" "openapi.yml"
    "api-docs" "api-docs.json" "v1/api-docs" "v2/api-docs" "v3/api-docs"
    "swagger-ui.html" "swagger-ui/" "api/swagger.json" "api/swagger-ui.html"
    "api/openapi.json" "api/v1/swagger.json" "api/v2/swagger.json"
    ".well-known/openapi.json" ".well-known/ai-plugin.json"
    "redoc" "api/redoc" "docs" "api/docs" "documentation"
    "graphql/schema.json" "graphiql" "playground"
    "wsdl" "?wsdl" "service.wsdl" "api.wsdl"
    "api/v1" "api/v2" "api/v3"
  )

  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    for path in "${doc_paths[@]}"; do
      local url="https://${target}/${path}"
      local code
      code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 -k "$url" 2>/dev/null) || continue
      # 200/401 confirm the endpoint exists. Accept 403 only when it is path-specific:
      # probe a random canary path first -- if that also returns 403 the whole site is
      # WAF-blocked and every 403 is a false positive.
      if [[ "$code" == "200" || "$code" == "401" ]]; then
        printf '%s [%s]\n' "$url" "$code" | anew "$DOCS_OUT" || true
      elif [[ "$code" == "403" ]]; then
        local canary_code
        canary_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -k \
          "https://${target}/ee7f3a-does-not-exist-canary" 2>/dev/null) || true
        if [[ "$canary_code" != "403" ]]; then
          printf '%s [%s]\n' "$url" "$code" | anew "$DOCS_OUT" || true
        fi
      fi
    done
  done

  # GraphQL introspection probe — only against endpoints we already suspect are GraphQL
  if need_tool curl; then
    local -a graphql_candidates=("graphql" "api/graphql" "v1/graphql" "graphiql")
    for target in "${targets[@]}"; do
      [[ -z "$target" ]] && continue
      for gpath in "${graphql_candidates[@]}"; do
        local gurl="https://${target}/${gpath}"
        local resp
        resp=$(curl -s --max-time 8 -k -X POST "$gurl" \
          -H 'Content-Type: application/json' \
          --data '{"query":"{__schema{types{name}}}"}' 2>/dev/null) || continue
        if echo "$resp" | grep -q '"__schema"\|"types"'; then
          printf '%s -> introspection ENABLED (schema types exposed)\n' "$gurl" \
            | anew "$GRAPHQL_OUT" || true
        elif echo "$resp" | grep -qi '"errors"' && echo "$resp" | grep -qi 'graphql\|query'; then
          printf '%s -> GraphQL endpoint confirmed, introspection appears disabled\n' "$gurl" \
            | anew "$GRAPHQL_OUT" || true
        fi
      done
    done
  fi

  local docs_count
  docs_count=$(wc -l < "$DOCS_OUT" 2>/dev/null | tr -d ' ')
  if [[ "${docs_count:-0}" -gt 0 ]]; then
    warn "Found ${docs_count} exposed API documentation endpoint(s) → ${DOCS_OUT}"
  else
    info "No common API documentation paths found."
  fi
  success "API doc discovery done → ${API_PATH}/"
}

module_debugparams() {
  section "Debug Parameter Probing"
  need_tool curl || return
  [[ ! -s "$FINAL_URLS" ]] && { warn "No URLs to test — run --known/--spider first."; return; }

  local DEBUG_OUT="${URL_PATH}/debug-params.txt"
  # Per fast-checking.md: "Test for debug parameters"
  local -a debug_params=("debug" "test" "dev" "verbose" "trace" "xdebug" "phpinfo" "_debug" "debug_mode")

  # Sample a bounded set of unique URLs that already carry a query string,
  # so this stays fast rather than re-fuzzing the entire corpus.
  local -a sample_urls
  mapfile -t sample_urls < <(grep '?' "$FINAL_URLS" 2>/dev/null | sed -E 's/\?.*$//' | sort -u | head -100)

  for base in "${sample_urls[@]}"; do
    [[ -z "$base" ]] && continue
    for dparam in "${debug_params[@]}"; do
      local test_url="${base}?${dparam}=1"
      local resp_len baseline_len
      resp_len=$(curl -s --max-time 8 -k -o /dev/null -w '%{size_download}' "$test_url" 2>/dev/null) || continue
      baseline_len=$(curl -s --max-time 8 -k -o /dev/null -w '%{size_download}' "$base" 2>/dev/null) || continue
      # Flag only when the debug param meaningfully changes response size —
      # a crude but cheap signal that the param actually does something.
      if [[ -n "$resp_len" && -n "$baseline_len" && "$resp_len" != "$baseline_len" ]]; then
        printf '%s [baseline=%s debug=%s]\n' "$test_url" "$baseline_len" "$resp_len" \
          | anew "$DEBUG_OUT" || true
      fi
    done
  done

  local debug_count
  debug_count=$(wc -l < "$DEBUG_OUT" 2>/dev/null | tr -d ' ')
  success "Debug param probing done — ${debug_count:-0} candidate(s) → ${DEBUG_OUT}"
}

module_headers() {
  section "Security Header & Clickjacking Check"
  need_tool curl || return
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"

  local HEADERS_OUT="${WORKFLOW}/headers/security-headers.txt"
  mkdir -p "${WORKFLOW}/headers"

  # Per fast-checking.md: clickjacking (XFO/CSP frame-ancestors), CSP/Trusted
  # Types, SRI on third-party scripts, cookie Secure/HttpOnly/SameSite scope.
  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    local raw
    raw=$(curl -sI --max-time 8 -k "https://${target}" 2>/dev/null) || continue
    [[ -z "$raw" ]] && continue

    local missing=()
    echo "$raw" | grep -qi '^x-frame-options:' || missing+=("X-Frame-Options")
    echo "$raw" | grep -qi '^content-security-policy:' || missing+=("Content-Security-Policy")
    echo "$raw" | grep -qi '^strict-transport-security:' || missing+=("Strict-Transport-Security")
    echo "$raw" | grep -qi '^x-content-type-options:' || missing+=("X-Content-Type-Options")

    if echo "$raw" | grep -qi '^content-security-policy:' && \
       ! echo "$raw" | grep -qi 'frame-ancestors'; then
      missing+=("CSP-frame-ancestors")
    fi

    if [[ ${#missing[@]} -gt 0 ]]; then
      printf '%s -> missing: %s\n' "$target" "$(IFS=,; echo "${missing[*]}")" \
        | anew "$HEADERS_OUT" || true
    fi

    # Cookie scope check
    echo "$raw" | grep -i '^set-cookie:' | while IFS= read -r cookie_line; do
      local cookie_issues=()
      echo "$cookie_line" | grep -qi 'secure' || cookie_issues+=("missing-Secure")
      echo "$cookie_line" | grep -qi 'httponly' || cookie_issues+=("missing-HttpOnly")
      echo "$cookie_line" | grep -qi 'samesite' || cookie_issues+=("missing-SameSite")
      if [[ ${#cookie_issues[@]} -gt 0 ]]; then
        printf '%s [cookie] %s\n' "$target" "$(IFS=,; echo "${cookie_issues[*]}")" \
          | anew "$HEADERS_OUT" || true
      fi
    done
  done

  local header_count
  header_count=$(wc -l < "$HEADERS_OUT" 2>/dev/null | tr -d ' ')
  success "Header check done — ${header_count:-0} finding(s) → ${HEADERS_OUT}"
}

module_tech() {
  section "Technology Fingerprinting"
  need_tool curl || return
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"

  local TECH_OUT="${INFO_PATH}/tech-detect.txt"
  local HTTPX_BIN
  HTTPX_BIN="$(pd_httpx_bin || true)"

  if [[ -n "$HTTPX_BIN" ]]; then
    info "httpx technology detection..."
    printf 'https://%s\n' "${targets[@]}" \
      | "$HTTPX_BIN" -silent -threads "${THREADS}" -status-code -title -tech-detect -web-server \
      | strip_ansi | anew "$TECH_OUT" || true
  fi

  if need_tool whatweb; then
    info "whatweb fingerprinting..."
    for target in "${targets[@]}"; do
      [[ -z "$target" ]] && continue
      whatweb --no-errors --color=never "https://${target}" 2>/dev/null \
        | anew "$TECH_OUT" || true
    done
  elif need_tool webanalyze; then
    info "webanalyze fingerprinting..."
    for target in "${targets[@]}"; do
      [[ -z "$target" ]] && continue
      webanalyze -host "https://${target}" 2>/dev/null \
        | strip_ansi | anew "$TECH_OUT" || true
    done
  fi

  info "Header fallback fingerprints..."
  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    curl -sI --max-time 8 -k "https://${target}" 2>/dev/null \
      | grep -iE '^(server|x-powered-by|x-generator|via|x-aspnet-version|x-runtime|cf-ray|x-amz-cf-|x-vercel-|x-nextjs-|x-drupal-cache|x-shopify-|x-cache):' \
      | sed "s#^#${target} #I" | anew "$TECH_OUT" || true
  done

  local tech_count
  tech_count=$(wc -l < "$TECH_OUT" 2>/dev/null | tr -d ' ')
  success "Technology fingerprinting done — ${tech_count:-0} line(s) → ${TECH_OUT}"
}

module_origin() {
  section "Origin IP / CDN Verification"
  need_tool curl || return
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < <(head -50 "$FINAL_SUBS")

  local CANDIDATES="${ORIGIN_PATH}/origin-candidates.txt"
  local CHECKS="${ORIGIN_PATH}/origin-direct-checks.txt"

  {
    cat "$FINAL_IPS" 2>/dev/null
    grep -rohE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$INTEL_PATH" 2>/dev/null
    dig +short "$DOMAIN" A 2>/dev/null
  } | sort -u | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' > "$CANDIDATES" || true

  [[ ! -s "$CANDIDATES" ]] && { warn "No IP candidates available — run --resolve/--shodan/--censys first."; return; }

  local baseline_status baseline_server baseline_len
  baseline_status=$(curl -sI --max-time 8 -k "https://${DOMAIN}" 2>/dev/null | awk 'NR==1{print $2}' || true)
  baseline_server=$(curl -sI --max-time 8 -k "https://${DOMAIN}" 2>/dev/null | awk -F': ' 'tolower($1)=="server"{print $2; exit}' | tr -d '\r' || true)
  baseline_len=$(curl -sL --max-time 10 -k -o /dev/null -w '%{size_download}' "https://${DOMAIN}" 2>/dev/null || true)
  printf 'BASELINE %s status=%s server=%s bytes=%s\n' "$DOMAIN" "${baseline_status:-unknown}" "${baseline_server:-unknown}" "${baseline_len:-0}" | anew "$CHECKS" || true

  while IFS= read -r ip; do
    [[ -z "$ip" ]] && continue
    for target in "${targets[@]}"; do
      [[ -z "$target" ]] && continue
      local head status server body_len cert_subject
      head=$(curl -sI --max-time 8 -k --resolve "${target}:443:${ip}" "https://${target}/" 2>/dev/null || true)
      status=$(printf '%s\n' "$head" | awk 'NR==1{print $2}' || true)
      server=$(printf '%s\n' "$head" | awk -F': ' 'tolower($1)=="server"{print $2; exit}' | tr -d '\r' || true)
      body_len=$(curl -sL --max-time 10 -k --resolve "${target}:443:${ip}" -o /dev/null -w '%{size_download}' "https://${target}/" 2>/dev/null || true)
      cert_subject=$(echo | openssl s_client -servername "$target" -connect "${ip}:443" 2>/dev/null \
        | openssl x509 -noout -subject 2>/dev/null | sed 's/^subject=//' || true)
      if [[ -n "$status" ]]; then
        printf '%s via %s status=%s server=%s bytes=%s cert="%s"\n' \
          "$target" "$ip" "$status" "${server:-unknown}" "${body_len:-0}" "$cert_subject" \
          | anew "$CHECKS" || true
      fi
    done
  done < "$CANDIDATES"

  success "Origin verification done → ${CHECKS}"
}

module_cache() {
  section "Cache / CDN / Service Worker Checks"
  need_tool curl || return
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < <(head -100 "$FINAL_SUBS")

  local CACHE_OUT="${HEADERS_PATH}/cache-analysis.txt"
  local SW_OUT="${HEADERS_PATH}/service-workers.txt"

  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    local url="https://${target}/"
    local h1 h2
    h1=$(curl -sI --max-time 8 -k -H 'X-EagleEye-Cache-Probe: 1' "${url}?ee_cache_probe=1" 2>/dev/null || true)
    h2=$(curl -sI --max-time 8 -k -H 'X-EagleEye-Cache-Probe: 2' "${url}?ee_cache_probe=2" 2>/dev/null || true)
    {
      printf '### %s\n' "$target"
      printf '%s\n' "$h1" | grep -iE '^(cache-control|pragma|expires|age|etag|last-modified|vary|via|x-cache|x-served-by|cf-cache-status|cdn-cache-control|surrogate-control):' || true
      printf '%s\n' "$h2" | grep -iE '^(cache-control|age|vary|x-cache|cf-cache-status):' || true
    } | anew "$CACHE_OUT" || true

    for sw in service-worker.js sw.js ngsw-worker.js firebase-messaging-sw.js; do
      local code ctype
      code=$(curl -sI --max-time 6 -k "https://${target}/${sw}" 2>/dev/null | awk 'NR==1{print $2}' || true)
      ctype=$(curl -sI --max-time 6 -k "https://${target}/${sw}" 2>/dev/null | awk -F': ' 'tolower($1)=="content-type"{print $2; exit}' | tr -d '\r' || true)
      if [[ "$code" =~ ^(200|304)$ ]]; then
        printf '%s/%s [%s] content-type=%s\n' "$target" "$sw" "$code" "${ctype:-unknown}" | anew "$SW_OUT" || true
      fi
    done
  done

  success "Cache checks done → ${CACHE_OUT}"
}

module_redirect() {
  section "Open Redirect Smoke Tests"
  need_tool curl || return
  local CAND="${VULN_PATH}/redirect/redirect-candidates.txt"
  local OUT="${VULN_PATH}/redirect/open-redirect-smoke.txt"
  local payload="https%3A%2F%2Fevil.example"

  {
    cat "${VULN_PATH}/redirect/urls.txt" 2>/dev/null
    grep -Ei '[?&](next|url|redirect|redirect_uri|return|return_to|returnTo|continue|dest|destination)=' "$FINAL_URLS" 2>/dev/null
  } | sort -u | head -250 > "$CAND" || true

  [[ ! -s "$CAND" ]] && { warn "No redirect-like URLs found — run --known/--spider first."; return; }

  while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    local test_url loc code
    test_url=$(printf '%s\n' "$url" | sed -E "s#([?&](next|url|redirect|redirect_uri|return|return_to|returnTo|continue|dest|destination)=)[^&]*#\\1${payload}#Ig")
    code=$(curl -sI --max-time 8 -k "$test_url" 2>/dev/null | awk 'NR==1{print $2}' || true)
    loc=$(curl -sI --max-time 8 -k "$test_url" 2>/dev/null | awk -F': ' 'tolower($1)=="location"{print $2; exit}' | tr -d '\r' || true)
    if [[ "$loc" == *"evil.example"* ]]; then
      printf '%s [%s] -> %s\n' "$test_url" "${code:-unknown}" "$loc" | anew "$OUT" || true
    fi
  done < "$CAND"

  local count
  count=$(wc -l < "$OUT" 2>/dev/null | tr -d ' ')
  success "Redirect smoke tests done — ${count:-0} candidate issue(s) → ${OUT}"
}

module_traversal() {
  section "Path Traversal / LFI Smoke Tests"
  need_tool curl || return
  local CAND="${VULN_PATH}/lfi/traversal-candidates.txt"
  local OUT="${VULN_PATH}/lfi/traversal-smoke.txt"
  local payload="..%2f..%2f..%2f..%2fetc%2fpasswd"

  {
    cat "${VULN_PATH}/lfi/urls.txt" 2>/dev/null
    grep -Ei '[?&](file|path|template|document|doc|page|include|download|filename|view|load)=' "$FINAL_URLS" 2>/dev/null
  } | sort -u | head -250 > "$CAND" || true

  [[ ! -s "$CAND" ]] && { warn "No file/path-like URLs found — run --known/--spider first."; return; }

  while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    local test_url body
    test_url=$(printf '%s\n' "$url" | sed -E "s#([?&](file|path|template|document|doc|page|include|download|filename|view|load)=)[^&]*#\\1${payload}#Ig")
    body=$(curl -sL --max-time 8 -k "$test_url" 2>/dev/null | head -c 4096 || true)
    if printf '%s\n' "$body" | grep -qE 'root:.*:0:0:|daemon:.*:/'; then
      printf '%s -> passwd-like response\n' "$test_url" | anew "$OUT" || true
    fi
  done < "$CAND"

  local count
  count=$(wc -l < "$OUT" 2>/dev/null | tr -d ' ')
  success "Traversal smoke tests done — ${count:-0} candidate issue(s) → ${OUT}"
}

module_jwt() {
  section "JWT Discovery / Inspection"
  local TOKENS="${API_PATH}/jwt-tokens.txt"
  local OUT="${API_PATH}/jwt-findings.txt"

  {
    grep -rhoE 'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{0,}' "$FINAL_URLS" "$JS_ANALYSIS_PATH" 2>/dev/null
    grep -rhoE 'Bearer[[:space:]]+eyJ[A-Za-z0-9._-]+' "$JS_ANALYSIS_PATH" 2>/dev/null | awk '{print $2}'
  } | sort -u > "$TOKENS" || true

  [[ ! -s "$TOKENS" ]] && { info "No JWT-like tokens found in URL/JS corpus."; return; }

  jwt_part_decode() {
    local part="$1" mod pad
    part=$(printf '%s' "$part" | tr '_-' '/+')
    mod=$(( ${#part} % 4 ))
    pad=""
    [[ $mod -eq 2 ]] && pad="=="
    [[ $mod -eq 3 ]] && pad="="
    printf '%s%s' "$part" "$pad" | base64 -d 2>/dev/null || true
  }

  while IFS= read -r token; do
    [[ -z "$token" ]] && continue
    IFS='.' read -r header payload signature <<< "$token"
    local header_json payload_json alg kid exp aud iss
    header_json=$(jwt_part_decode "$header")
    payload_json=$(jwt_part_decode "$payload")
    alg=$(printf '%s\n' "$header_json" | grep -oE '"alg"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4 || true)
    kid=$(printf '%s\n' "$header_json" | grep -oE '"kid"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4 || true)
    exp=$(printf '%s\n' "$payload_json" | grep -oE '"exp"[[:space:]]*:[[:space:]]*[0-9]+' | head -1 | grep -oE '[0-9]+$' || true)
    aud=$(printf '%s\n' "$payload_json" | grep -oE '"aud"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4 || true)
    iss=$(printf '%s\n' "$payload_json" | grep -oE '"iss"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4 || true)
    printf 'alg=%s kid=%s exp=%s iss=%s aud=%s token=%s\n' \
      "${alg:-unknown}" "${kid:-none}" "${exp:-none}" "${iss:-none}" "${aud:-none}" "$token" \
      | anew "$OUT" || true
    [[ "${alg,,}" == "none" ]] && printf 'WARNING alg=none token=%s\n' "$token" | anew "$OUT" || true
    [[ -n "$kid" && "$kid" =~ (\.\.|/|\\) ]] && printf 'WARNING suspicious-kid=%s token=%s\n' "$kid" "$token" | anew "$OUT" || true
  done < "$TOKENS"

  success "JWT inspection done → ${OUT}"
}

module_realtime() {
  section "WebSocket / SSE Discovery"
  need_tool curl || return
  local OUT="${API_PATH}/realtime-endpoints.txt"
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < <(head -100 "$FINAL_SUBS")

  grep -rhoE 'wss?://[A-Za-z0-9._:/?&=%-]+' "$JS_ANALYSIS_PATH" "$FINAL_URLS" 2>/dev/null \
    | sort -u | sed 's/^/DISCOVERED /' | anew "$OUT" || true

  local -a ws_paths=("ws" "websocket" "socket.io/?EIO=4&transport=websocket" "api/ws" "graphql")
  local -a sse_paths=("events" "sse" "stream" "api/events" "api/stream")
  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    for path in "${ws_paths[@]}"; do
      local code upgrade
      code=$(curl -sI --max-time 6 -k "https://${target}/${path}" \
        -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
        -H 'Sec-WebSocket-Key: ZWFnbGVleWUtcHJvYmU=' 2>/dev/null | awk 'NR==1{print $2}' || true)
      upgrade=$(curl -sI --max-time 6 -k "https://${target}/${path}" \
        -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
        -H 'Sec-WebSocket-Key: ZWFnbGVleWUtcHJvYmU=' 2>/dev/null | grep -i '^upgrade:' | tr -d '\r' || true)
      if [[ "$code" =~ ^(101|400|401|403|426)$ || -n "$upgrade" ]]; then
        printf 'WEBSOCKET https://%s/%s [%s] %s\n' "$target" "$path" "${code:-unknown}" "$upgrade" | anew "$OUT" || true
      fi
    done
    for path in "${sse_paths[@]}"; do
      local headers ctype code
      headers=$(curl -sI --max-time 6 -k -H 'Accept: text/event-stream' "https://${target}/${path}" 2>/dev/null || true)
      code=$(printf '%s\n' "$headers" | awk 'NR==1{print $2}' || true)
      ctype=$(printf '%s\n' "$headers" | awk -F': ' 'tolower($1)=="content-type"{print $2; exit}' | tr -d '\r' || true)
      if printf '%s\n' "$ctype" | grep -qi 'text/event-stream'; then
        printf 'SSE https://%s/%s [%s] content-type=%s\n' "$target" "$path" "${code:-unknown}" "$ctype" | anew "$OUT" || true
      fi
    done
  done

  success "Realtime endpoint discovery done → ${OUT}"
}

module_tls() {
  section "TLS / Certificate Checks"
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < <(head -50 "$FINAL_SUBS")

  local OUT="${TLS_PATH}/tls-findings.txt"
  if command -v testssl.sh &>/dev/null; then
    for target in "${targets[@]}"; do
      [[ -z "$target" ]] && continue
      testssl.sh --fast --warnings batch --color 0 "https://${target}" 2>/dev/null \
        | strip_ansi | anew "$OUT" || true
    done
  elif command -v sslscan &>/dev/null; then
    for target in "${targets[@]}"; do
      [[ -z "$target" ]] && continue
      sslscan --no-colour "$target" 2>/dev/null | anew "$OUT" || true
    done
  elif need_tool openssl; then
    for target in "${targets[@]}"; do
      [[ -z "$target" ]] && continue
      {
        printf '### %s\n' "$target"
        echo | openssl s_client -servername "$target" -connect "${target}:443" 2>/dev/null \
          | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 2>/dev/null
      } | anew "$OUT" || true
    done
  fi
  success "TLS checks done → ${OUT}"
}

module_cors() {
  section "CORS Misconfiguration (CORScanner)"
  [[ ! -f "$CORSSCANNER" ]] && { warn "CORScanner not found."; return; }
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"
  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    local raw="${CORS_PATH}/raw/${target}.txt"
    [[ -f "$raw" ]] && { skip "${target} (CORS)"; continue; }
    run "python3 '${CORSSCANNER}' -u 'https://${target}' \
      -t ${THREADS} -o '${raw}' 2>/dev/null" || true
    [[ -f "$raw" ]] && cat "$raw" | anew "$FINAL_CORS" || true
  done
  grep -iE '(wildcard|origin.*null|http://)' "$FINAL_CORS" 2>/dev/null \
    | anew "${VULN_PATH}/cors/cors-vulns.txt" || true
  success "CORS done → ${FINAL_CORS}"
}

module_crlf() {
  section "CRLF Injection (crlfuzz)"
  need_tool crlfuzz || { warn "Install: go install github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@latest"; return; }
  run "cat '${FINAL_URLS}' | crlfuzz -c ${THREADS} 2>/dev/null \
    | anew '${VULN_PATH}/crlf/crlf-vulns.txt'"
  success "CRLF done → ${VULN_PATH}/crlf/"
}

module_xss() {
  section "XSS Scanning (dalfox)"
  if ! need_tool dalfox; then return; fi
  if [[ ! -s "${VULN_PATH}/xss/urls.txt" ]]; then
    warn "No XSS-candidate URLs — run --known first."; return
  fi
  run "dalfox file '${VULN_PATH}/xss/urls.txt' \
    -o '${VULN_PATH}/xss/dalfox-results.txt' \
    -w ${THREADS} --skip-bav 2>/dev/null"
  success "XSS done → ${VULN_PATH}/xss/"
}

module_ssrf() {
  section "SSRF Scanning"
  if [[ ! -s "${VULN_PATH}/ssrf/urls.txt" ]]; then
    warn "No SSRF-candidate URLs — run --known first."; return
  fi
  need_tool ffuf || return
  local OAST="${BURP_COLLAB:-oast.pro}"
  info "Using OAST host: ${OAST}"
  run "ffuf -w '${VULN_PATH}/ssrf/urls.txt' \
    -u 'FUZZ' \
    -H 'X-Forwarded-For: http://${OAST}' \
    -H 'X-Forwarded-Host: ${OAST}' \
    -H 'Referer: http://${OAST}' \
    -H 'X-Real-IP: http://${OAST}' \
    -mc 200,301,302,500 \
    -o '${VULN_PATH}/ssrf/ffuf-ssrf.json' -of json \
    -t ${THREADS} 2>/dev/null" || true
  success "SSRF done → ${VULN_PATH}/ssrf/"
}

module_nuclei() {
  section "Nuclei Full Scan"
  need_tool nuclei || return

  # Merge all targets: URLs + subdomains + API endpoints
  {
    cat "$FINAL_URLS" 2>/dev/null
    cat "$FINAL_SUBS" 2>/dev/null | sed 's/^/https:\/\//'
    cat "${API_PATH}/all-endpoints.txt" 2>/dev/null
  } | sort -u \
    | nuclei -t "$NUCLEI_TPL" -c "${THREADS}" \
        -severity low,medium,high,critical \
        2>/dev/null | strip_ansi \
        | tee "${SCANNERS_PATH}/nuclei-results.txt" || true
  success "Nuclei done → ${SCANNERS_PATH}/nuclei-results.txt"
}

module_changeme() {
  section "Default Credential Scan (changeme)"
  [[ -d "${RECON_DIR}/changeme" ]] || { warn "changeme not found."; return; }
  run "python3 '${RECON_DIR}/changeme/changeme.py' \
    -t ${THREADS} '${FINAL_SUBS}' 2>/dev/null \
    | tee '${SCANNERS_PATH}/changeme.txt'"
  success "Changeme done → ${SCANNERS_PATH}/changeme.txt"
}

module_wpscan() {
  section "WordPress Scan (wpscan)"
  need_tool wpscan || return
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"
  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    run "wpscan --url 'https://${target}' --enumerate vp,vt,u,m,tt --no-banner \
      -o '${SCANNERS_PATH}/wpscan-${target}.txt' 2>/dev/null" || true
  done
  success "WPScan done → ${SCANNERS_PATH}/"
}

module_joom() {
  section "Joomla Scan (joomscan)"
  if [[ -d "${RECON_DIR}/joomscan" ]]; then
    run "perl '${RECON_DIR}/joomscan/joomscan.pl' -u 'https://${DOMAIN}' \
      --output '${SCANNERS_PATH}/joomscan.txt' 2>/dev/null" || true
  elif need_tool joomscan; then
    run "joomscan -u 'https://${DOMAIN}' \
      --output '${SCANNERS_PATH}/joomscan.txt' 2>/dev/null" || true
  fi
  success "Joomla done → ${SCANNERS_PATH}/joomscan.txt"
}

module_apache() {
  section "Apache Struts CVE-2017-5638"
  [[ ! -d "${RECON_DIR}/struts-pwn" ]] && { warn "struts-pwn not found."; return; }
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"
  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    run "python3 '${RECON_DIR}/struts-pwn/struts-pwn.py' \
      --url 'https://${target}' 2>/dev/null \
      | tee -a '${SCANNERS_PATH}/struts-pwn.txt'" || true
  done
  success "Apache Struts done → ${SCANNERS_PATH}/struts-pwn.txt"
}

module_backups() {
  section "Backup File Finder (bfac)"
  if [[ -d "${RECON_DIR}/bfac" ]]; then
    run "python3 '${RECON_DIR}/bfac/bfac.py' \
      --list '${FINAL_URLS}' --threads ${THREADS} \
      -o '${SCANNERS_PATH}/bfac.txt' 2>/dev/null" || true
  elif need_tool bfac; then
    run "bfac --list '${FINAL_URLS}' -t ${THREADS} \
      -o '${SCANNERS_PATH}/bfac.txt' 2>/dev/null" || true
  fi
  success "Backups done → ${SCANNERS_PATH}/bfac.txt"
}

module_denied() {
  section "403 Bypass (byp4xx)"
  need_tool byp4xx || return
  local targets=("$DOMAIN")
  $ALL_SUBS && [[ -s "$FINAL_SUBS" ]] && mapfile -t targets < "$FINAL_SUBS"
  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    run "byp4xx --all -t ${THREADS} 'https://${target}' 2>/dev/null \
      | anew '${VULN_PATH}/denied/bypass.txt'" || true
  done
  success "403 bypass done → ${VULN_PATH}/denied/bypass.txt"
}

module_passive() {
  section "Passive Continuous Scan (Ctrl+C to stop)"
  need_tool subfinder && need_tool httprobe && need_tool nuclei || return
  while true; do
    subfinder -d "$DOMAIN" -silent \
      | httprobe -c 50 \
      | nuclei -t "$NUCLEI_TPL" -c "${THREADS}" \
          -severity medium,high,critical \
          -o "${SCANNERS_PATH}/passive-$(date +%Y%m%d-%H%M%S).txt" 2>/dev/null || true
    info "Passive cycle done — sleeping 1h..."
    sleep 3600
  done
}

print_summary() {
  section "SCAN COMPLETE — ${DOMAIN}"

  local sub_count url_count js_count dir_count ip_count port_count cve_count api_count js_secret_count
  sub_count=$(wc -l < "$FINAL_SUBS"  2>/dev/null | tr -d ' ')
  url_count=$(wc -l < "$FINAL_URLS"  2>/dev/null | tr -d ' ')
  js_count=$(wc -l  < "$FINAL_JS"    2>/dev/null | tr -d ' ')
  dir_count=$(wc -l < "$FINAL_DIRS"  2>/dev/null | tr -d ' ')
  ip_count=$(wc -l  < "$FINAL_IPS"   2>/dev/null | tr -d ' ')
  port_count=$(wc -l < "${INTEL_PATH}/all-open-ports.txt" 2>/dev/null | tr -d ' ')
  cve_count=$(wc -l  < "${SHODAN_OUT}/cves.txt"           2>/dev/null | tr -d ' ')
  api_count=$(wc -l  < "${API_PATH}/all-endpoints.txt"     2>/dev/null | tr -d ' ')
  js_secret_count=$(wc -l < "${JS_ANALYSIS_PATH}/js-secrets-found.txt" 2>/dev/null | tr -d ' ')

  echo ""
  echo -e "  ${BOLD}── STATISTICS ────────────────────────────────${NC}"
  echo -e "  ${CYAN}Subdomains   :${NC} ${sub_count}"
  echo -e "  ${CYAN}IPs          :${NC} ${ip_count}"
  echo -e "  ${CYAN}Open Ports   :${NC} ${port_count}  (Shodan+Censys+masscan)"
  echo -e "  ${CYAN}CVEs (Shodan):${NC} ${cve_count}"
  echo -e "  ${CYAN}URLs         :${NC} ${url_count}"
  echo -e "  ${CYAN}JS files     :${NC} ${js_count}"
  echo -e "  ${CYAN}API endpoints:${NC} ${api_count}"
  echo -e "  ${CYAN}JS secrets   :${NC} ${js_secret_count}"
  echo -e "  ${CYAN}Directories  :${NC} ${dir_count}"
  echo ""
  echo -e "  ${BOLD}── KEY OUTPUT FILES ──────────────────────────${NC}"
  echo -e "  ${CYAN}→${NC} Subdomains     : ${FINAL_SUBS}"
  echo -e "  ${CYAN}→${NC} IPs            : ${FINAL_IPS}"
  echo -e "  ${CYAN}→${NC} Open Ports     : ${INTEL_PATH}/all-open-ports.txt"
  echo -e "  ${CYAN}→${NC} CVEs           : ${SHODAN_OUT}/cves.txt"
  echo -e "  ${CYAN}→${NC} Shodan Intel   : ${SHODAN_OUT}/"
  echo -e "  ${CYAN}→${NC} Censys Intel   : ${CENSYS_OUT}/"
  echo -e "  ${CYAN}→${NC} URLs           : ${FINAL_URLS}"
  echo -e "  ${CYAN}→${NC} JS files       : ${FINAL_JS}"
  echo -e "  ${CYAN}→${NC} API endpoints  : ${API_PATH}/all-endpoints.txt"
  echo -e "  ${CYAN}→${NC} JS secrets     : ${JS_ANALYSIS_PATH}/js-secrets-found.txt"
  echo -e "  ${CYAN}→${NC} API docs       : ${API_PATH}/api-docs.txt"
  echo -e "  ${CYAN}→${NC} GraphQL intel  : ${API_PATH}/graphql-introspection.txt"
  echo -e "  ${CYAN}→${NC} Debug params   : ${URL_PATH}/debug-params.txt"
  echo -e "  ${CYAN}→${NC} Security hdrs  : ${HEADERS_PATH}/security-headers.txt"
  echo -e "  ${CYAN}→${NC} Tech stack     : ${INFO_PATH}/tech-detect.txt"
  echo -e "  ${CYAN}→${NC} Origin checks  : ${ORIGIN_PATH}/origin-direct-checks.txt"
  echo -e "  ${CYAN}→${NC} Cache checks   : ${HEADERS_PATH}/cache-analysis.txt"
  echo -e "  ${CYAN}→${NC} Realtime APIs  : ${API_PATH}/realtime-endpoints.txt"
  echo -e "  ${CYAN}→${NC} JWT findings   : ${API_PATH}/jwt-findings.txt"
  echo -e "  ${CYAN}→${NC} TLS findings   : ${TLS_PATH}/tls-findings.txt"
  echo -e "  ${CYAN}→${NC} Params         : ${FINAL_PARAMS}"
  echo -e "  ${CYAN}→${NC} Takeover       : ${FINAL_TAKEOVER}"
  echo -e "  ${CYAN}→${NC} CORS           : ${FINAL_CORS}"
  echo -e "  ${CYAN}→${NC} Nuclei results : ${SCANNERS_PATH}/nuclei-results.txt"
  echo -e "  ${CYAN}→${NC} GitHub secrets : ${GITHUB_PATH}/secrets/"
  echo ""
  echo -e "  ${BOLD}Output root    : ${OUTPUT_DIR}${NC}"
  echo ""
  success "Happy hunting! 🎯"
}

# ══════════════════════════════════════════════════════════════════
#  NEW MODULES — Added in Eagle Eye
# ══════════════════════════════════════════════════════════════════

module_emails() {
  section "OSINT — Email Enumeration"
  local out="${INFO_PATH}/osint"
  mkdir -p "$out"

  # theHarvester — emails from public sources
  if need_tool theHarvester; then
    info "Running theHarvester for ${ROOT_DOMAIN}..."
    run "theHarvester -d '${ROOT_DOMAIN}' -b all -f '${out}/theharvester' 2>/dev/null || true"
    [[ -f "${out}/theharvester.html" ]] && success "theHarvester output → ${out}/"
  fi

  # emailfinder via curl
  info "Searching for emails via crt.sh certificate data..."
  curl -s "https://crt.sh/?q=%25@${ROOT_DOMAIN}&output=json" 2>/dev/null \
    | python3 -c "import sys,json,re; data=sys.stdin.read()
for m in re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', data):
  print(m)" 2>/dev/null \
    | sort -u | anew "${out}/emails-found.txt" || true

  local email_count
  email_count=$(wc -l < "${out}/emails-found.txt" 2>/dev/null | tr -d ' ')
  success "Email enumeration done — ${email_count} emails → ${out}/"
}

module_dorks() {
  section "OSINT — Google / GitHub Dorks"
  local out="${INFO_PATH}/osint/dorks"
  mkdir -p "$out"

  # Generate google dork URLs (manual review required)
  cat > "${out}/google-dorks.txt" << DORKS
site:${ROOT_DOMAIN} filetype:pdf
site:${ROOT_DOMAIN} filetype:xlsx OR filetype:docx OR filetype:csv
site:${ROOT_DOMAIN} inurl:admin OR inurl:login OR inurl:dashboard
site:${ROOT_DOMAIN} inurl:api OR inurl:swagger OR inurl:graphql
site:${ROOT_DOMAIN} inurl:backup OR inurl:config OR inurl:.env
site:${ROOT_DOMAIN} "password" OR "secret" OR "api_key" OR "token"
site:${ROOT_DOMAIN} inurl:debug OR inurl:test OR inurl:staging
site:pastebin.com "${ROOT_DOMAIN}"
site:github.com "${ROOT_DOMAIN}" password OR secret OR apikey
inurl:"${ROOT_DOMAIN}" ext:log OR ext:txt OR ext:sql
DORKS

  # GitHub dorks
  cat > "${out}/github-dorks.txt" << GHOOKS
"${ROOT_DOMAIN}" password
"${ROOT_DOMAIN}" secret_key
"${ROOT_DOMAIN}" api_key
"${ROOT_DOMAIN}" access_token
"${ROOT_DOMAIN}" aws_access_key_id
"${ROOT_DOMAIN}" db_password
"${ROOT_DOMAIN}" private_key
GHOOKS

  success "Google dorks generated → ${out}/google-dorks.txt"
  success "GitHub dorks generated → ${out}/github-dorks.txt"
  info "Open google-dorks.txt and search manually, or use a dorking automation tool."
}

module_spoof() {
  section "OSINT — SPF / DMARC Spoofability"
  local out="${INFO_PATH}/osint"
  mkdir -p "$out"

  info "Checking SPF record for ${ROOT_DOMAIN}..."
  local spf
  spf=$(dig +short TXT "${ROOT_DOMAIN}" 2>/dev/null | grep -i 'v=spf' | head -1)
  if [[ -n "$spf" ]]; then
    echo "${ROOT_DOMAIN} SPF: ${spf}" | tee -a "${out}/spf-dmarc.txt"
    if echo "$spf" | grep -qiE '~all|\+all'; then
      warn "SPF uses ~all or +all — domain may be spoofable!"
      echo "WARN: Weak SPF policy (${ROOT_DOMAIN})" >> "${out}/spf-dmarc.txt"
    else
      success "SPF policy looks strict."
    fi
  else
    warn "No SPF record found for ${ROOT_DOMAIN} — likely spoofable!"
    echo "NO SPF: ${ROOT_DOMAIN}" >> "${out}/spf-dmarc.txt"
  fi

  info "Checking DMARC record..."
  local dmarc
  dmarc=$(dig +short TXT "_dmarc.${ROOT_DOMAIN}" 2>/dev/null | grep -i 'v=dmarc' | head -1)
  if [[ -n "$dmarc" ]]; then
    echo "${ROOT_DOMAIN} DMARC: ${dmarc}" | tee -a "${out}/spf-dmarc.txt"
    if echo "$dmarc" | grep -qiE 'p=none'; then
      warn "DMARC policy is p=none — emails can be spoofed and delivered!"
    fi
  else
    warn "No DMARC record found — domain is spoofable!"
    echo "NO DMARC: ${ROOT_DOMAIN}" >> "${out}/spf-dmarc.txt"
  fi

  success "SPF/DMARC check done → ${out}/spf-dmarc.txt"
}

module_cloud() {
  section "OSINT — Cloud Storage Enumeration (S3 / GCS / Azure)"
  local out="${AWS_PATH}"
  mkdir -p "$out"

  local company_clean
  company_clean=$(echo "${COMPANY_SAFE}" | tr '[:upper:]' '[:lower:]')
  local root_clean
  root_clean=$(echo "${ROOT_DOMAIN}" | sed 's/\.[^.]*$//' | tr '[:upper:]' '[:lower:]')

  # S3Scanner with company/domain based names
  if need_tool s3scanner; then
    info "Scanning AWS S3 buckets with s3scanner..."
    local bucket_names=()
    for pfx in "" "www-" "dev-" "staging-" "prod-" "cdn-" "media-" "static-" "backup-" "data-" "api-"; do
      bucket_names+=("${pfx}${root_clean}" "${pfx}${company_clean}")
    done
    printf '%s\n' "${bucket_names[@]}" | sort -u > "${out}/bucket-candidates.txt"
    run "s3scanner scan --buckets-file '${out}/bucket-candidates.txt' 2>/dev/null \
      | tee '${out}/s3scanner-results.txt'" || true
    success "S3Scanner done → ${out}/s3scanner-results.txt"
  fi

  # GCS bucket guesses via curl
  info "Probing GCS buckets..."
  for name in "${root_clean}" "${company_clean}" "${root_clean}-backup" "${company_clean}-assets"; do
    local status
    status=$(curl -s -o /dev/null -w '%{http_code}' \
      "https://storage.googleapis.com/${name}" 2>/dev/null || echo 0)
    if [[ "$status" == "200" || "$status" == "403" ]]; then
      echo "GCS bucket ${name} responded ${status}" | tee -a "${out}/gcs-results.txt"
      [[ "$status" == "200" ]] && warn "OPEN GCS bucket: ${name}"
    fi
  done

  # Azure blob probe
  info "Probing Azure blob storage..."
  for name in "${root_clean}" "${company_clean}"; do
    local status
    status=$(curl -s -o /dev/null -w '%{http_code}' \
      "https://${name}.blob.core.windows.net" 2>/dev/null || echo 0)
    if [[ "$status" != "000" && "$status" != "0" ]]; then
      echo "Azure blob ${name} responded ${status}" | tee -a "${out}/azure-results.txt"
    fi
  done

  success "Cloud storage enum done → ${out}/"
}

module_sqli() {
  section "SQL Injection — SQLMap"
  local out="${VULN_PATH}/sqli"
  mkdir -p "$out"

  if ! need_tool sqlmap; then return; fi
  if [[ ! -s "${FINAL_PARAMS}" ]]; then
    warn "No parameterised URLs found — run --params first."
    return
  fi

  # Filter params with = sign (SQLmap targets)
  local param_urls="${out}/sqli-candidates.txt"
  grep '=' "${FINAL_PARAMS}" | head -100 > "$param_urls" || true
  local count
  count=$(wc -l < "$param_urls" | tr -d ' ')
  info "Testing ${count} parameterised URLs with SQLMap..."

  local proxy_arg=""
  [[ -n "${PROXY_URL:-}" ]] && proxy_arg="--proxy='${PROXY_URL}'"

  while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    local safe_name
    safe_name=$(echo "$url" | md5sum | cut -d' ' -f1)
    local out_file="${out}/${safe_name}.txt"
    [[ -f "$out_file" ]] && { skip "$url (sqli)"; continue; }

    run "sqlmap -u '${url}' --batch --level=3 --risk=2 \
      --output-dir='${out}' ${proxy_arg} \
      2>/dev/null | tee '${out_file}'" || true
  done < "$param_urls"

  success "SQLMap scan done → ${out}/"
}

module_ssti() {
  section "SSTI — Server-Side Template Injection"
  local out="${VULN_PATH}/ssti"
  mkdir -p "$out"

  if [[ ! -s "${FINAL_PARAMS}" ]]; then
    warn "No parameterised URLs — run --params first."; return
  fi

  local proxy_arg=""
  [[ -n "${PROXY_URL:-}" ]] && proxy_arg="-x '${PROXY_URL}'"

  local hdr_args=""
  hdr_args="$(ffuf_header_args)"

  info "Testing for SSTI with ffuf payloads on parameterised URLs..."
  # Basic SSTI probe payloads
  local ssti_payloads='{{7*7}}|${7*7}|<%= 7*7 %>|#{7*7}|*{7*7}'
  grep '=' "${FINAL_PARAMS}" | head -50 | while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    local base="${url%%=*}="
    for payload in '{{7*7}}' '${7*7}' '<%= 7*7 %>'; do
      local encoded
      encoded=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${payload}'))" 2>/dev/null || echo '{{7*7}}')
      local resp
      resp=$(curl -sk "${base}${encoded}" \
        ${proxy_arg} \
        -H "${CUSTOM_HEADER:-User-Agent: Mozilla/5.0}" \
        --max-time 10 2>/dev/null || true)
      if echo "$resp" | grep -qE '49|7\*7'; then
        warn "Possible SSTI: ${base}${payload}"
        echo "${base}${payload}" | anew "${out}/ssti-hits.txt" || true
      fi
    done
  done

  success "SSTI scan done → ${out}/ssti-hits.txt"
}

module_smuggling() {
  section "HTTP Request Smuggling"
  local out="${VULN_PATH}/smuggling"
  mkdir -p "$out"

  if [[ ! -s "${FINAL_URLS}" ]]; then
    warn "No live URLs — run --known or --spider first."; return
  fi

  if need_tool smugglex; then
    head -50 "${FINAL_URLS}" | while IFS= read -r url; do
      [[ -z "$url" ]] && continue
      run "smugglex -u '${url}' 2>/dev/null | tee -a '${out}/smuggling-results.txt'" || true
    done
    success "Smuggling scan done → ${out}/smuggling-results.txt"
  else
    # Lightweight CL.TE + TE.CL probe via curl
    info "Running basic CL.TE + TE.CL probes with curl..."
    head -30 "${FINAL_URLS}" | while IFS= read -r url; do
      [[ -z "$url" ]] && continue
      local cl_te
      cl_te=$(curl -sk -m 15 -X POST "$url" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -H "Content-Length: 6" \
        -H "Transfer-Encoding: chunked" \
        -d '0\r\n\r\nX' 2>/dev/null | head -5 || true)
      if echo "$cl_te" | grep -qiE 'timeout|400|invalid'; then
        echo "${url}" | anew "${out}/smuggling-candidates.txt" || true
        warn "Possible smuggling candidate: ${url}"
      fi
    done
    success "Basic smuggling probe done → ${out}/"
  fi
}

module_webcache() {
  section "Web Cache Poisoning"
  local out="${VULN_PATH}/cache-poison"
  mkdir -p "$out"

  if [[ ! -s "${FINAL_URLS}" ]]; then
    warn "No live URLs — run --known or --spider first."; return
  fi

  local proxy_arg=""
  [[ -n "${PROXY_URL:-}" ]] && proxy_arg="-x '${PROXY_URL}'"

  info "Probing for cache poisoning via unkeyed headers..."
  head -30 "${FINAL_URLS}" | while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    local poison_val="eagleeye-cache-$(date +%s)"

    # Probe X-Forwarded-Host injection
    local resp1 resp2
    resp1=$(curl -sk -m 10 "$url" -H "X-Forwarded-Host: ${poison_val}" \
      ${proxy_arg} -H "${CUSTOM_HEADER:-User-Agent: Mozilla/5.0}" 2>/dev/null || true)
    resp2=$(curl -sk -m 10 "$url" \
      ${proxy_arg} -H "${CUSTOM_HEADER:-User-Agent: Mozilla/5.0}" 2>/dev/null || true)

    if echo "$resp2" | grep -q "$poison_val"; then
      warn "Cache poisoning CONFIRMED on: ${url} (X-Forwarded-Host reflected in cached response)"
      echo "${url} - X-Forwarded-Host reflected" | anew "${out}/poisoned.txt" || true
    fi

    # Check for Age / X-Cache headers
    local headers
    headers=$(curl -sI -m 10 "$url" ${proxy_arg} 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)
    if echo "$headers" | grep -qE '^(age|x-cache|cf-cache-status|x-varnish)'; then
      echo "${url}" | anew "${out}/cacheable-urls.txt" || true
    fi
  done

  local hit_count
  hit_count=$(wc -l < "${out}/poisoned.txt" 2>/dev/null | tr -d ' ')
  success "Web cache probe done — ${hit_count} confirmed → ${out}/"
}

module_katana() {
  section "Katana — Deep Crawler"
  local out="${URL_PATH}/katana"
  mkdir -p "$out"

  if ! need_tool katana; then return; fi

  local proxy_arg=""
  [[ -n "${PROXY_URL:-}" ]] && proxy_arg="-proxy '${PROXY_URL}'"

  local hdr_args=""
  while IFS=';' read -ra parts; do
    for part in "${parts[@]}"; do
      part="${part## }"; part="${part%% }"
      [[ -n "$part" ]] && hdr_args+=" -H '${part}'"
    done
  done <<< "${CUSTOM_HEADER:-}"

  info "Running katana crawler on live hosts..."
  if [[ -s "${FINAL_URLS}" ]]; then
    run "katana -list '${FINAL_URLS}' \
      -depth 3 -jc -kf all \
      -silent -o '${out}/katana-output.txt' \
      ${proxy_arg} ${hdr_args} \
      -rate-limit 50 -timeout 10 \
      2>/dev/null" || true

    # Merge discovered URLs
    if [[ -f "${out}/katana-output.txt" ]]; then
      cat "${out}/katana-output.txt" | anew "${FINAL_URLS}" || true
      local url_count
      url_count=$(wc -l < "${out}/katana-output.txt" | tr -d ' ')
      success "Katana crawled ${url_count} new URLs → ${out}/katana-output.txt"
    fi
  else
    warn "No live URLs yet — run --known or --brt first."
  fi
}

module_fuzz_full() {
  section "Full Directory + Parameter Fuzzing (ffuf)"
  local out="${DIRECTORY_PATH}/ffuf"
  mkdir -p "$out"

  if ! need_tool ffuf; then return; fi

  local proxy_arg
  proxy_arg="$(ffuf_proxy_args)"
  local hdr_args
  hdr_args="$(ffuf_header_args)"
  local insecure_flag=""
  [[ "${PROXY_INSECURE:-true}" == "true" ]] && insecure_flag="-k"

  if [[ ! -s "${FINAL_URLS}" ]]; then
    warn "No live hosts — run --brt first."; return
  fi

  info "Fuzzing live hosts with ffuf..."
  head -20 "${FINAL_URLS}" | while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    local safe_name
    safe_name=$(echo "$url" | sed 's|https\?://||;s|/|-|g' | cut -c1-60)
    local out_file="${out}/${safe_name}.json"
    [[ -f "$out_file" ]] && { skip "${url} (ffuf)"; continue; }

    run "ffuf -u '${url}/FUZZ' \
      -w '${WL_FUZZ}' \
      -mc 200,204,301,302,307,401,403,405 \
      -of json -o '${out_file}' \
      -t ${THREADS} \
      ${proxy_arg} ${hdr_args} ${insecure_flag} \
      -noninteractive -sf \
      2>/dev/null" || true
  done

  success "ffuf fuzzing done → ${out}/"
}

module_secrets() {
  section "Deep Secrets & Exposure Scanner"
  need_tool curl || return

  local SECRETS_PATH="${WORKFLOW}/secrets"
  local MAPS_PATH="${SECRETS_PATH}/sourcemaps"
  local ENV_PATH="${SECRETS_PATH}/env-files"
  local KEYS_OUT="${SECRETS_PATH}/hardcoded-keys.txt"
  local EXPOSURE_OUT="${SECRETS_PATH}/exposed-files.txt"
  local SUMMARY_OUT="${SECRETS_PATH}/SUMMARY.txt"
  mkdir -p "$SECRETS_PATH" "$MAPS_PATH" "$ENV_PATH"

  # Disable errexit for this module — grep returns 1 when no match found
  set +e

  local targets=("$DOMAIN")
  if $ALL_SUBS && [[ -s "${FINAL_SUBS:-}" ]]; then
    mapfile -t targets < "$FINAL_SUBS"
  fi

  # ── 1. Source map extraction (.js.map) ──────────────────────────────────
  # Source maps expose original pre-minification source: comments, internal
  # paths, dev code, and sometimes hardcoded secrets that never get stripped.
  info "Scanning for JavaScript source maps (.js.map)..."
  local map_count=0
  while IFS= read -r jsurl; do
    [[ -z "$jsurl" ]] && continue
    local map_url="${jsurl}.map"
    local safe_name
    safe_name=$(echo "$map_url" | sed 's|https\?://||;s|[/:?&=]|_|g' | cut -c1-200)
    local map_file="${MAPS_PATH}/${safe_name}"
    [[ -f "$map_file" ]] && { map_count=$((map_count+1)); continue; }
    local code
    code=$(curl -s -o "$map_file" -w '%{http_code}' --max-time 10 -k "$map_url" 2>/dev/null)
    if [[ "$code" == "200" ]] && [[ -s "$map_file" ]]; then
      # Verify it looks like a source map (contains "mappings" or "sources")
      if grep -q '"sources"\|"mappings"' "$map_file" 2>/dev/null; then
        printf '[SOURCEMAP] [SOURCE: %s] %s\n' "$jsurl" "$map_url" | anew "$EXPOSURE_OUT" || true
        # Extract original source file paths from the map
        python3 -c "
import json,sys
try:
  d=json.load(open('${map_file}'))
  for s in d.get('sources',[]):
    print(s)
except: pass
" 2>/dev/null | anew "${MAPS_PATH}/source-paths.txt" || true
        map_count=$((map_count+1))
      else
        rm -f "$map_file"
      fi
    else
      rm -f "$map_file" 2>/dev/null
    fi
  done < <([[ -s "${FINAL_JS:-}" ]] && cat "$FINAL_JS" || true)
  info "Source maps found: ${map_count}"

  # ── 2. Exposed config / env / secret files on web paths ─────────────────
  # These are the most common critical findings in bug bounty reports.
  info "Probing for exposed config and environment files..."
  local -a secret_paths=(
    ".env" ".env.local" ".env.production" ".env.development" ".env.staging"
    ".env.backup" ".env.example" ".env.sample" ".env.old" ".env.bak"
    "config.js" "config.json" "config.yml" "config.yaml" "config.php"
    "configuration.json" "settings.json" "settings.py" "local_settings.py"
    "app.config.js" "app.config.json" "next.config.js" "nuxt.config.js"
    "webpack.config.js" "babel.config.js" ".babelrc"
    "credentials.json" "credentials.yml" "secrets.json" "secrets.yml"
    "database.yml" "database.json" "db.json" "db_config.json"
    "firebase.json" ".firebaserc" "google-services.json" "GoogleService-Info.plist"
    "serverless.yml" "serverless.json" "terraform.tfvars" "terraform.tfstate"
    ".aws/credentials" ".aws/config" "aws.json"
    "docker-compose.yml" "docker-compose.yaml" ".dockerenv"
    "Makefile" "Procfile" "app.yaml" "app.json"
    "package.json" "package-lock.json" "yarn.lock" "composer.json"
    ".htpasswd" ".htaccess" "web.config"
    "wp-config.php" "wp-config.bak" "wp-config.php.bak"
    "id_rsa" "id_rsa.pub" "id_ed25519" ".ssh/id_rsa" ".ssh/known_hosts"
    "server.key" "server.pem" "private.key" "private.pem"
    "postman_collection.json" "postman-environment.json" "environment.json"
    ".git/config" ".git/HEAD" ".svn/entries" ".hg/hgrc"
    "phpinfo.php" "info.php" "test.php" "debug.php"
    "backup.sql" "dump.sql" "database.sql" "db.sql" "backup.zip"
    "sitemap.xml" "robots.txt" "crossdomain.xml" "clientaccesspolicy.xml"
    "swagger.json" "openapi.json" "api-docs.json"
  )

  for target in "${targets[@]}"; do
    [[ -z "$target" ]] && continue
    for path in "${secret_paths[@]}"; do
      local url="https://${target}/${path}"
      local out_file="${ENV_PATH}/$(echo "${target}_${path}" | tr '/' '_' | cut -c1-200)"
      [[ -f "$out_file" ]] && continue
      local code
      code=$(curl -s -o "$out_file" -w '%{http_code}' --max-time 8 -k "$url" 2>/dev/null)
      if [[ "$code" == "200" ]] && [[ -s "$out_file" ]]; then
        # Sanity-check: not just an HTML 200 (login redirect / error page)
        local ct
        ct=$(curl -sI --max-time 5 -k "$url" 2>/dev/null | grep -i '^content-type:' | head -1)
        if echo "$ct" | grep -qi 'text/html' && ! echo "$path" | grep -qiE '\.(php|html?)$'; then
          rm -f "$out_file"; continue
        fi
        printf '[EXPOSED:%s] [SOURCE: %s] %s\n' "$code" "$target" "$url" | anew "$EXPOSURE_OUT" || true
        warn "⚠  Exposed file: ${url} (host: ${target})"
      else
        rm -f "$out_file" 2>/dev/null
      fi
    done
  done

  # ── 3. Deep hardcoded secret scanning across JS + fetched content ────────
  # Patterns sourced from: trufflehog, gitleaks, real BB reports
  info "Scanning all collected JS files for hardcoded secrets..."
  local JS_DIR="${JS_ANALYSIS_PATH}"
  local ENV_DIR="$ENV_PATH"
  [[ -d "$JS_DIR" ]] || { warn "No JS analysis dir found — run --js first."; }

  # Combined scan across JS files and downloaded env/config files
  local scan_dirs=()
  [[ -d "$JS_DIR" ]]  && scan_dirs+=("$JS_DIR")
  [[ -d "$ENV_DIR" ]] && scan_dirs+=("$ENV_DIR")

  if [[ ${#scan_dirs[@]} -gt 0 ]]; then
    # Run gitleaks if available (fastest, most accurate)
    if command -v gitleaks &>/dev/null; then
      info "Running gitleaks on collected files..."
      gitleaks detect --source "${scan_dirs[0]}" \
        --report-path "${SECRETS_PATH}/gitleaks-report.json" \
        --report-format json --no-git -q 2>/dev/null || true
      [[ ${#scan_dirs[@]} -gt 1 ]] && \
        gitleaks detect --source "${scan_dirs[1]}" \
          --report-path "${SECRETS_PATH}/gitleaks-env-report.json" \
          --report-format json --no-git -q 2>/dev/null || true
    fi

    # Also run trufflehog if available
    if command -v trufflehog &>/dev/null; then
      info "Running trufflehog on collected files..."
      trufflehog filesystem "${scan_dirs[@]}" \
        --json 2>/dev/null \
        | anew "${SECRETS_PATH}/trufflehog-results.json" || true
    fi

    # Regex patterns with source attribution: [TYPE] [SOURCE: file:line] match
    _scan_pattern() {
      local tag="$1" pat="$2"
      grep -rohnP "$pat" "${scan_dirs[@]}" 2>/dev/null \
        | while IFS='' read -r line; do
            local fpath lnum match
            fpath=$(echo "$line" | cut -d: -f1)
            lnum=$(echo "$line"  | cut -d: -f2)
            match=$(echo "$line" | cut -d: -f3-)
            printf '[%s] [SOURCE: %s:%s] %s\n' "$tag" "$fpath" "$lnum" "$match"
          done \
        | anew "$KEYS_OUT" || true
    }

    info "Running 40+ regex secret patterns with source attribution..."
    # AWS
    _scan_pattern "AWS-ACCESS-KEY"    'AKIA[0-9A-Z]{16}'
    _scan_pattern "AWS-SECRET"        '(?i)(aws_secret_access_key|aws_secret)\s*[=:]\s*["\x27]?[A-Za-z0-9/+=]{40}["\x27]?'
    _scan_pattern "AWS-SESSION-TOKEN" 'AQoD[A-Za-z0-9/+]{100,}'
    _scan_pattern "AMAZON-MWS"        'amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
    # GCP / Azure
    _scan_pattern "GCP-API-KEY"       'AIza[0-9A-Za-z_-]{35}'
    _scan_pattern "GCP-OAUTH-TOKEN"   'ya29\.[0-9A-Za-z\-_]+'
    _scan_pattern "GCP-SVC-ACCOUNT"   '"type"\s*:\s*"service_account"'
    _scan_pattern "AZURE-CONN-STR"    'DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]+'
    # Source control
    _scan_pattern "GITHUB-TOKEN"      'ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{82}|gho_[0-9A-Za-z]{36}|ghs_[0-9A-Za-z]{36}|ghr_[0-9A-Za-z]{36}'
    _scan_pattern "GITLAB-TOKEN"      'glpat-[0-9A-Za-z\-_]{20}'
    # Communication
    _scan_pattern "SLACK-TOKEN"       'xox[baprs]-[0-9A-Za-z]{10,48}'
    _scan_pattern "SLACK-WEBHOOK"     'https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+'
    _scan_pattern "DISCORD-WEBHOOK"   'https://discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+'
    _scan_pattern "TELEGRAM-BOT"      '[0-9]{8,10}:[A-Za-z0-9_-]{35}'
    # Payments
    _scan_pattern "STRIPE-LIVE"       'sk_live_[0-9a-zA-Z]{24}|pk_live_[0-9a-zA-Z]{24}|rk_live_[0-9a-zA-Z]{24}'
    _scan_pattern "STRIPE-TEST"       'sk_test_[0-9a-zA-Z]{24}|pk_test_[0-9a-zA-Z]{24}'
    _scan_pattern "SQUARE"            'sq0atp-[0-9A-Za-z\-_]{22}|sq0csp-[0-9A-Za-z\-_]{43}|EAAA[0-9A-Za-z]{60}'
    _scan_pattern "PAYPAL-BRAINTREE"  'access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}'
    _scan_pattern "RAZORPAY"          'rzp_(live|test)_[A-Za-z0-9]{14}'
    # Email / SMS
    _scan_pattern "SENDGRID"          'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}'
    _scan_pattern "MAILGUN"           'key-[0-9a-zA-Z]{32}'
    _scan_pattern "MAILCHIMP"         '[0-9a-f]{32}-us[0-9]{1,2}'
    _scan_pattern "TWILIO"            'AC[0-9a-fA-F]{32}|SK[0-9a-fA-F]{32}'
    # Social
    _scan_pattern "FACEBOOK-TOKEN"    'EAACEdEose0cBA[0-9A-Za-z]+|EAAG[A-Za-z0-9]+'
    _scan_pattern "TWITTER-KEY"       'AAPAA[A-Za-z0-9]{40}'
    # AI / ML
    _scan_pattern "OPENAI-KEY"        'sk-[A-Za-z0-9]{48}|sk-proj-[A-Za-z0-9_-]{80,}'
    _scan_pattern "ANTHROPIC-KEY"     'sk-ant-[A-Za-z0-9_-]{80,}'
    _scan_pattern "HUGGINGFACE"       'hf_[A-Za-z0-9]{37}'
    # Auth / Tokens
    _scan_pattern "JWT"               'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
    _scan_pattern "PRIVATE-KEY"       '-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'
    _scan_pattern "BEARER-TOKEN"      '(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}'
    # Firebase / GCM
    _scan_pattern "FIREBASE"          '(?i)(firebase|firestore)[^=\n]{0,40}[=:]\s*["\x27][A-Za-z0-9_-]{20,}["\x27]'
    _scan_pattern "FCM-SERVER-KEY"    'AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}'
    # Database URIs (highest severity)
    _scan_pattern "MONGODB-URI"       'mongodb(\+srv)?://[^@\s"]+:[^@\s"]+@[^/\s"]+'
    _scan_pattern "DB-URI"            'postgres(ql)?://[^@\s"]+:[^@\s"]+@[^/\s"]+|mysql://[^@\s"]+:[^@\s"]+@[^/\s"]+'
    _scan_pattern "REDIS-URI"         'redis(s)?://[^@\s"]*:[^@\s"]+@[^/\s"]+'
    _scan_pattern "AMQP-URI"          'amqps?://[^@\s"]+:[^@\s"]+@[^/\s"]+'
    _scan_pattern "ELASTICSEARCH-URI" 'https?://[^@\s"]+:[^@\s"]+@[^/\s"]*:9200'
    # Generic / catch-all
    _scan_pattern "GENERIC-SECRET"    '(?i)(password|passwd|pwd|secret|api_key|apikey|client_secret|access_token|auth_token|private_key|encryption_key|db_pass|database_password|mysql_pass|mongo_pass)\s*[=:]\s*["\x27][^"\x27\s]{8,}["\x27]'
    _scan_pattern "UUID-SECRET"       '(?=.*(?:api|key|secret|token|client))[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'

    unset -f _scan_pattern
  fi

  # ── 4. Probe cloud metadata endpoints via SSRF indicators in JS ──────────
  info "Checking for internal/metadata endpoint references in JS..."
  local META_OUT="${SECRETS_PATH}/metadata-references.txt"
  if [[ ${#scan_dirs[@]} -gt 0 ]]; then
    grep -rohE \
      '169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2|fd00:ec2::254' \
      "${scan_dirs[@]}" 2>/dev/null \
      | anew "$META_OUT" || true
  fi

  # ── 5. OAuth / OIDC client secret leakage in JS ──────────────────────────
  info "Scanning for OAuth client_id / client_secret leakage..."
  local OAUTH_OUT="${SECRETS_PATH}/oauth-leaks.txt"
  if [[ ${#scan_dirs[@]} -gt 0 ]]; then
    grep -rohnP 'client_id\s*[=:]\s*["\x27][A-Za-z0-9._-]{8,}["\x27]' \
      "${scan_dirs[@]}" 2>/dev/null | anew "$OAUTH_OUT" || true
    grep -rohnP 'client_secret\s*[=:]\s*["\x27][A-Za-z0-9._-]{8,}["\x27]' \
      "${scan_dirs[@]}" 2>/dev/null | anew "$OAUTH_OUT" || true
    grep -rohnP 'redirect_uri\s*[=:]\s*["\x27]https?://[^"\x27]+["\x27]' \
      "${scan_dirs[@]}" 2>/dev/null | anew "$OAUTH_OUT" || true
  fi

  # ── 6. Internal IP / hostname leakage in JS responses ───────────────────
  info "Looking for internal IP / hostname leakage in JS..."
  local INTERNAL_OUT="${SECRETS_PATH}/internal-ips.txt"
  if [[ ${#scan_dirs[@]} -gt 0 ]]; then
    grep -rohE \
      '(^|[^0-9])(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3})([^0-9]|$)' \
      "${scan_dirs[@]}" 2>/dev/null \
      | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' \
      | sort -u | anew "$INTERNAL_OUT" || true
    grep -rohE '[a-z0-9-]+\.(internal|local|corp|intranet|lan|int|private)\b' \
      "${scan_dirs[@]}" 2>/dev/null \
      | sort -u | anew "$INTERNAL_OUT" || true
  fi

  # ── 7. Postman collection / environment file detection ───────────────────
  info "Looking for exposed Postman collection URLs..."
  local POSTMAN_OUT="${SECRETS_PATH}/postman-collections.txt"
  if [[ ${#scan_dirs[@]} -gt 0 ]]; then
    grep -rohE \
      'https://www\.getpostman\.com/collections/[A-Za-z0-9_-]+|https://api\.postman\.com/collections/[A-Za-z0-9_-]+' \
      "${scan_dirs[@]}" 2>/dev/null \
      | anew "$POSTMAN_OUT" || true
  fi
  # Fetch each discovered postman collection
  if [[ -s "${POSTMAN_OUT:-}" ]]; then
    while IFS= read -r pcurl; do
      [[ -z "$pcurl" ]] && continue
      local pc_file="${SECRETS_PATH}/postman_$(echo "$pcurl" | md5sum | cut -c1-8).json"
      curl -s --max-time 10 "$pcurl" -o "$pc_file" 2>/dev/null || true
      [[ -s "$pc_file" ]] && printf '[POSTMAN-COLLECTION] [SOURCE: web] %s\n' "$pcurl" \
        | anew "$EXPOSURE_OUT" || true
    done < "$POSTMAN_OUT"
  fi

  # ── 8. Build the SUMMARY report ─────────────────────────────────────────
  {
    echo "═══════════════════════════════════════════════════════"
    echo "  Eagle Eye — Secrets & Exposure Summary"
    printf "  Target : %s\n" "$DOMAIN"
    printf "  Date   : %s\n" "$(date)"
    echo "═══════════════════════════════════════════════════════"
    echo ""
    local k_count e_count o_count i_count m_count
    k_count=$(wc -l < "$KEYS_OUT"     2>/dev/null | tr -d ' '); k_count=${k_count:-0}
    e_count=$(wc -l < "$EXPOSURE_OUT" 2>/dev/null | tr -d ' '); e_count=${e_count:-0}
    o_count=$(wc -l < "$OAUTH_OUT"    2>/dev/null | tr -d ' '); o_count=${o_count:-0}
    i_count=$(wc -l < "$INTERNAL_OUT" 2>/dev/null | tr -d ' '); i_count=${i_count:-0}
    m_count=$(wc -l < "$META_OUT"     2>/dev/null | tr -d ' '); m_count=${m_count:-0}
    printf "  Hardcoded keys/secrets : %s\n" "$k_count"
    printf "  Exposed files          : %s\n" "$e_count"
    printf "  OAuth leaks            : %s\n" "$o_count"
    printf "  Internal IPs/hosts     : %s\n" "$i_count"
    printf "  Metadata refs (SSRF?)  : %s\n" "$m_count"
    printf "  Source maps            : %s\n" "$map_count"
    echo ""
    echo "Files:"
    printf "  %s\n" "$KEYS_OUT" "$EXPOSURE_OUT" "$OAUTH_OUT" \
                    "$INTERNAL_OUT" "$META_OUT" "$POSTMAN_OUT"
    echo "═══════════════════════════════════════════════════════"
  } > "$SUMMARY_OUT"

  cat "$SUMMARY_OUT"

  local total_findings=$((k_count + e_count + o_count + i_count + m_count + map_count))
  if [[ "$total_findings" -gt 0 ]]; then
    warn "⚠  Total findings: ${total_findings} — review ${SECRETS_PATH}/"
  fi
  success "Secrets scan done → ${SECRETS_PATH}/"
  set -e  # Restore errexit after this module
}

module_subjs() {
  section "subjs — Subdomain Discovery via JS"
  local out="${SUB_PATH}/raw"
  mkdir -p "$out"

  if ! need_tool subjs; then return; fi
  if [[ ! -s "${FINAL_URLS}" ]]; then
    warn "No live URLs — run --known or --spider first."; return
  fi

  info "Extracting subdomains from JS files with subjs..."
  run "cat '${FINAL_URLS}' | subjs 2>/dev/null \
    | grep -oE 'https?://[^/\"]+' \
    | grep -F '.${ROOT_DOMAIN}' \
    | sed 's|https\?://||' \
    | sort -u \
    | anew '${FINAL_SUBS}'" || true

  success "subjs done — new subdomains → ${FINAL_SUBS}"
}

main() {
  clear 2>/dev/null || true
  banner
  validate
  setup_output
  check_tools

  # Expand workflow shortcuts
  if $DO_FULL; then
    DO_FULL_ENUM=true; DO_FULL_WEB=true
    DO_FULL_ENDPOINT=true; DO_FULL_EXPLOIT=true
    DO_SHODAN=true; DO_CENSYS=true
    DO_OSINT=true
  fi
  if $DO_FULL_ENUM; then
    DO_BRT=true; DO_INFO=true; DO_DNS=true
    DO_GEN=true; DO_RESOLVE=true; DO_VHOST=true; DO_TAKEOVER=true
  fi
  if $DO_FULL_WEB; then
    DO_VISUAL=true; DO_WAF=true; DO_CORS=true; DO_CRLF=true; DO_PORTS=true
    DO_TECH=true; DO_ORIGIN=true; DO_CACHE=true; DO_TLS=true
  fi
  if $DO_FULL_ENDPOINT; then
    DO_KNOWN=true; DO_SPIDER=true; DO_BROKEN=true; DO_PARAMS=true
    DO_DIR=true; DO_JS=true; DO_AWS=true; DO_GITHUB=true
    DO_APIDOCS=true; DO_DEBUGPARAMS=true; DO_HEADERS=true
    DO_REALTIME=true; DO_JWT=true; DO_KATANA=true; DO_FUZZ=true
    DO_SECRETS=true
  fi
  if $DO_FULL_EXPLOIT; then
    DO_NUCLEI=true; DO_CHANGEME=true; DO_XSS=true; DO_SSRF=true
    DO_WPSCAN=true; DO_JOOM=true; DO_APACHE=true; DO_BACKUPS=true; DO_DENIED=true
    DO_REDIRECT=true; DO_TRAVERSAL=true; DO_SQLI=true; DO_SSTI=true
    DO_SMUGGLING=true; DO_WEBCACHE=true
  fi
  if $DO_OSINT; then
    DO_EMAILS=true; DO_DORKS=true; DO_SPOOF=true; DO_CLOUD=true
  fi

  # Collect credentials for modules that need them
  collect_credentials

  # Print proxy / header configuration
  print_proxy_config

  echo ""
  info "Target   : ${BOLD}${DOMAIN}${NC}  (root: ${ROOT_DOMAIN})"
  info "Company  : ${BOLD}${COMPANY}${NC}"
  info "Output   : ${BOLD}${OUTPUT_DIR}${NC}"
  info "Threads  : ${THREADS}  |  All-subs: ${ALL_SUBS}"
  echo ""

  # ── Run modules in logical order ──────────────────────────────────────────
  # 1. Passive intel first (no active scanning)
  $DO_SHODAN      && module_shodan
  $DO_CENSYS      && module_censys

  # 2. Subdomain discovery
  $DO_BRT         && module_bruteforce
  $DO_GEN         && module_gen
  $DO_RESOLVE     && module_resolve
  $DO_INFO        && module_info
  $DO_DNS         && module_dns
  $DO_VHOST       && module_vhost
  $DO_TAKEOVER    && module_takeover

  # 3. Active port scan (after we have IPs from Shodan+Censys+subs)
  $DO_PORTS       && module_ports

  # 4. Web surface
  $DO_WAF         && module_waf
  $DO_TECH        && module_tech
  $DO_ORIGIN      && module_origin
  $DO_CACHE       && module_cache
  $DO_TLS         && module_tls
  $DO_VISUAL      && module_visual
  $DO_HEADERS     && module_headers

  # 5. URL & endpoint discovery
  $DO_KNOWN       && module_known
  $DO_SPIDER      && module_spider
  $DO_BROKEN      && module_broken
  $DO_PARAMS      && module_params
  $DO_DIR         && module_dir
  $DO_JS          && module_js
  $DO_APIDOCS     && module_apidocs
  $DO_DEBUGPARAMS && module_debugparams
  $DO_REALTIME    && module_realtime
  $DO_JWT         && module_jwt
  $DO_AWS         && module_aws
  $DO_GITHUB      && module_github
  $DO_SECRETS     && module_secrets

  # 6. Vulnerability scanning
  $DO_CORS        && module_cors
  $DO_CRLF        && module_crlf
  $DO_XSS         && module_xss
  $DO_SSRF        && module_ssrf
  $DO_REDIRECT    && module_redirect
  $DO_TRAVERSAL   && module_traversal
  $DO_NUCLEI      && module_nuclei
  $DO_CHANGEME    && module_changeme
  $DO_WPSCAN      && module_wpscan
  $DO_JOOM        && module_joom
  $DO_APACHE      && module_apache
  $DO_BACKUPS     && module_backups
  $DO_DENIED      && module_denied
  $DO_SQLI        && module_sqli
  $DO_SSTI        && module_ssti
  $DO_SMUGGLING   && module_smuggling
  $DO_WEBCACHE    && module_webcache

  # 7. OSINT
  $DO_EMAILS      && module_emails
  $DO_DORKS       && module_dorks
  $DO_SPOOF       && module_spoof
  $DO_CLOUD       && module_cloud

  # 8. Extra crawlers
  $DO_KATANA      && module_katana
  $DO_FUZZ        && module_fuzz_full
  $DO_SUBJS       && module_subjs

  # 9. Passive loop last (infinite)
  $DO_PASSIVE     && module_passive

  print_summary
}

main "$@"
