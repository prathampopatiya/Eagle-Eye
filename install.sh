#!/usr/bin/env bash
# ============================================================
#  Eagle Eye — Professional Installer v3.0
#  Installs all recon tools into ~/Recon/ and configures Go PATH
# ============================================================
set -euo pipefail

# ── Colors ──────────────────────────────────────────────────
RED=$'\033[0;31m';  GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'
BLUE=$'\033[0;34m'; CYAN=$'\033[0;36m';  BOLD=$'\033[1m'; NC=$'\033[0m'

# ── Logging ─────────────────────────────────────────────────
info()    { echo -e "${CYAN}[*]${NC} $*"; }
success() { echo -e "${GREEN}[✔]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
error()   { echo -e "${RED}[✗]${NC} $*" >&2; }
section() {
  echo ""
  echo -e "${BOLD}${BLUE}╔══════════════════════════════════════════════════════════╗${NC}"
  printf "${BOLD}${BLUE}║  %-56s║${NC}\n" "$*"
  echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════════════╝${NC}"
}
skip() { echo -e "${YELLOW}[~]${NC} Already installed — skipping: ${BOLD}$*${NC}"; }

# ── Paths ────────────────────────────────────────────────────
HOME_DIR="${HOME}"
RECON_DIR="${HOME_DIR}/Recon"
GO_DIR="${HOME_DIR}/go"
GO_BIN="${GO_DIR}/bin"
TOOLS_DIR="${RECON_DIR}/tools"
WORDLISTS_DIR="${RECON_DIR}/wordlists"
LOG_FILE="${RECON_DIR}/install.log"

FAILED_TOOLS=()
INSTALLED_TOOLS=()
SKIPPED_TOOLS=()

# ── Banner ───────────────────────────────────────────────────
print_banner() {
cat << 'BANNER'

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

  Professional Installer v3.0
  Tools will be installed to: ~/Recon/

BANNER
}

# ── Helpers ──────────────────────────────────────────────────
has_cmd() { command -v "$1" &>/dev/null; }

track_install() {
  local name="$1"; shift
  info "Installing: ${BOLD}${name}${NC}"
  if "$@" >> "$LOG_FILE" 2>&1; then
    success "${name} installed."
    INSTALLED_TOOLS+=("$name")
  else
    error "${name} FAILED — see ${LOG_FILE}"
    FAILED_TOOLS+=("$name")
  fi
}

track_skip() {
  skip "$1"
  SKIPPED_TOOLS+=("$1")
}

go_install() {
  local name="$1"; shift
  local pkg="$1"; shift
  local bin="${1:-${name}}"
  if has_cmd "$bin"; then
    track_skip "$name"
    return
  fi
  info "Installing Go tool: ${BOLD}${name}${NC}"
  if GOPATH="${GO_DIR}" go install "${pkg}" >> "$LOG_FILE" 2>&1; then
    # Symlink to /usr/local/bin if not already there and binary exists
    if [[ -f "${GO_BIN}/${bin}" ]]; then
      sudo ln -sf "${GO_BIN}/${bin}" "/usr/local/bin/${bin}" 2>>"$LOG_FILE" || true
    fi
    success "${name} installed → ${GO_BIN}/${bin}"
    INSTALLED_TOOLS+=("$name")
  else
    error "${name} FAILED — see ${LOG_FILE}"
    FAILED_TOOLS+=("$name")
  fi
}

apt_install() {
  local pkg="$1"
  local bin="${2:-$1}"
  if has_cmd "$bin"; then
    track_skip "$pkg"
    return
  fi
  info "Installing via apt: ${BOLD}${pkg}${NC}"
  if sudo apt-get install -y "$pkg" >> "$LOG_FILE" 2>&1; then
    success "${pkg} installed."
    INSTALLED_TOOLS+=("$pkg")
  else
    error "${pkg} FAILED — see ${LOG_FILE}"
    FAILED_TOOLS+=("$pkg")
  fi
}

pip_install() {
  local pkg="$1"
  local bin="${2:-$1}"
  if has_cmd "$bin" || python3 -c "import ${bin}" &>/dev/null 2>&1; then
    track_skip "$pkg"
    return
  fi
  info "Installing Python package: ${BOLD}${pkg}${NC}"
  if pip3 install --quiet "$pkg" >> "$LOG_FILE" 2>&1; then
    success "${pkg} installed."
    INSTALLED_TOOLS+=("$pkg")
  else
    error "${pkg} FAILED — see ${LOG_FILE}"
    FAILED_TOOLS+=("$pkg")
  fi
}

npm_install() {
  local pkg="$1"
  local bin="${2:-$1}"
  if has_cmd "$bin"; then
    track_skip "$pkg"
    return
  fi
  info "Installing npm package: ${BOLD}${pkg}${NC}"
  if sudo npm install -g "$pkg" >> "$LOG_FILE" 2>&1; then
    success "${pkg} installed."
    INSTALLED_TOOLS+=("$pkg")
  else
    error "${pkg} FAILED — see ${LOG_FILE}"
    FAILED_TOOLS+=("$pkg")
  fi
}

git_clone() {
  local name="$1"
  local url="$2"
  local dest="${TOOLS_DIR}/${name}"
  if [[ -d "$dest" ]]; then
    track_skip "$name"
    return
  fi
  info "Cloning: ${BOLD}${name}${NC}"
  if git clone --depth 1 "$url" "$dest" >> "$LOG_FILE" 2>&1; then
    success "${name} cloned → ${dest}"
    INSTALLED_TOOLS+=("$name")
  else
    error "${name} clone FAILED — see ${LOG_FILE}"
    FAILED_TOOLS+=("$name")
  fi
}

wget_tool() {
  local name="$1"
  local url="$2"
  local dest="${TOOLS_DIR}/${name}"
  if [[ -f "$dest" ]]; then
    track_skip "$name"
    return
  fi
  info "Downloading: ${BOLD}${name}${NC}"
  if wget -q "$url" -O "$dest" >> "$LOG_FILE" 2>&1; then
    success "${name} downloaded → ${dest}"
    INSTALLED_TOOLS+=("$name")
  else
    error "${name} download FAILED — see ${LOG_FILE}"
    FAILED_TOOLS+=("$name")
  fi
}

# ── Step 0: Create directory structure ───────────────────────
setup_dirs() {
  section "Creating Directory Structure"
  mkdir -p \
    "${RECON_DIR}" \
    "${TOOLS_DIR}" \
    "${WORDLISTS_DIR}" \
    "${RECON_DIR}/workflows" \
    "${RECON_DIR}/gf-patterns" \
    "${GO_DIR}/bin"
  touch "$LOG_FILE"
  success "Directory structure created at ${RECON_DIR}"
}

# ── Step 1: Configure Go PATH ─────────────────────────────────
setup_go_path() {
  section "Configuring Go PATH"
  local shell_rc=""
  if [[ -f "${HOME_DIR}/.zshrc" ]]; then
    shell_rc="${HOME_DIR}/.zshrc"
  elif [[ -f "${HOME_DIR}/.bashrc" ]]; then
    shell_rc="${HOME_DIR}/.bashrc"
  else
    shell_rc="${HOME_DIR}/.profile"
  fi

  if grep -q "GOPATH" "$shell_rc" 2>/dev/null; then
    skip "Go PATH already configured in ${shell_rc}"
  else
    cat >> "$shell_rc" << 'GOENV'

# ── Eagle Eye: Go PATH ────────────────────────────────────────
export GOPATH="${HOME}/go"
export PATH="${GOPATH}/bin:${PATH}"
GOENV
    success "Go PATH added to ${shell_rc}"
    info "Run: source ${shell_rc}   (or open a new terminal)"
  fi

  # Also export for current session
  export GOPATH="${GO_DIR}"
  export PATH="${GO_BIN}:${PATH}"
  success "Go PATH configured for current session."
}

# ── Step 2: System prerequisites ─────────────────────────────
install_prerequisites() {
  section "Updating APT & Installing Prerequisites"
  info "Updating package list..."
  sudo apt-get update -q >> "$LOG_FILE" 2>&1
  sudo apt-get install -y --no-install-recommends \
    git curl wget python3 python3-pip nodejs npm ruby ruby-dev \
    nmap masscan dnsutils whois jq unzip build-essential \
    libssl-dev libffi-dev python3-dev \
    >> "$LOG_FILE" 2>&1
  success "Prerequisites installed."
}

# ── Step 3: Go tools ─────────────────────────────────────────
install_go_tools() {
  section "Installing Go Tools → ${GO_BIN}/"

  if ! has_cmd go; then
    warn "Go not found. Installing via apt..."
    apt_install golang-go go
  fi

  go_install "anew"          "github.com/tomnomnom/anew@latest"              "anew"
  go_install "qsreplace"     "github.com/tomnomnom/qsreplace@latest"         "qsreplace"
  go_install "gf"            "github.com/tomnomnom/gf@latest"                "gf"
  go_install "waybackurls"   "github.com/tomnomnom/waybackurls@latest"       "waybackurls"
  go_install "httprobe"      "github.com/tomnomnom/httprobe@latest"          "httprobe"
  go_install "assetfinder"   "github.com/tomnomnom/assetfinder@latest"       "assetfinder"
  go_install "httpx (PD)"    "github.com/projectdiscovery/httpx/cmd/httpx@latest" "httpx"
  go_install "subfinder"     "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" "subfinder"
  go_install "dnsx"          "github.com/projectdiscovery/dnsx/cmd/dnsx@latest" "dnsx"
  go_install "nuclei"        "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" "nuclei"
  go_install "naabu"         "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" "naabu"
  go_install "katana"        "github.com/projectdiscovery/katana/cmd/katana@latest" "katana"
  go_install "urlfinder"     "github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest" "urlfinder"
  go_install "hakrawler"     "github.com/hakluke/hakrawler@latest"           "hakrawler"
  go_install "dalfox"        "github.com/hahwul/dalfox/v2@latest"            "dalfox"
  go_install "gospider"      "github.com/jaeles-project/gospider@latest"     "gospider"
  go_install "s3scanner"     "github.com/sa7mon/s3scanner@latest"            "s3scanner"
  go_install "ssrfuzz"       "github.com/ryandamour/ssrfuzz@latest"          "ssrfuzz"
  go_install "ffuf"          "github.com/ffuf/ffuf/v2@latest"                "ffuf"
  go_install "gau"           "github.com/lc/gau/v2/cmd/gau@latest"          "gau"
  go_install "crlfuzz"       "github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@latest" "crlfuzz"
  go_install "byp4xx"        "github.com/lobuhi/byp4xx@latest"               "byp4xx"
  go_install "gowitness"     "github.com/sensepost/gowitness@latest"         "gowitness"
  go_install "interactsh-client" "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest" "interactsh-client"
  go_install "massdns"       "github.com/blechschmidt/massdns@latest"        "massdns" || true
  go_install "subzy"         "github.com/PentestPad/subzy@latest"            "subzy"
  go_install "webanalyze"    "github.com/rverton/webanalyze/...@latest"      "webanalyze"
  go_install "notify (PD)"   "github.com/projectdiscovery/notify/cmd/notify@latest" "notify"
  # ── New tools (Eagle Eye v3.0) ─────────────────────────────────────
  go_install "subjs"         "github.com/lc/subjs@latest"                    "subjs"
  go_install "gitleaks"      "github.com/zricethezav/gitleaks/v8@latest"     "gitleaks"
  go_install "trufflehog"    "github.com/trufflesecurity/trufflehog/v3@latest" "trufflehog"
  go_install "smugglex"      "github.com/hahwul/smugglex@latest"             "smugglex" || true
  go_install "tlsx"          "github.com/projectdiscovery/tlsx/cmd/tlsx@latest" "tlsx"
  go_install "cdncheck"      "github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest" "cdncheck"
  go_install "naabu"         "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" "naabu"
  go_install "dnstake"       "github.com/pwnesia/dnstake/cmd/dnstake@latest" "dnstake" || true
  go_install "hakip2host"    "github.com/hakluke/hakip2host@latest"          "hakip2host" || true
  go_install "mapcidr"       "github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest" "mapcidr" || true
}

# ── Step 4: Apt security tools ───────────────────────────────
install_apt_tools() {
  section "Installing APT Security Tools"
  apt_install gobuster    gobuster
  apt_install wfuzz       wfuzz
  apt_install wafw00f     wafw00f
  apt_install nikto       nikto
  apt_install whatweb     whatweb
  apt_install testssl.sh  testssl.sh  || warn "testssl.sh may need manual install"
  apt_install sslscan     sslscan
  apt_install wpscan      wpscan      || warn "wpscan may need: gem install wpscan"
  apt_install sqlmap      sqlmap
  apt_install commix      commix
  apt_install massdns     massdns
}

# ── Step 5: Python tools ─────────────────────────────────────
install_python_tools() {
  section "Installing Python Tools & Libraries"
  pip_install arjun               arjun
  pip_install dirsearch           dirsearch       || true
  pip_install jsbeautifier        jsbeautifier
  pip_install requests            requests
  pip_install flask               flask
  pip_install selenium            selenium
  pip_install pymongo             pymongo
  pip_install python-libnmap      libnmap
  pip_install iptools             iptools
  pip_install Cerberus            cerberus
  pip_install mysql-connector-python mysql.connector
  pip_install grequests           grequests
  pip_install requests_futures    requests_futures
  pip_install python-crontab      crontab
  pip_install logutils            logutils
  pip_install shodan              shodan
  pip_install censys              censys
  pip_install paramiko            paramiko
  pip_install colorama            colorama
  pip_install rich                rich
  pip_install jinja2              jinja2          # for report generation
  pip_install markupsafe          markupsafe
  # ── New tools (Eagle Eye v3.0) ────────────────────────────────
  pip_install sqlmap              sqlmap          || warn "Try: apt install sqlmap"
  pip_install waymore             waymore         || true
  pip_install uro                 uro             || true
  pip_install dnspython           dns             || true
  pip_install ipwhois             ipwhois         || true
}

# ── Step 6: npm tools ────────────────────────────────────────
install_npm_tools() {
  section "Installing npm Tools"
  if ! has_cmd npm; then
    warn "npm not found — skipping npm tools."
    return
  fi
  npm_install broken-link-checker  blc
  npm_install retire               retire
}

# ── Step 7: Git-cloned tools into TOOLS_DIR ──────────────────
install_git_tools() {
  section "Cloning Tools → ${TOOLS_DIR}/"

  git_clone "SecLists"            "https://github.com/danielmiessler/SecLists"
  git_clone "aws-s3-bucket-wordlist" "https://github.com/koaj/aws-s3-bucket-wordlist"
  git_clone "gitGraber"           "https://github.com/hisxo/gitGraber"
  git_clone "git-hound"           "https://github.com/tillson/git-hound"
  git_clone "LinkFinder"          "https://github.com/GerbenJavado/LinkFinder"
  git_clone "dirsearch"           "https://github.com/maurosoria/dirsearch"
  git_clone "CORScanner"          "https://github.com/chenjj/CORScanner"
  git_clone "altdns"              "https://github.com/infosec-au/altdns"
  git_clone "dvcs-ripper"         "https://github.com/kost/dvcs-ripper"
  git_clone "bfac"                "https://github.com/mazen160/bfac"
  git_clone "nuclei-templates"    "https://github.com/projectdiscovery/nuclei-templates"
  git_clone "Gf-Patterns"         "https://github.com/1ndianl33t/Gf-Patterns"
  git_clone "FinalRecon"          "https://github.com/thewhiteh4t/FinalRecon"
  git_clone "joomscan"            "https://github.com/OWASP/joomscan"
  git_clone "changeme"            "https://github.com/ztgrace/changeme"
  # ── New tools (Eagle Eye v3.0) ───────────────────────────────────
  git_clone "commix"              "https://github.com/commixproject/commix"
  git_clone "theHarvester"        "https://github.com/laramies/theHarvester"
  git_clone "dorks_hunter"        "https://github.com/six2dez/dorks_hunter"
  git_clone "porch-pirate"        "https://github.com/MandConsultingGroup/porch-pirate"
  git_clone "SwaggerSpy"          "https://github.com/UndeadSec/SwaggerSpy"
  git_clone "LeakSearch"          "https://github.com/JoelGMSec/LeakSearch"
  git_clone "smugglex"            "https://github.com/hahwul/smugglex" || true
  git_clone "second-order"        "https://github.com/mhmdiaa/second-order" || true

  # Install Python dependencies for cloned tools
  for tool_req in \
    "CORScanner/requirements.txt" \
    "FinalRecon/requirements.txt" \
    "gitGraber/requirements.txt" \
    "LinkFinder/requirements.txt" \
    "changeme/requirements.txt"; do
    req_file="${TOOLS_DIR}/${tool_req}"
    if [[ -f "$req_file" ]]; then
      info "Installing requirements for ${tool_req%/requirements.txt}..."
      pip3 install --quiet -r "$req_file" >> "$LOG_FILE" 2>&1 || \
        warn "Some requirements in ${tool_req} failed."
    fi
  done
}

# ── Step 8: wget-downloaded helper scripts ───────────────────
install_wget_tools() {
  section "Downloading Helper Scripts → ${TOOLS_DIR}/"
  wget_tool "getsrc.py"              "https://raw.githubusercontent.com/m4ll0k/BBTz/master/getsrc.py"
  wget_tool "collector.py"           "https://raw.githubusercontent.com/m4ll0k/BBTz/master/collector.py"
  wget_tool "getjswords.py"          "https://raw.githubusercontent.com/m4ll0k/BBTz/master/getjswords.py"
  wget_tool "antiburl.py"            "https://raw.githubusercontent.com/m4ll0k/BBTz/master/antiburl.py"
  wget_tool "jsbeautify.py"          "https://raw.githubusercontent.com/m4ll0k/BBTz/master/jsbeautify.py"
}

# ── Step 9: GF patterns ──────────────────────────────────────
install_gf_patterns() {
  section "Installing GF Patterns"
  local gf_pattern_dir="${HOME_DIR}/.gf"
  mkdir -p "$gf_pattern_dir"
  local gf_src="${TOOLS_DIR}/Gf-Patterns"
  if [[ -d "$gf_src" ]]; then
    cp -r "${gf_src}/"*.json "$gf_pattern_dir/" 2>>"$LOG_FILE" || true
    success "GF patterns installed → ${gf_pattern_dir}"
    INSTALLED_TOOLS+=("gf-patterns")
  else
    warn "Gf-Patterns not found — run git_clone step first."
  fi
}

# ── Step 10: Nuclei templates update ─────────────────────────
update_nuclei_templates() {
  section "Updating Nuclei Templates"
  if has_cmd nuclei; then
    info "Running: nuclei -update-templates"
    nuclei -update-templates >> "$LOG_FILE" 2>&1 || warn "nuclei template update failed (non-fatal)"
    success "Nuclei templates updated."
  else
    warn "nuclei not found — skipping template update."
  fi
}

# ── Step 11: Wordlist symlinks ────────────────────────────────
setup_wordlists() {
  section "Setting Up Wordlists"
  local seclists_src=""

  # Check common seclists locations
  for loc in \
    "${TOOLS_DIR}/SecLists" \
    "/usr/share/wordlists/SecLists" \
    "/usr/share/seclists"; do
    if [[ -d "$loc" ]]; then
      seclists_src="$loc"
      break
    fi
  done

  if [[ -n "$seclists_src" ]]; then
    # Create convenience symlinks in wordlists dir
    ln -sfn "$seclists_src" "${WORDLISTS_DIR}/SecLists" 2>/dev/null || true
    success "SecLists linked → ${WORDLISTS_DIR}/SecLists"
  else
    warn "SecLists not found. Ensure the git_clone step completed."
  fi

  # Symlink aws wordlist
  if [[ -f "${TOOLS_DIR}/aws-s3-bucket-wordlist/list.txt" ]]; then
    ln -sfn "${TOOLS_DIR}/aws-s3-bucket-wordlist/list.txt" \
      "${WORDLISTS_DIR}/aws-s3-buckets.txt" 2>/dev/null || true
    success "AWS bucket wordlist linked."
  fi
}

# ── Step 12: Update recon.sh tool paths ───────────────────────
patch_recon_paths() {
  section "Patching Tool Paths in recon.sh"
  local recon_sh
  recon_sh="$(dirname "$(realpath "${BASH_SOURCE[0]}")")/recon.sh"
  if [[ ! -f "$recon_sh" ]]; then
    warn "recon.sh not found at ${recon_sh} — skipping path patch."
    return
  fi

  # Patch RECON_DIR to point at ~/Recon/tools
  sed -i "s|RECON_DIR=\".*\"|RECON_DIR=\"${RECON_DIR}/tools\"|g" "$recon_sh" 2>/dev/null || true
  sed -i "s|SECLISTS=\".*\"|SECLISTS=\"${WORDLISTS_DIR}/SecLists\"|g" "$recon_sh" 2>/dev/null || true
  success "recon.sh paths patched → Tools: ${TOOLS_DIR}"
}

# ── Summary ──────────────────────────────────────────────────
print_summary() {
  echo ""
  echo -e "${BOLD}${BLUE}╔══════════════════════════════════════════════════════════╗${NC}"
  echo -e "${BOLD}${BLUE}║                  INSTALLATION SUMMARY                   ║${NC}"
  echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════════════╝${NC}"
  echo ""
  echo -e "${GREEN}✔ Installed (${#INSTALLED_TOOLS[@]}):${NC}"
  for t in "${INSTALLED_TOOLS[@]}"; do echo "   · $t"; done
  echo ""
  if [[ ${#SKIPPED_TOOLS[@]} -gt 0 ]]; then
    echo -e "${YELLOW}~ Skipped / Already present (${#SKIPPED_TOOLS[@]}):${NC}"
    for t in "${SKIPPED_TOOLS[@]}"; do echo "   · $t"; done
    echo ""
  fi
  if [[ ${#FAILED_TOOLS[@]} -gt 0 ]]; then
    echo -e "${RED}✗ Failed (${#FAILED_TOOLS[@]}):${NC}"
    for t in "${FAILED_TOOLS[@]}"; do echo "   · $t"; done
    echo ""
    echo -e "${YELLOW}[!]${NC} Check ${LOG_FILE} for details on failures."
  else
    echo -e "${GREEN}[✔] All tools installed successfully!${NC}"
  fi
  echo ""
  echo -e "${BOLD}Directory layout:${NC}"
  echo "   ${RECON_DIR}/"
  echo "   ├── tools/            ← git-cloned & downloaded tools"
  echo "   ├── wordlists/        ← wordlist symlinks"
  echo "   ├── workflows/        ← per-target output directories"
  echo "   ├── gf-patterns/      ← extra GF pattern files"
  echo "   └── install.log       ← full install log"
  echo ""
  echo -e "${BOLD}Go binaries:${NC}  ${GO_BIN}/"
  echo -e "${BOLD}Symlinked to:${NC} /usr/local/bin/"
  echo ""
  echo -e "${CYAN}[*]${NC} Reload your shell:  ${BOLD}source ~/.bashrc${NC}  (or ~/.zshrc)"
  echo -e "${CYAN}[*]${NC} Start recon:        ${BOLD}./recon.sh -d example.com -c MyTarget --full${NC}"
  echo -e "${CYAN}[*]${NC} Live dashboard:     ${BOLD}./dashboard/server.py${NC}"
  echo ""
}

# ── Parse args ───────────────────────────────────────────────
SKIP_APT=false
SKIP_GO=false
SKIP_PIP=false
SKIP_NPM=false
SKIP_GIT=false
ONLY_PATHS=false

usage() {
  cat << EOF
${BOLD}Eagle Eye Installer${NC}

USAGE:
  $0 [options]

OPTIONS:
  --skip-apt      Skip apt package installation
  --skip-go       Skip Go tool installation
  --skip-pip      Skip Python pip installation
  --skip-npm      Skip npm package installation
  --skip-git      Skip git clone installation
  --only-paths    Only patch tool paths in recon.sh (no installs)
  -h, --help      Show this help

EXAMPLES:
  $0                     # Full install
  $0 --skip-apt          # Skip apt (useful if already up-to-date)
  $0 --only-paths        # Re-patch recon.sh paths only
EOF
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-apt)    SKIP_APT=true;  shift ;;
    --skip-go)     SKIP_GO=true;   shift ;;
    --skip-pip)    SKIP_PIP=true;  shift ;;
    --skip-npm)    SKIP_NPM=true;  shift ;;
    --skip-git)    SKIP_GIT=true;  shift ;;
    --only-paths)  ONLY_PATHS=true; shift ;;
    -h|--help)     usage ;;
    *) error "Unknown option: $1"; usage ;;
  esac
done

# ── Main ─────────────────────────────────────────────────────
# ── Step 11: Organise ui/ directory ──────────────────────────
setup_ui_dir() {
  section "Setting Up UI Directory (ui/)"
  local script_dir
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  local ui_dir="${script_dir}/ui"
  mkdir -p "${ui_dir}"

  # Move dashboard server from old location
  if [[ -f "${script_dir}/dashboard/server.py" && ! -f "${ui_dir}/server.py" ]]; then
    cp "${script_dir}/dashboard/server.py" "${ui_dir}/server.py"
    success "Moved dashboard/server.py → ui/server.py"
  fi

  # Copy reporting scripts into ui/ if not already there
  for f in gen_report.py render.py; do
    if [[ -f "${script_dir}/${f}" && ! -f "${ui_dir}/${f}" ]]; then
      cp "${script_dir}/${f}" "${ui_dir}/${f}"
      success "Copied ${f} → ui/${f}"
    fi
  done

  # Copy report.sh
  if [[ -f "${script_dir}/report.sh" && ! -f "${ui_dir}/report.sh" ]]; then
    cp "${script_dir}/report.sh" "${ui_dir}/report.sh"
    success "Copied report.sh → ui/report.sh"
  fi
  chmod +x "${ui_dir}/report.sh" 2>/dev/null || true

  success "ui/ directory organised:"
  ls -1 "${ui_dir}" | while read -r f; do echo "    ${CYAN}→${NC} ui/${f}"; done
}

main() {
  print_banner
  echo -e "${BOLD}Install log:${NC} ${LOG_FILE}"
  echo -e "${BOLD}Tools dir:${NC}   ${TOOLS_DIR}"
  echo -e "${BOLD}Go bin:${NC}      ${GO_BIN}"
  echo ""
  echo -n "Proceed with installation? [Y/n]: "
  read -r confirm
  [[ "${confirm,,}" == "n" ]] && { echo "Aborted."; exit 0; }

  setup_dirs

  if $ONLY_PATHS; then
    patch_recon_paths
    print_summary
    exit 0
  fi

  setup_go_path
  $SKIP_APT || install_prerequisites
  $SKIP_APT || install_apt_tools
  $SKIP_GO  || install_go_tools
  $SKIP_PIP || install_python_tools
  $SKIP_NPM || install_npm_tools
  $SKIP_GIT || install_git_tools
  $SKIP_GIT || install_wget_tools
  install_gf_patterns
  update_nuclei_templates
  setup_wordlists
  patch_recon_paths
  setup_ui_dir
  print_summary
}

main

