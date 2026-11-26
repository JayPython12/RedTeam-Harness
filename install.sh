#!/bin/bash
# install.sh - Install all required tools on Kali Linux
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[+]${NC} $1"; }
warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
error() { echo -e "${RED}[x]${NC} $1"; }

# ─────────────────────────────────────────────────────────
# System packages
# ─────────────────────────────────────────────────────────
info "Updating apt..."
sudo apt-get update -qq

info "Installing system tools..."
sudo apt-get install -y -qq \
    nmap \
    whatweb \
    wafw00f \
    curl \
    jq \
    git \
    python3-pip \
    golang-go \
    chromium \
    nuclei \
    2>/dev/null || true

# ─────────────────────────────────────────────────────────
# Go tools
# ─────────────────────────────────────────────────────────
export GOPATH="$HOME/go"
export PATH="$PATH:$GOPATH/bin"

install_go_tool() {
    local tool=$1
    local pkg=$2
    if ! command -v "$tool" &>/dev/null; then
        info "Installing $tool..."
        go install "$pkg@latest" 2>/dev/null && info "$tool installed" || warn "$tool failed"
    else
        info "$tool already installed"
    fi
}

install_go_tool subfinder    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder"
install_go_tool httpx        "github.com/projectdiscovery/httpx/cmd/httpx"
install_go_tool nuclei       "github.com/projectdiscovery/nuclei/v3/cmd/nuclei"
install_go_tool amass        "github.com/owasp-amass/amass/v4/...@master"
install_go_tool gau          "github.com/lc/gau/v2/cmd/gau"
install_go_tool waybackurls  "github.com/tomnomnom/waybackurls"
install_go_tool ffuf         "github.com/ffuf/ffuf/v2"
install_go_tool dalfox       "github.com/hahwul/dalfox/v2"
install_go_tool interactsh-client "github.com/projectdiscovery/interactsh/cmd/interactsh-client"

# ─────────────────────────────────────────────────────────
# Python dependencies
# ─────────────────────────────────────────────────────────
info "Installing Python dependencies..."
# Kali 2024+ uses externally-managed Python; try --break-system-packages first
pip3 install --quiet --break-system-packages \
    requests \
    pyyaml \
    colorama \
    rich \
    web3 \
    eth-abi \
    websocket-client \
    dnspython \
    2>/dev/null || \
pip3 install --quiet \
    requests \
    pyyaml \
    colorama \
    rich \
    web3 \
    eth-abi \
    websocket-client \
    dnspython \
    2>/dev/null || true

# ─────────────────────────────────────────────────────────
# Nuclei templates
# ─────────────────────────────────────────────────────────
info "Updating nuclei templates..."
nuclei -update-templates -silent 2>/dev/null || warn "nuclei template update failed"

# ─────────────────────────────────────────────────────────
# Output dirs
# ─────────────────────────────────────────────────────────
mkdir -p ./output ./reports ./wordlists

echo ""
echo -e "${GREEN}════════════════════════════════════════${NC}"
echo -e "${GREEN} Installation complete!${NC}"
echo -e "${GREEN}════════════════════════════════════════${NC}"
echo ""
echo "Usage examples:"
echo "  python3 harness.py -t example.com"
echo "  python3 harness.py -t app.defi.com --defi --jwt <token>"
echo "  python3 harness.py -f targets.txt --modules cors,idor,ssrf"
echo "  python3 harness.py -t api.target.com --full --oob <interactsh-domain>"
