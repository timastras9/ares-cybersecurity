#!/bin/bash
# ARES Purple Guard — Full macOS Firewall Integration
# Requires: sudo
#
# What this does:
#   1. Adds pf anchor for ARES blocking (kernel-level IP blocks)
#   2. Installs LaunchDaemon to auto-start on boot
#   3. Sets system HTTP proxy to route all traffic through purple model
#   4. Creates /etc/pf.anchors/ares with dynamic block table
#
# Usage: sudo bash scripts/firewall_setup.sh [install|uninstall|status]

ARES_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PLIST_PATH="/Library/LaunchDaemons/com.ares.purpleguard.plist"
PF_ANCHOR="/etc/pf.anchors/ares"
LOG_DIR="/var/log/ares"
PROXY_PORT=8888
HONEYPOT_PORT=8080

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
PURPLE='\033[0;35m'
NC='\033[0m'

if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Run with sudo: sudo bash $0 $1${NC}"
    exit 1
fi

case "$1" in

install)
    echo -e "\n${PURPLE}  ARES Purple Guard — Full Firewall Install${NC}"
    echo -e "${PURPLE}  ===========================================${NC}\n"

    # ── 1. Create log directory ──
    mkdir -p "$LOG_DIR"
    chown root:wheel "$LOG_DIR"

    # ── 2. Create pf anchor file ──
    echo -e "  Creating pf anchor at $PF_ANCHOR..."
    cat > "$PF_ANCHOR" << 'PFEOF'
# ARES Purple Guard — Dynamic IP Block Table
# IPs are added/removed by the purple model in real-time
table <ares_blocked> persist
block drop in  quick from <ares_blocked>
block drop out quick to   <ares_blocked>

# Log suspicious traffic on common attack ports
pass in log on en0 proto tcp to port {22, 23, 80, 443, 8080, 3000, 8888} keep state
PFEOF
    chmod 644 "$PF_ANCHOR"
    echo -e "  ${GREEN}✓ pf anchor created${NC}"

    # ── 3. Add anchor to main pf.conf if not already there ──
    if ! grep -q "ares" /etc/pf.conf 2>/dev/null; then
        echo "" >> /etc/pf.conf
        echo "# ARES Purple Guard" >> /etc/pf.conf
        echo "anchor \"ares\"" >> /etc/pf.conf
        echo "load anchor \"ares\" from \"/etc/pf.anchors/ares\"" >> /etc/pf.conf
        echo -e "  ${GREEN}✓ pf.conf updated${NC}"
    else
        echo -e "  ${YELLOW}⚠ pf anchor already in pf.conf${NC}"
    fi

    # ── 4. Enable and reload pf ──
    pfctl -e 2>/dev/null || true
    pfctl -f /etc/pf.conf 2>/dev/null
    echo -e "  ${GREEN}✓ pf firewall active${NC}"

    # ── 5. Create LaunchDaemon plist ──
    echo -e "  Installing LaunchDaemon at $PLIST_PATH..."
    cat > "$PLIST_PATH" << PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.ares.purpleguard</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/python3</string>
        <string>${ARES_DIR}/scripts/local_purple_guard.py</string>
    </array>
    <key>WorkingDirectory</key>
    <string>${ARES_DIR}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${LOG_DIR}/purple_guard.log</string>
    <key>StandardErrorPath</key>
    <string>${LOG_DIR}/purple_guard_error.log</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>DASHBOARD_PORT</key>
        <string>${PROXY_PORT}</string>
        <key>HONEYPOT_PORT</key>
        <string>${HONEYPOT_PORT}</string>
        <key>PF_INTEGRATION</key>
        <string>1</string>
    </dict>
</dict>
</plist>
PLISTEOF
    chown root:wheel "$PLIST_PATH"
    chmod 644 "$PLIST_PATH"
    echo -e "  ${GREEN}✓ LaunchDaemon installed${NC}"

    # ── 6. Load the daemon ──
    launchctl unload "$PLIST_PATH" 2>/dev/null || true
    launchctl load -w "$PLIST_PATH"
    echo -e "  ${GREEN}✓ Purple Guard daemon started${NC}"

    # ── 7. Set system proxy (routes HTTP through purple model) ──
    echo -e "  Configuring system HTTP proxy..."
    INTERFACE=$(route get default 2>/dev/null | awk '/interface:/{print $2}' | head -1)
    SERVICE=$(networksetup -listnetworkserviceorder 2>/dev/null | awk -F'[()]' '/Hardware Port:.*'"$INTERFACE"'/{print prev} {prev=$2}' | head -1)
    if [ -n "$SERVICE" ]; then
        networksetup -setwebproxy "$SERVICE" 127.0.0.1 $PROXY_PORT
        networksetup -setsecurewebproxy "$SERVICE" 127.0.0.1 $PROXY_PORT
        echo -e "  ${GREEN}✓ System proxy set → 127.0.0.1:${PROXY_PORT} on $SERVICE${NC}"
    else
        echo -e "  ${YELLOW}⚠ Could not auto-detect network service — set proxy manually:${NC}"
        echo -e "     System Preferences → Network → Advanced → Proxies"
        echo -e "     HTTP Proxy: 127.0.0.1 Port: $PROXY_PORT"
    fi

    echo -e "\n${GREEN}  ══════════════════════════════════════${NC}"
    echo -e "${GREEN}  ✓ ARES Purple Guard FULLY INSTALLED${NC}"
    echo -e "${GREEN}  ══════════════════════════════════════${NC}"
    echo -e "\n  Dashboard: ${YELLOW}http://localhost:${PROXY_PORT}${NC}"
    echo -e "  Logs:      ${YELLOW}${LOG_DIR}/purple_guard.log${NC}"
    echo -e "  pf table:  ${YELLOW}sudo pfctl -t ares_blocked -T show${NC}"
    echo -e "\n  To stop:   ${YELLOW}sudo bash $0 uninstall${NC}\n"
    ;;

uninstall)
    echo -e "\n${YELLOW}  Uninstalling ARES Purple Guard...${NC}"

    launchctl unload "$PLIST_PATH" 2>/dev/null
    rm -f "$PLIST_PATH"
    rm -f "$PF_ANCHOR"

    # Remove from pf.conf
    sed -i '' '/ARES Purple Guard/d; /anchor.*ares/d; /load anchor.*ares/d' /etc/pf.conf 2>/dev/null
    pfctl -f /etc/pf.conf 2>/dev/null

    # Remove system proxy
    INTERFACE=$(route get default 2>/dev/null | awk '/interface:/{print $2}' | head -1)
    SERVICE=$(networksetup -listnetworkserviceorder 2>/dev/null | awk -F'[()]' '/Hardware Port:.*'"$INTERFACE"'/{print prev} {prev=$2}' | head -1)
    [ -n "$SERVICE" ] && networksetup -setwebproxystate "$SERVICE" off 2>/dev/null

    echo -e "${GREEN}  ✓ Purple Guard uninstalled${NC}\n"
    ;;

status)
    echo -e "\n${PURPLE}  ARES Purple Guard Status${NC}"
    echo -e "${PURPLE}  ========================${NC}\n"

    # Daemon
    if launchctl list | grep -q "com.ares.purpleguard"; then
        echo -e "  Daemon:    ${GREEN}RUNNING${NC}"
    else
        echo -e "  Daemon:    ${RED}STOPPED${NC}"
    fi

    # Dashboard
    if curl -s http://localhost:$PROXY_PORT/api/stats > /dev/null 2>&1; then
        echo -e "  Dashboard: ${GREEN}UP${NC} — http://localhost:$PROXY_PORT"
        curl -s http://localhost:$PROXY_PORT/api/stats | python3 -c "
import sys, json, time
d = json.load(sys.stdin)
up = int(time.time() - d['started'])
print(f'  Uptime:    {up//3600:02d}:{(up%3600)//60:02d}:{up%60:02d}')
print(f'  Threats:   {d[\"threats_detected\"]}')
print(f'  Blocked:   {d[\"blocked\"]}')
print(f'  PQC:       {d[\"pqc_fingerprint\"]}')
" 2>/dev/null
    else
        echo -e "  Dashboard: ${RED}DOWN${NC}"
    fi

    # pf
    if pfctl -s all 2>/dev/null | grep -q "ares"; then
        echo -e "  pf anchor: ${GREEN}ACTIVE${NC}"
        BLOCKED=$(pfctl -t ares_blocked -T show 2>/dev/null | wc -l | tr -d ' ')
        echo -e "  Blocked IPs: $BLOCKED"
    else
        echo -e "  pf anchor: ${YELLOW}not loaded${NC}"
    fi
    echo ""
    ;;

block)
    # Block an IP immediately: sudo bash firewall_setup.sh block 1.2.3.4
    IP="$2"
    if [ -z "$IP" ]; then echo "Usage: sudo bash $0 block <ip>"; exit 1; fi
    pfctl -t ares_blocked -T add "$IP"
    echo -e "${RED}  Blocked: $IP${NC}"
    ;;

unblock)
    IP="$2"
    if [ -z "$IP" ]; then echo "Usage: sudo bash $0 unblock <ip>"; exit 1; fi
    pfctl -t ares_blocked -T delete "$IP"
    echo -e "${GREEN}  Unblocked: $IP${NC}"
    ;;

*)
    echo "Usage: sudo bash $0 [install|uninstall|status|block <ip>|unblock <ip>]"
    ;;
esac
