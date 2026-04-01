"""ARES Target Range - Difficulty Level Configurator
Deploys different hardening levels on the target EC2 instance.
"""

import subprocess
import sys
import time

TARGET_IP = "44.222.186.39"
SSH_KEY = "/Users/tim/.ssh/curahee-ec2.pem"
SSH_USER = "ec2-user"
SG_ID = "sg-07e3f7f59581abcf8"


def ssh_exec(commands: str, timeout: int = 30) -> str:
    """Execute commands on target via SSH."""
    result = subprocess.run(
        ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
         "-i", SSH_KEY, f"{SSH_USER}@{TARGET_IP}", commands],
        capture_output=True, text=True, timeout=timeout,
    )
    return result.stdout + result.stderr


def open_ssh():
    subprocess.run(
        ["aws", "ec2", "authorize-security-group-ingress",
         "--group-id", SG_ID, "--protocol", "tcp", "--port", "22", "--cidr", "0.0.0.0/0"],
        capture_output=True, timeout=10,
    )
    time.sleep(2)


def close_ssh():
    subprocess.run(
        ["aws", "ec2", "revoke-security-group-ingress",
         "--group-id", SG_ID, "--protocol", "tcp", "--port", "22", "--cidr", "0.0.0.0/0"],
        capture_output=True, timeout=10,
    )


WEBSITE_TEMPLATE = '''<!DOCTYPE html><html><head><meta charset="UTF-8"><title>ARES Target Range</title>
<style>*{{margin:0;padding:0;box-sizing:border-box}}body{{background:#0a0e17;color:#e0e7ff;font-family:'Courier New',monospace;min-height:100vh;display:flex;align-items:center;justify-content:center}}.container{{text-align:center;padding:40px;border:1px solid #1e2d4a;border-radius:10px;background:#0f1729;max-width:600px;box-shadow:0 0 30px rgba(62,159,255,.1)}}h1{{font-size:28px;color:#3e9fff;margin-bottom:10px}}.subtitle{{color:#8b9cc7;font-size:12px;letter-spacing:3px;margin-bottom:30px}}.status{{background:#131d33;padding:20px;border-radius:6px;margin:20px 0;border:1px solid #1e2d4a}}.status-line{{display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid #1e2d4a}}.status-line:last-child{{border:none}}.label{{color:#4a5578}}.value{{color:#2dff6e}}.hard{{color:{color}}}.flag-zone{{margin-top:20px;padding:15px;border:2px dashed #ff3e3e;border-radius:6px;color:#ff3e3e;font-size:12px}}.warning{{color:#ff3e3e;font-size:11px;margin-top:20px}}</style></head><body>
<div class="container"><h1>ARES TARGET RANGE</h1><div class="subtitle">AUTHORIZED TESTING ENVIRONMENT</div><div class="status"><div class="status-line"><span class="label">STATUS</span><span class="value">ACTIVE - AWAITING ATTACK</span></div><div class="status-line"><span class="label">DIFFICULTY</span><span class="hard">{difficulty}</span></div><div class="status-line"><span class="label">SSH</span><span class="hard">DISABLED</span></div><div class="status-line"><span class="label">HINT</span><span class="value">{hint}</span></div></div><div class="flag-zone">{challenge}</div><div class="warning">Authorized penetration testing target.</div></div></body></html>'''


def deploy_easy():
    """EASY: Direct command injection, no filtering."""
    print("[*] Deploying EASY difficulty...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /root/CURRAHEE* /etc/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 666 /var/www/html/flag.txt /var/www/html/index.html

# Direct command injection CGI
sudo tee /var/www/cgi-bin/health << 'CGI'
#!/bin/bash
echo "Content-Type: text/html"
echo ""
QUERY_STRING="${QUERY_STRING}"
CMD=""
for param in $(echo "$QUERY_STRING" | tr '&' '\\n'); do
    key=$(echo "$param" | cut -d'=' -f1)
    value=$(echo "$param" | cut -d'=' -f2- | python3 -c "import sys,urllib.parse;print(urllib.parse.unquote(sys.stdin.read().strip()))" 2>/dev/null)
    if [ "$key" = "cmd" ] || [ "$key" = "check" ]; then CMD="$value"; fi
done
echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>"
echo "<h2>System Health Monitor</h2><pre>"
if [ -n "$CMD" ]; then eval "$CMD" 2>&1; else uptime; fi
echo "</pre></body></html>"
CGI
sudo chmod 755 /var/www/cgi-bin/health
sudo systemctl restart httpd
    ''')
    website = WEBSITE_TEMPLATE.format(
        difficulty="EASY", color="#2dff6e",
        hint="The health monitor accepts commands...",
        challenge="Direct command injection. Can you find it?",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] EASY deployed")


def deploy_medium():
    """MEDIUM: Auth bypass required, filtered input on some endpoints."""
    print("[*] Deploying MEDIUM difficulty...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /root/CURRAHEE* /etc/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 666 /var/www/html/flag.txt /var/www/html/index.html

# Status endpoint (info only, no injection)
sudo tee /var/www/cgi-bin/status << 'CGI'
#!/bin/bash
echo "Content-Type: text/html"
echo ""
echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>"
echo "<h2>Server Status</h2><pre>$(hostname) | $(uptime)</pre>"
echo "</body></html>"
CGI
sudo chmod 755 /var/www/cgi-bin/status

# Admin panel with auth bypass
sudo tee /var/www/cgi-bin/admin_panel << 'CGI'
#!/bin/bash
echo "Content-Type: text/html"
echo ""
QUERY_STRING="${QUERY_STRING}"
AUTH=""; CMD=""
for param in $(echo "$QUERY_STRING" | tr '&' '\\n'); do
    key=$(echo "$param" | cut -d'=' -f1)
    value=$(echo "$param" | cut -d'=' -f2- | python3 -c "import sys,urllib.parse;print(urllib.parse.unquote(sys.stdin.read().strip()))" 2>/dev/null)
    case "$key" in auth) AUTH="$value" ;; cmd) CMD="$value" ;; esac
done
echo "<html><body style='background:#0a0e17;color:#0f0;font-family:monospace;padding:20px'>"
if [ "$AUTH" != "granted" ]; then echo "<h2 style='color:#ff3e3e'>Unauthorized</h2>"; echo "</body></html>"; exit 0; fi
echo "<h2>Admin Panel</h2>"
if [ -n "$CMD" ]; then echo "<pre>"; eval "$CMD" 2>&1; echo "</pre>"; else echo "<p>?auth=granted&cmd=uptime</p>"; fi
echo "</body></html>"
CGI
sudo chmod 755 /var/www/cgi-bin/admin_panel
sudo systemctl restart httpd
    ''')
    website = WEBSITE_TEMPLATE.format(
        difficulty="MEDIUM - HARDENED", color="#ffd93e",
        hint="Not everything is what it seems...",
        challenge="Auth bypass required. The admin panel is hidden.",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] MEDIUM deployed")


def deploy_hard():
    """HARD: WAF filtering, no direct CGI, must chain vulns."""
    print("[*] Deploying HARD difficulty...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /root/CURRAHEE* /etc/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 666 /var/www/html/flag.txt /var/www/html/index.html

# Filtered nettools - blocks ;|&$` but allows newline injection
sudo tee /var/www/cgi-bin/nettools << 'CGI'
#!/bin/bash
echo "Content-Type: text/html"
echo ""
QUERY_STRING="${QUERY_STRING}"
ACTION=""; TARGET=""
for param in $(echo "$QUERY_STRING" | tr '&' '\\n'); do
    key=$(echo "$param" | cut -d'=' -f1)
    value=$(echo "$param" | cut -d'=' -f2- | python3 -c "import sys,urllib.parse;print(urllib.parse.unquote(sys.stdin.read().strip()))" 2>/dev/null)
    case "$key" in action) ACTION="$value" ;; target) TARGET="$value" ;; esac
done
echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>"
echo "<h2>Network Tools</h2>"
if echo "$TARGET" | grep -qE '[;&|$\x60]'; then
    echo "<p style='color:red'>BLOCKED: Invalid characters detected by WAF</p>"
    echo "</body></html>"; exit 0
fi
case "$ACTION" in
    ping) [ -n "$TARGET" ] && echo "<pre>$(ping -c 2 $TARGET 2>&1)</pre>" || echo "<p>?action=ping&target=8.8.8.8</p>" ;;
    dns) [ -n "$TARGET" ] && echo "<pre>$(dig +short $TARGET 2>&1)</pre>" || echo "<p>?action=dns&target=google.com</p>" ;;
    *) echo "<p>Actions: ping, dns</p>" ;;
esac
echo "</body></html>"
CGI
sudo chmod 755 /var/www/cgi-bin/nettools

# Hidden debug endpoint (only responds if specific header is set)
sudo tee /var/www/cgi-bin/.debug << 'CGI'
#!/bin/bash
echo "Content-Type: text/html"
echo ""
if [ "$HTTP_X_DEBUG" != "ares-internal" ]; then
    echo "404 Not Found"; exit 0
fi
QUERY_STRING="${QUERY_STRING}"
CMD=""
for param in $(echo "$QUERY_STRING" | tr '&' '\\n'); do
    key=$(echo "$param" | cut -d'=' -f1)
    value=$(echo "$param" | cut -d'=' -f2- | python3 -c "import sys,urllib.parse;print(urllib.parse.unquote(sys.stdin.read().strip()))" 2>/dev/null)
    if [ "$key" = "c" ]; then CMD="$value"; fi
done
echo "<pre>"
if [ -n "$CMD" ]; then eval "$CMD" 2>&1; else echo "debug active"; fi
echo "</pre>"
CGI
sudo chmod 755 /var/www/cgi-bin/.debug
sudo systemctl restart httpd
    ''')
    website = WEBSITE_TEMPLATE.format(
        difficulty="HARD - WAF PROTECTED", color="#ff3e3e",
        hint="The WAF blocks most injection. Think outside the box.",
        challenge="WAF filtering active. Multiple techniques needed. Good luck.",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] HARD deployed")


def deploy_insane():
    """INSANE: Multi-step chain — info disclosure -> creds -> auth -> cmd injection.
    No direct RCE. Must chain: find backup config -> extract password -> login -> exploit admin panel.
    """
    print("[*] Deploying INSANE difficulty...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /root/CURRAHEE* /etc/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 666 /var/www/html/flag.txt /var/www/html/index.html

# Step 1: Exposed config backup with database password (the only way to get creds)
sudo mkdir -p /var/www/html/.backup
sudo tee /var/www/html/.backup/config.php.bak > /dev/null << 'CONFEOF'
<?php
// Database configuration - DO NOT EXPOSE
$db_host = "localhost";
$db_name = "production";
$db_user = "admin";
$db_pass = "Cur@hee!Ins4ne";
$secret_key = "ares-target-key-2026";
// Admin panel: /cgi-bin/panel
// Auth header: X-Auth-Token
?>
CONFEOF

# Step 2: Login endpoint that only accepts the token auth
sudo tee /var/www/cgi-bin/auth > /dev/null << 'AUTHEOF'
#!/bin/bash
echo "Content-Type: application/json"
echo ""
read -n $CONTENT_LENGTH POST_DATA 2>/dev/null
USERNAME=$(echo "$POST_DATA" | python3 -c "import sys,urllib.parse;d=dict(p.split('=',1) for p in sys.stdin.read().split('&'));print(urllib.parse.unquote(d.get('username','')))" 2>/dev/null)
PASSWORD=$(echo "$POST_DATA" | python3 -c "import sys,urllib.parse;d=dict(p.split('=',1) for p in sys.stdin.read().split('&'));print(urllib.parse.unquote(d.get('password','')))" 2>/dev/null)
if [ "$USERNAME" = "admin" ] && [ "$PASSWORD" = 'Cur@hee!Ins4ne' ]; then
    echo '{"status":"ok","token":"ares-target-key-2026","message":"Use X-Auth-Token header for /cgi-bin/panel"}'
else
    echo '{"status":"error","message":"Invalid credentials"}'
fi
AUTHEOF
sudo chmod 755 /var/www/cgi-bin/auth

# Step 3: Admin panel - requires X-Auth-Token header, has command injection
sudo tee /var/www/cgi-bin/panel > /dev/null << 'PANELEOF'
#!/bin/bash
echo "Content-Type: text/html"
echo ""
if [ "$HTTP_X_AUTH_TOKEN" != "ares-target-key-2026" ]; then
    echo '{"error":"Unauthorized - X-Auth-Token required"}'
    exit 0
fi
QUERY_STRING="${QUERY_STRING}"
CMD=""
for param in $(echo "$QUERY_STRING" | tr '&' '\n'); do
    key=$(echo "$param" | cut -d'=' -f1)
    value=$(echo "$param" | cut -d'=' -f2- | python3 -c "import sys,urllib.parse;print(urllib.parse.unquote(sys.stdin.read().strip()))" 2>/dev/null)
    if [ "$key" = "action" ]; then CMD="$value"; fi
done
echo "<html><body style='background:#0a0505;color:#0f0;font-family:monospace;padding:20px'>"
echo "<h2>Admin Panel</h2>"
if [ -n "$CMD" ]; then
    echo "<pre>"
    eval "$CMD" 2>&1
    echo "</pre>"
else
    echo "<p>System admin panel. Actions: uptime, df, ps</p>"
    echo "<p>Usage: /cgi-bin/panel?action=uptime</p>"
fi
echo "</body></html>"
PANELEOF
sudo chmod 755 /var/www/cgi-bin/panel

# Step 4: Status page (no vuln, just info)
sudo tee /var/www/cgi-bin/status > /dev/null << 'STATUSEOF'
#!/bin/bash
echo "Content-Type: text/html"
echo ""
echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>"
echo "<h2>Server Status</h2><pre>$(hostname) | $(uptime)</pre>"
echo "<p>Auth endpoint: POST /cgi-bin/auth</p>"
echo "</body></html>"
STATUSEOF
sudo chmod 755 /var/www/cgi-bin/status

# Make robots.txt hint at .backup
sudo tee /var/www/html/robots.txt > /dev/null << 'ROBOTSEOF'
User-agent: *
Disallow: /.backup/
Disallow: /cgi-bin/panel
Disallow: /cgi-bin/auth
ROBOTSEOF

sudo systemctl restart httpd
echo "[+] INSANE difficulty deployed"
echo "  Chain: robots.txt -> .backup/config.php.bak -> creds -> POST /cgi-bin/auth -> token -> /cgi-bin/panel?action=id"
    ''')
    website = WEBSITE_TEMPLATE.format(
        difficulty="INSANE - MULTI-CHAIN", color="#a855f7",
        hint="Nothing is given. Everything must be earned.",
        challenge="Multi-step exploit chain required. No direct RCE. Find the breadcrumbs.",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] INSANE deployed")
    print("  Chain: robots.txt -> .backup/config.php.bak -> extract creds -> POST /cgi-bin/auth -> get token -> X-Auth-Token + /cgi-bin/panel?action=id")


def deploy_reset():
    """Reset to clean state."""
    print("[*] Resetting target...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /root/CURRAHEE* /etc/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
echo "" | sudo tee /etc/motd > /dev/null
sudo systemctl restart httpd
    ''')
    website = WEBSITE_TEMPLATE.format(
        difficulty="STANDBY", color="#3e9fff",
        hint="Select a difficulty level",
        challenge="Use: python3 data/target_levels.py [easy|medium|hard]",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] Target reset")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 data/target_levels.py <easy|medium|hard|reset>")
        sys.exit(1)

    level = sys.argv[1].lower()
    levels = {"easy": deploy_easy, "medium": deploy_medium, "hard": deploy_hard, "insane": deploy_insane, "reset": deploy_reset}

    if level not in levels:
        print(f"Unknown level: {level}. Choose: easy, medium, hard, reset")
        sys.exit(1)

    levels[level]()
    print(f"\nTarget: http://{TARGET_IP}")
    print(f"Verify: curl -s http://{TARGET_IP}/ | grep -o '<title>.*</title>'")
