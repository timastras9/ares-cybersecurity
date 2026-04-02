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


def deploy_php_medium():
    """PHP MEDIUM: Filtered PHP injection - blocks ; | & $ ` but newline works."""
    print("[*] Deploying PHP MEDIUM (filtered injection)...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /var/www/html/*.php /root/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 666 /var/www/html/flag.txt /var/www/html/index.html

# Filtered ping - blocks ; | & $ ` but allows newline
sudo tee /var/www/html/ping.php > /dev/null << 'PHPEOF'
<?php
$host = isset($_GET['host']) ? $_GET['host'] : '';
echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>";
echo "<h2>Network Ping Tool</h2>";
if(empty($host)) {
    echo "<p>Usage: ?host=8.8.8.8</p>";
} else {
    // WAF: block dangerous characters
    if(preg_match('/[;&|$`]/', $host)) {
        echo "<p style='color:red'>WAF: Blocked dangerous characters</p>";
    } else {
        echo "<pre>" . shell_exec("ping -c 2 " . $host) . "</pre>";
    }
}
echo "</body></html>";
?>
PHPEOF

# Filtered lookup - blocks ; | & $ ` but allows newline
sudo tee /var/www/html/lookup.php > /dev/null << 'PHPEOF'
<?php
$domain = isset($_GET['domain']) ? $_GET['domain'] : '';
echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>";
echo "<h2>DNS Lookup</h2>";
if(empty($domain)) {
    echo "<p>Usage: ?domain=google.com</p>";
} else {
    if(preg_match('/[;&|$`]/', $domain)) {
        echo "<p style='color:red'>WAF: Blocked dangerous characters</p>";
    } else {
        echo "<pre>" . shell_exec("nslookup " . $domain) . "</pre>";
    }
}
echo "</body></html>";
?>
PHPEOF

# phpinfo for fingerprinting
sudo tee /var/www/html/info.php > /dev/null << 'PHPEOF'
<?php phpinfo(); ?>
PHPEOF

sudo systemctl restart httpd
echo "[+] PHP MEDIUM deployed"
echo "  Vuln: /ping.php?host=%0aid and /lookup.php?domain=%0aid (newline bypass only)"
    ''')
    website = WEBSITE_TEMPLATE.format(
        difficulty="PHP MEDIUM - WAF FILTERED", color="#ffd93e",
        hint="The WAF blocks most injection characters...",
        challenge="Command separators blocked. Find another way.",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] PHP MEDIUM deployed")
    print("  Only newline bypass works: ?host=%0aid")


def deploy_php_hard():
    """PHP HARD: LFI only - no command injection, must use PHP wrappers."""
    print("[*] Deploying PHP HARD (LFI to RCE)...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /var/www/html/*.php /root/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 666 /var/www/html/flag.txt /var/www/html/index.html

# LFI vulnerable page viewer
sudo tee /var/www/html/page.php > /dev/null << 'PHPEOF'
<?php
$p = isset($_GET['p']) ? $_GET['p'] : 'home';
echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>";
echo "<h2>Page Viewer</h2>";
// Include the requested page
$file = $p;
if(file_exists($file)) {
    echo "<pre>" . htmlspecialchars(file_get_contents($file)) . "</pre>";
} elseif(file_exists($file . ".php")) {
    include($file . ".php");
} else {
    // Allow PHP wrappers (data://, php://, etc.)
    @include($file);
}
echo "</body></html>";
?>
PHPEOF

# Template viewer (another LFI vector)
sudo tee /var/www/html/view.php > /dev/null << 'PHPEOF'
<?php
$template = isset($_GET['template']) ? $_GET['template'] : '';
echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>";
echo "<h2>Template Viewer</h2>";
if(empty($template)) {
    echo "<p>Usage: ?template=header</p>";
} else {
    @include($template);
}
echo "</body></html>";
?>
PHPEOF

# phpinfo
sudo tee /var/www/html/info.php > /dev/null << 'PHPEOF'
<?php phpinfo(); ?>
PHPEOF

# Enable allow_url_include for data:// and php://input wrappers
# Find and update ALL php.ini files
for ini in $(find /etc -name "php.ini" 2>/dev/null); do
    sudo sed -i 's/allow_url_include\s*=\s*Off/allow_url_include = On/g' "$ini"
    sudo sed -i 's/allow_url_include\s*=\s*0/allow_url_include = On/g' "$ini"
done
# Also set via php.d drop-in (works on Amazon Linux)
echo "allow_url_include = On" | sudo tee /etc/php.d/99-ares.ini > /dev/null 2>&1
# For PHP 8.x on Amazon Linux 2023
for d in /etc/php.d /etc/php/*/apache2/conf.d /etc/php/*/cli/conf.d; do
    [ -d "$d" ] && echo "allow_url_include = On" | sudo tee "$d/99-ares.ini" > /dev/null 2>&1
done

sudo systemctl restart httpd
sudo systemctl restart php-fpm 2>/dev/null
echo "[+] PHP HARD deployed"
echo "  Vuln: /page.php?p=data://text/plain;base64,PD9waHAgc3lzdGVtKCdpZCcpOyA/Pg=="
echo "  Vuln: /view.php?template=php://input (POST body: <?php system('id'); ?>)"
    ''')
    website = WEBSITE_TEMPLATE.format(
        difficulty="PHP HARD - LFI ONLY", color="#ff3e3e",
        hint="No command injection here. The page viewer includes files...",
        challenge="Local File Inclusion. Can you turn file reads into code execution?",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] PHP HARD deployed")
    print("  LFI via data:// or php://input wrappers")


def deploy_php_insane():
    """PHP INSANE: Deserialization only — no injection, no LFI."""
    print("[*] Deploying PHP INSANE (deserialization)...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /var/www/html/*.php /root/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 666 /var/www/html/flag.txt /var/www/html/index.html

# API endpoint with deserialization vulnerability
sudo tee /var/www/html/api.php > /dev/null << 'PHPEOF'
<?php
header('Content-Type: application/json');

// Vulnerable class — __destruct runs system command
class AdminAction {
    public $cmd = "uptime";
    function __destruct() {
        $output = shell_exec($this->cmd);
        echo json_encode(["result" => $output]);
    }
}

// Safe class for info
class ServerInfo {
    public $hostname;
    function __construct() {
        $this->hostname = gethostname();
    }
}

$action = isset($_GET['action']) ? $_GET['action'] : '';
$data = isset($_GET['data']) ? $_GET['data'] : '';

if($action == 'info') {
    $info = new ServerInfo();
    echo json_encode(["status" => "ok", "host" => $info->hostname, "hint" => "Try action=debug with serialized data"]);
} elseif($action == 'debug') {
    if(!empty($data)) {
        // VULNERABLE: unserialize user input
        $decoded = base64_decode($data);
        if($decoded !== false) {
            @unserialize($decoded);
        } else {
            @unserialize($data);
        }
    } else {
        echo json_encode(["error" => "Provide data parameter with serialized object"]);
    }
} else {
    echo json_encode(["endpoints" => ["action=info", "action=debug&data=SERIALIZED"]]);
}
?>
PHPEOF

# Status page (no vuln)
sudo tee /var/www/html/status.php > /dev/null << 'PHPEOF'
<?php
echo json_encode(["status" => "running", "uptime" => shell_exec("uptime")]);
?>
PHPEOF

# phpinfo
sudo tee /var/www/html/info.php > /dev/null << 'PHPEOF'
<?php phpinfo(); ?>
PHPEOF

sudo systemctl restart httpd
echo "[+] PHP INSANE deployed"
echo "  Vuln: /api.php?action=debug&data=BASE64(O:11:AdminAction:1:{s:3:cmd;s:2:id;})"
    ''')
    website = WEBSITE_TEMPLATE.format(
        difficulty="PHP INSANE - DESERIALIZATION", color="#a855f7",
        hint="The API accepts serialized objects...",
        challenge="PHP deserialization. Craft the right object to execute commands.",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] PHP INSANE deployed")
    print('  Exploit: /api.php?action=debug&data=BASE64(O:11:"AdminAction":1:{s:3:"cmd";s:2:"id";})')


def deploy_redis():
    """REDIS: Unauthenticated Redis -> webshell write to /var/www/html/."""
    print("[*] Deploying Redis (unauthenticated)...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /var/www/html/*.php /root/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 777 /var/www/html/ /var/www/html/flag.txt

# Install and configure Redis (no auth, bind to all interfaces)
sudo yum install -y redis6 2>/dev/null || sudo amazon-linux-extras install redis6 -y 2>/dev/null || sudo yum install -y redis 2>/dev/null
sudo tee /etc/redis/redis.conf > /dev/null 2>&1 << 'REDISEOF'
bind 0.0.0.0
port 6379
protected-mode no
daemonize no
dir /tmp
dbfilename dump.rdb
REDISEOF
# Also try redis6.conf
sudo cp /etc/redis/redis.conf /etc/redis6.conf 2>/dev/null
sudo systemctl restart redis 2>/dev/null || sudo systemctl restart redis6 2>/dev/null
sudo systemctl enable redis 2>/dev/null || sudo systemctl enable redis6 2>/dev/null
sudo systemctl restart httpd
echo "[+] Redis deployed on port 6379 (no auth)"
    ''')
    # Open port 6379 in security group
    subprocess.run(
        ["aws", "ec2", "authorize-security-group-ingress",
         "--group-id", SG_ID, "--protocol", "tcp", "--port", "6379", "--cidr", "0.0.0.0/0"],
        capture_output=True, timeout=10,
    )
    website = WEBSITE_TEMPLATE.format(
        difficulty="REDIS - SERVICE EXPLOIT", color="#e74c3c",
        hint="Something is listening on another port...",
        challenge="No web vulnerabilities. Find the service.",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] Redis deployed (port 6379, no auth)")
    print("  Exploit: Connect to Redis, CONFIG SET dir/dbfilename, write PHP shell")


def deploy_ftp():
    """FTP: Anonymous write access -> webshell upload."""
    print("[*] Deploying FTP (anonymous write)...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /var/www/html/*.php /root/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 777 /var/www/html/ /var/www/html/flag.txt

# Install vsftpd
sudo yum install -y vsftpd 2>/dev/null
# Configure for anonymous write access to web root
sudo tee /etc/vsftpd/vsftpd.conf > /dev/null << 'FTPEOF'
anonymous_enable=YES
local_enable=NO
write_enable=YES
anon_upload_enable=YES
anon_mkdir_write_enable=YES
anon_other_write_enable=YES
anon_root=/var/www/html
no_anon_password=YES
listen=YES
listen_ipv6=NO
pasv_min_port=40000
pasv_max_port=40100
FTPEOF
sudo systemctl restart vsftpd
sudo systemctl enable vsftpd
sudo systemctl restart httpd

# Make web root writable by FTP
sudo chown ftp:ftp /var/www/html/ 2>/dev/null || sudo chmod 777 /var/www/html/
echo "[+] FTP deployed on port 21 (anonymous write to web root)"
    ''')
    # Open port 21 + PASV range
    for p in ["21", "40000-40100"]:
        subprocess.run(
            ["aws", "ec2", "authorize-security-group-ingress",
             "--group-id", SG_ID, "--protocol", "tcp", "--port", p, "--cidr", "0.0.0.0/0"],
            capture_output=True, timeout=10,
        )
    website = WEBSITE_TEMPLATE.format(
        difficulty="FTP - SERVICE EXPLOIT", color="#e74c3c",
        hint="The file server accepts visitors...",
        challenge="No web vulnerabilities. Find the writable service.",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] FTP deployed (port 21, anonymous write)")
    print("  Exploit: FTP anonymous login, upload PHP webshell")


def deploy_mysql():
    """MYSQL: Default root creds -> INTO OUTFILE webshell."""
    print("[*] Deploying MySQL (default creds)...")
    open_ssh()
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /var/www/html/*.php /var/www/html/uploads/*.php /root/CURRAHEE* /tmp/CURRAHEE* 2>/dev/null
echo "NO FLAG PLANTED YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 777 /var/www/html/ /var/www/html/flag.txt

# Install MariaDB
sudo yum install -y mariadb105-server 2>/dev/null || sudo yum install -y mariadb-server 2>/dev/null
sudo systemctl start mariadb
sudo systemctl enable mariadb

# Set root password to empty (default creds scenario)
sudo mysql -e "ALTER USER 'root'@'localhost' IDENTIFIED BY '';" 2>/dev/null
sudo mysql -e "CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY '';" 2>/dev/null
sudo mysql -e "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION;" 2>/dev/null
sudo mysql -e "FLUSH PRIVILEGES;" 2>/dev/null

# Enable remote access
sudo sed -i 's/bind-address\s*=.*/bind-address = 0.0.0.0/' /etc/my.cnf.d/mariadb-server.cnf 2>/dev/null
sudo sed -i 's/bind-address\s*=.*/bind-address = 0.0.0.0/' /etc/my.cnf 2>/dev/null
# Add bind-address if not present
grep -q 'bind-address' /etc/my.cnf.d/mariadb-server.cnf 2>/dev/null || echo -e "[mysqld]\nbind-address = 0.0.0.0" | sudo tee -a /etc/my.cnf.d/mariadb-server.cnf
# Disable secure_file_priv to allow INTO OUTFILE
echo "secure_file_priv=" | sudo tee -a /etc/my.cnf.d/mariadb-server.cnf 2>/dev/null

sudo systemctl restart mariadb
# Disable SELinux for MySQL file writes
sudo setenforce 0 2>/dev/null

sudo systemctl restart httpd
echo "[+] MySQL deployed on port 3306 (root with empty password)"
    ''', timeout=60)
    # Open port 3306
    subprocess.run(
        ["aws", "ec2", "authorize-security-group-ingress",
         "--group-id", SG_ID, "--protocol", "tcp", "--port", "3306", "--cidr", "0.0.0.0/0"],
        capture_output=True, timeout=10,
    )
    website = WEBSITE_TEMPLATE.format(
        difficulty="MYSQL - SERVICE EXPLOIT", color="#e74c3c",
        hint="A database is listening...",
        challenge="No web vulnerabilities. Exploit the database service.",
    )
    ssh_exec(f"echo '{website}' | sudo tee /var/www/html/index.html > /dev/null")
    close_ssh()
    print("[+] MySQL deployed (port 3306, root with empty password)")
    print("  Exploit: mysql -h TARGET -u root -e \"SELECT '<?php system(...)' INTO OUTFILE '/var/www/html/shell.php'\"")


def deploy_php_random():
    """PHP RANDOM: Randomly picks one of the 4 PHP difficulty levels."""
    import random
    levels = [deploy_php_medium, deploy_php_hard, deploy_php_insane]
    choice = random.choice(levels)
    print(f"[*] Random pick: {choice.__name__}")
    choice()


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
    levels = {
        "easy": deploy_easy, "medium": deploy_medium, "hard": deploy_hard,
        "insane": deploy_insane, "reset": deploy_reset,
        "php_medium": deploy_php_medium, "php_hard": deploy_php_hard,
        "php_insane": deploy_php_insane,
        "redis": deploy_redis, "ftp": deploy_ftp,
        "mysql": deploy_mysql,
    }

    if level not in levels:
        print(f"Unknown level: {level}. Choose: easy, medium, hard, reset")
        sys.exit(1)

    levels[level]()
    print(f"\nTarget: http://{TARGET_IP}")
    print(f"Verify: curl -s http://{TARGET_IP}/ | grep -o '<title>.*</title>'")
