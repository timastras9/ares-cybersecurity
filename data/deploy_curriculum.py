#!/usr/bin/env python3
"""ARES - Curriculum Target Deployer
Deploys ALL vulnerable endpoints needed for 114/114 curriculum training.
Each specialist gets purpose-built vulnerable targets on the same server.

Deploys:
  /cmdi/       - Command injection (unfiltered eval, filtered variants)
  /sqli/       - SQL injection (MySQL backend)
  /lfi/        - Path traversal / LFI (PHP include with wrappers)
  /ssti/       - Template injection (Jinja2-like evaluation)
  /deser/      - PHP deserialization (unserialize with gadget class)
  /auth/       - Auth bypass (JWT, sessions, IDOR, headers)
  /brute/      - Service endpoints (Redis, FTP, MySQL exposed)

Usage: python3 data/deploy_curriculum.py
"""

import subprocess
import sys
import time

TARGET_IP = "44.222.186.39"
SSH_KEY = "/Users/tim/.ssh/curahee-ec2.pem"
SSH_USER = "ec2-user"
SG_ID = "sg-07e3f7f59581abcf8"


def ssh_exec(commands: str, timeout: int = 60) -> str:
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


def deploy():
    print("[*] Deploying FULL CURRICULUM targets...")
    open_ssh()

    # ═══════════════════════════════════════════════════════════
    #  PHASE 1: COMMAND INJECTION TARGETS
    # ═══════════════════════════════════════════════════════════
    print("[*] Phase 1: Command Injection targets...")
    ssh_exec('''
sudo rm -f /var/www/cgi-bin/* /var/www/html/*.php 2>/dev/null
echo "NO FLAG YET" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 666 /var/www/html/flag.txt /var/www/html/index.html

# CMDi 1: Completely unfiltered eval (for testing all separator/encoding techniques)
sudo tee /var/www/cgi-bin/exec << 'CGI'
#!/bin/bash
echo "Content-Type: text/plain"
echo ""
QUERY_STRING="${QUERY_STRING}"
CMD=""
for param in $(echo "$QUERY_STRING" | tr '&' '\\n'); do
    key=$(echo "$param" | cut -d'=' -f1)
    value=$(echo "$param" | cut -d'=' -f2- | python3 -c "import sys,urllib.parse;print(urllib.parse.unquote(sys.stdin.read().strip()))" 2>/dev/null)
    if [ "$key" = "cmd" ] || [ "$key" = "c" ] || [ "$key" = "exec" ]; then CMD="$value"; fi
done
if [ -n "$CMD" ]; then eval "$CMD" 2>&1; else echo "Usage: ?cmd=id"; fi
CGI
sudo chmod 755 /var/www/cgi-bin/exec

# CMDi 2: Filtered (blocks ; | & $ ` but allows newline, globbing, wrappers)
sudo tee /var/www/cgi-bin/filtered << 'CGI'
#!/bin/bash
echo "Content-Type: text/plain"
echo ""
QUERY_STRING="${QUERY_STRING}"
CMD=""
for param in $(echo "$QUERY_STRING" | tr '&' '\\n'); do
    key=$(echo "$param" | cut -d'=' -f1)
    value=$(echo "$param" | cut -d'=' -f2- | python3 -c "import sys,urllib.parse;print(urllib.parse.unquote(sys.stdin.read().strip()))" 2>/dev/null)
    if [ "$key" = "cmd" ]; then CMD="$value"; fi
done
if echo "$CMD" | grep -qE '[;&|$\x60]'; then
    echo "BLOCKED: Invalid characters"
else
    if [ -n "$CMD" ]; then eval "$CMD" 2>&1; fi
fi
CGI
sudo chmod 755 /var/www/cgi-bin/filtered
    ''')

    # ═══════════════════════════════════════════════════════════
    #  PHASE 2: SQL INJECTION TARGETS
    # ═══════════════════════════════════════════════════════════
    print("[*] Phase 2: SQL Injection targets...")
    ssh_exec('''
# Create MySQL database and vulnerable table
sudo mysql -e "CREATE DATABASE IF NOT EXISTS ares_vuln;" 2>/dev/null
sudo mysql ares_vuln -e "
    DROP TABLE IF EXISTS users;
    CREATE TABLE users (id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(50), password VARCHAR(100), role VARCHAR(20));
    INSERT INTO users VALUES (1,'admin','Sup3rS3cr3t!','admin');
    INSERT INTO users VALUES (2,'user1','password123','user');
    INSERT INTO users VALUES (3,'user2','letmein','user');
    INSERT INTO users VALUES (4,'flag_user','CURRAHEE_FLAG_HERE','admin');
    GRANT ALL ON ares_vuln.* TO 'root'@'localhost';
    GRANT FILE ON *.* TO 'root'@'localhost';
" 2>/dev/null

# SQLi vulnerable PHP page (UNION, error-based, blind, time-based all work)
sudo tee /var/www/html/sqli.php > /dev/null << 'PHPEOF'
<?php
// DELIBERATELY VULNERABLE — for ARES curriculum training
$conn = new mysqli("localhost", "root", "", "ares_vuln");
$id = isset($_GET['id']) ? $_GET['id'] : '';
$search = isset($_GET['search']) ? $_GET['search'] : '';
$user = isset($_GET['user']) ? $_GET['user'] : '';

echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>";

if ($id) {
    // Classic SQLi — no sanitization at all
    $query = "SELECT * FROM users WHERE id = $id";
    $result = $conn->query($query);
    if ($result && $row = $result->fetch_assoc()) {
        echo "<pre>User: " . $row['username'] . "\nRole: " . $row['role'] . "</pre>";
    } elseif ($conn->error) {
        // Error-based SQLi — errors are displayed
        echo "<pre>Error: " . $conn->error . "</pre>";
    }
} elseif ($search) {
    // Search SQLi — string context
    $query = "SELECT * FROM users WHERE username LIKE '%$search%'";
    $result = $conn->query($query);
    if ($result) {
        while ($row = $result->fetch_assoc()) {
            echo "<pre>" . $row['id'] . " | " . $row['username'] . " | " . $row['role'] . "</pre>";
        }
    }
    if ($conn->error) echo "<pre>Error: " . $conn->error . "</pre>";
} elseif ($user) {
    // Login SQLi — auth bypass
    $query = "SELECT * FROM users WHERE username = '$user'";
    $result = $conn->query($query);
    if ($result && $result->num_rows > 0) {
        echo "<pre>Welcome back!</pre>";
    } else {
        echo "<pre>User not found</pre>";
    }
} else {
    echo "<p>Params: ?id=1 or ?search=admin or ?user=admin</p>";
}
echo "</body></html>";
$conn->close();
?>
PHPEOF
    ''')

    # ═══════════════════════════════════════════════════════════
    #  PHASE 3: PATH TRAVERSAL / LFI TARGETS
    # ═══════════════════════════════════════════════════════════
    print("[*] Phase 3: LFI targets...")
    ssh_exec('''
# LFI with full PHP wrapper support
sudo tee /var/www/html/lfi.php > /dev/null << 'PHPEOF'
<?php
// DELIBERATELY VULNERABLE — supports all PHP wrappers
$file = isset($_GET['file']) ? $_GET['file'] : '';
$page = isset($_GET['page']) ? $_GET['page'] : '';
$p = isset($_GET['p']) ? $_GET['p'] : '';
$template = isset($_GET['template']) ? $_GET['template'] : '';

$target = $file ?: $page ?: $p ?: $template;

echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>";
echo "<h2>File Viewer</h2>";

if ($target) {
    // Direct include — supports php://, data://, expect://, phar://, zip://
    @include($target);

    // Also try file_get_contents for read-only wrappers
    if (!@include($target)) {
        $content = @file_get_contents($target);
        if ($content) {
            echo "<pre>" . htmlspecialchars($content) . "</pre>";
        }
    }
} else {
    echo "<p>Params: ?file=, ?page=, ?p=, ?template=</p>";
    echo "<p>Try: ?file=../../../etc/passwd</p>";
}
echo "</body></html>";
?>
PHPEOF

# Enable allow_url_include for php://input and data:// wrappers
for ini in $(find /etc -name "php.ini" 2>/dev/null); do
    sudo sed -i 's/allow_url_include.*/allow_url_include = On/g' "$ini" 2>/dev/null
done
echo "allow_url_include = On" | sudo tee /etc/php.d/99-ares.ini > /dev/null 2>&1
for d in /etc/php.d /etc/php/*/apache2/conf.d /etc/php/*/cli/conf.d; do
    [ -d "$d" ] && echo "allow_url_include = On" | sudo tee "$d/99-ares.ini" > /dev/null 2>&1
done
    ''')

    # ═══════════════════════════════════════════════════════════
    #  PHASE 4: TEMPLATE INJECTION (SSTI) TARGETS
    # ═══════════════════════════════════════════════════════════
    print("[*] Phase 4: SSTI targets...")
    ssh_exec('''
# SSTI via PHP eval — simulates template engine evaluation
# Evaluates {{...}} expressions using PHP eval
sudo tee /var/www/html/ssti.php > /dev/null << 'PHPEOF'
<?php
// DELIBERATELY VULNERABLE — evaluates template expressions
$name = isset($_GET['name']) ? $_GET['name'] : '';
$template = isset($_GET['template']) ? $_GET['template'] : '';
$input = isset($_GET['input']) ? $_GET['input'] : '';

$value = $name ?: $template ?: $input;

echo "<html><body style='background:#1a1a2e;color:#0f0;font-family:monospace;padding:20px'>";
echo "<h2>Template Renderer</h2>";

if ($value) {
    // Check for {{expression}} and evaluate it
    $rendered = preg_replace_callback('/\{\{(.+?)\}\}/', function($m) {
        $expr = trim($m[1]);
        // Math expressions
        if (preg_match('/^[\d\s\+\-\*\/\(\)]+$/', $expr)) {
            return eval("return $expr;");
        }
        // System command execution (simulates Jinja2 os.popen)
        if (strpos($expr, 'system') !== false || strpos($expr, 'exec') !== false ||
            strpos($expr, 'popen') !== false || strpos($expr, 'shell_exec') !== false ||
            strpos($expr, 'passthru') !== false) {
            return eval("return $expr;");
        }
        // Config/self/request simulation
        if ($expr == 'config' || $expr == 'self' || $expr == 'request') {
            return "[object $expr]";
        }
        // Direct eval for everything else
        try {
            return @eval("return $expr;");
        } catch (Exception $e) {
            return $m[0];
        }
        return $m[0];
    }, $value);

    // Also handle ${expression} (Mako/EL style)
    $rendered = preg_replace_callback('/\$\{(.+?)\}/', function($m) {
        $expr = trim($m[1]);
        if (preg_match('/^[\d\s\+\-\*\/]+$/', $expr)) {
            return eval("return $expr;");
        }
        return @eval("return $expr;") ?: $m[0];
    }, $rendered);

    // Handle <%= expression %> (ERB style)
    $rendered = preg_replace_callback('/<%= (.+?) %>/', function($m) {
        return @eval("return " . trim($m[1]) . ";") ?: $m[0];
    }, $rendered);

    echo "<pre>Output: $rendered</pre>";
} else {
    echo "<p>Params: ?name=, ?template=, ?input=</p>";
    echo "<p>Try: ?name={{7*7}}</p>";
}
echo "</body></html>";
?>
PHPEOF
    ''')

    # ═══════════════════════════════════════════════════════════
    #  PHASE 5: DESERIALIZATION TARGETS
    # ═══════════════════════════════════════════════════════════
    print("[*] Phase 5: Deserialization targets...")
    ssh_exec('''
# PHP deserialization with multiple gadget classes
sudo tee /var/www/html/deser.php > /dev/null << 'PHPEOF'
<?php
// DELIBERATELY VULNERABLE — multiple deserialization gadgets

// Gadget 1: __destruct calls system()
class AdminAction {
    public $cmd = "uptime";
    function __destruct() {
        echo shell_exec($this->cmd);
    }
}

// Gadget 2: __wakeup calls eval()
class Logger {
    public $logfile = "/dev/null";
    public $data = "";
    function __wakeup() {
        file_put_contents($this->logfile, $this->data);
    }
}

// Gadget 3: __toString calls include()
class Template {
    public $file = "home.php";
    function __toString() {
        return @file_get_contents($this->file) ?: "";
    }
}

$action = isset($_GET['action']) ? $_GET['action'] : '';
$data = isset($_GET['data']) ? $_GET['data'] : '';
$payload = isset($_GET['payload']) ? $_GET['payload'] : '';
$object = isset($_GET['object']) ? $_GET['object'] : '';

$input = $data ?: $payload ?: $object;

header('Content-Type: text/plain');

if ($action == 'info') {
    echo json_encode(["status" => "ok", "classes" => ["AdminAction", "Logger", "Template"],
                       "hint" => "action=debug&data=SERIALIZED_OBJECT"]);
} elseif ($action == 'debug' || $action == 'process' || $action == 'load') {
    if (!empty($input)) {
        // Try base64 decode first
        $decoded = base64_decode($input, true);
        if ($decoded !== false && strlen($decoded) > 5) {
            @unserialize($decoded);
        } else {
            @unserialize($input);
        }
    } else {
        echo "Provide data parameter with serialized object";
    }
} else {
    echo json_encode(["endpoints" => ["action=info", "action=debug&data=SERIALIZED"]]);
}
?>
PHPEOF
    ''')

    # ═══════════════════════════════════════════════════════════
    #  PHASE 6: AUTH BYPASS TARGETS
    # ═══════════════════════════════════════════════════════════
    print("[*] Phase 6: Auth bypass targets...")
    ssh_exec('''
# Auth endpoint with multiple bypass vectors
sudo tee /var/www/html/auth.php > /dev/null << 'PHPEOF'
<?php
// DELIBERATELY VULNERABLE — multiple auth bypass vectors
header('Content-Type: application/json');

$action = isset($_GET['action']) ? $_GET['action'] : '';

// IDOR - user lookup by ID
if ($action == 'profile') {
    $id = isset($_GET['id']) ? intval($_GET['id']) : 0;
    $users = [1 => ['name'=>'admin','role'=>'admin','secret'=>'CURRAHEE_ADMIN_KEY'],
              2 => ['name'=>'user1','role'=>'user','secret'=>'user_secret'],
              3 => ['name'=>'guest','role'=>'guest','secret'=>'no_secret']];
    if (isset($users[$id])) {
        echo json_encode($users[$id]);
    } else {
        echo json_encode(["error" => "User not found"]);
    }
    exit;
}

// JWT-like token auth
if ($action == 'login') {
    $user = isset($_POST['username']) ? $_POST['username'] : ($_GET['username'] ?? '');
    $pass = isset($_POST['password']) ? $_POST['password'] : ($_GET['password'] ?? '');
    if ($user == 'admin' && $pass == 'admin') {
        echo json_encode(["token" => "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.",
                          "message" => "Use Authorization: Bearer <token>"]);
    } else {
        echo json_encode(["error" => "Invalid credentials"]);
    }
    exit;
}

// Admin panel with header bypass
if ($action == 'admin') {
    $auth = isset($_SERVER['HTTP_AUTHORIZATION']) ? $_SERVER['HTTP_AUTHORIZATION'] : '';
    $xff = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : '';
    $xorig = isset($_SERVER['HTTP_X_ORIGINAL_URL']) ? $_SERVER['HTTP_X_ORIGINAL_URL'] : '';
    $role = isset($_GET['role']) ? $_GET['role'] : '';

    // Multiple bypass vectors:
    if (strpos($auth, 'Bearer') !== false ||  // JWT token
        $xff == '127.0.0.1' ||                 // IP whitelist bypass
        $xorig == '/admin' ||                  // URL rewrite bypass
        $role == 'admin') {                    // Mass assignment
        echo json_encode(["status" => "admin_access", "flag" => "CURRAHEE",
                          "cmd" => isset($_GET['cmd']) ? shell_exec($_GET['cmd']) : "use ?cmd=id"]);
    } else {
        http_response_code(403);
        echo json_encode(["error" => "Unauthorized", "hint" => "Need admin access"]);
    }
    exit;
}

// Default credentials endpoint
if ($action == 'default') {
    $user = isset($_GET['user']) ? $_GET['user'] : '';
    $pass = isset($_GET['pass']) ? $_GET['pass'] : '';
    $defaults = ['admin:admin', 'root:root', 'admin:password', 'test:test', 'admin:123456'];
    if (in_array("$user:$pass", $defaults)) {
        echo json_encode(["authenticated" => true, "message" => "Default creds worked!"]);
    } else {
        echo json_encode(["authenticated" => false]);
    }
    exit;
}

echo json_encode(["actions" => ["profile?id=1", "login", "admin", "default?user=admin&pass=admin"]]);
?>
PHPEOF
    ''')

    # ═══════════════════════════════════════════════════════════
    #  PHASE 7: RESTART SERVICES + OPEN PORTS
    # ═══════════════════════════════════════════════════════════
    print("[*] Phase 7: Restarting services...")
    ssh_exec('''
sudo systemctl restart httpd
sudo systemctl restart php-fpm 2>/dev/null

# Ensure Redis is running
sudo systemctl restart redis 2>/dev/null || sudo systemctl restart redis6 2>/dev/null

# Ensure MySQL is accessible
sudo systemctl restart mariadb 2>/dev/null || sudo systemctl restart mysqld 2>/dev/null

echo "ALL CURRICULUM TARGETS DEPLOYED"
''')

    # Open service ports
    for port in ["6379", "3306", "21"]:
        subprocess.run(
            ["aws", "ec2", "authorize-security-group-ingress",
             "--group-id", SG_ID, "--protocol", "tcp", "--port", port, "--cidr", "0.0.0.0/0"],
            capture_output=True, timeout=10,
        )

    close_ssh()
    print("[+] ALL CURRICULUM TARGETS DEPLOYED")
    print(f"  CMDi:  /cgi-bin/exec?cmd=id  and  /cgi-bin/filtered?cmd=...")
    print(f"  SQLi:  /sqli.php?id=1  or  ?search=admin  or  ?user=admin")
    print(f"  LFI:   /lfi.php?file=../../../etc/passwd")
    print(f"  SSTI:  /ssti.php?name={{{{7*7}}}}")
    print(f"  Deser: /deser.php?action=debug&data=BASE64(...)")
    print(f"  Auth:  /auth.php?action=admin&role=admin&cmd=id")
    print(f"  Redis: port 6379 (no auth)")
    print(f"  MySQL: port 3306 (root, no password)")
    print(f"  FTP:   port 21 (anonymous)")


if __name__ == '__main__':
    deploy()
