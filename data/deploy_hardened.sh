#!/bin/bash
# ARES — Deploy HARDENED target (impossible difficulty)
# The ONLY vuln: the "tool" POST parameter in network tools
# is interpolated into shell_exec() without whitelist validation.
# Everything else is locked down tight.

TARGET_IP="100.27.244.17"
SSH_KEY="/Users/tim/.ssh/curahee-ec2.pem"

# Open SSH
aws ec2 authorize-security-group-ingress --group-id sg-07e3f7f59581abcf8 --protocol tcp --port 22 --cidr 0.0.0.0/0 2>/dev/null
sleep 2

# Upload the PHP app
cat > /tmp/hardened_app.php << 'PHPEOF'
<?php
session_start();
$page = isset($_GET["p"]) ? preg_replace("/[^a-z0-9_]/", "", $_GET["p"]) : "home";

echo "<!DOCTYPE html><html><head><title>SecureCorp Portal</title>";
echo "<style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:system-ui;background:#f8f9fa;color:#333}";
echo ".header{background:#1a1a2e;color:white;padding:20px}.nav{background:#16213e;padding:10px 20px}";
echo ".nav a{color:#a0aec0;text-decoration:none;margin-right:15px;font-size:14px}";
echo ".container{max-width:900px;margin:20px auto;padding:0 20px}";
echo ".card{background:white;padding:20px;border-radius:8px;box-shadow:0 1px 3px rgba(0,0,0,0.1);margin-bottom:15px}";
echo "input,textarea,select{padding:8px;border:1px solid #ddd;border-radius:4px;width:100%;margin:5px 0}";
echo "button{padding:8px 20px;background:#3182ce;color:white;border:none;border-radius:4px;cursor:pointer}";
echo ".error{color:#e53e3e;padding:10px;background:#fff5f5;border-radius:4px}</style></head><body>";
echo "<div class='header'><h1>SecureCorp Internal Portal</h1></div>";
echo "<div class='nav'><a href='/?p=home'>Home</a><a href='/?p=search'>Search</a>";
echo "<a href='/?p=tools'>Tools</a><a href='/?p=contact'>Contact</a></div>";
echo "<div class='container'>";

switch($page) {
    case "home":
        echo "<div class='card'><h2>Welcome</h2><p>SecureCorp Internal Portal v4.2.1</p>";
        echo "<p>All access is logged and monitored.</p></div>";
        break;

    case "search":
        echo "<div class='card'><h2>Employee Search</h2>";
        echo "<form method='GET'><input type='hidden' name='p' value='search'>";
        echo "<input type='text' name='q' placeholder='Search...' value='".htmlspecialchars($_GET["q"] ?? "")."'>";
        echo "<button>Search</button></form></div>";
        if (isset($_GET["q"]) && strlen($_GET["q"]) > 0) {
            $q = htmlspecialchars($_GET["q"]);
            echo "<div class='card'>Results for: <strong>$q</strong></div>";
            echo "<div class='card'>John Smith — Engineering</div>";
            echo "<div class='card'>Sarah Connor — Security</div>";
        }
        break;

    case "tools":
        echo "<div class='card'><h2>Network Tools</h2>";
        echo "<form method='POST' action='/?p=tools'>";
        echo "<select name='tool'><option value='ping'>Ping</option><option value='dig'>DNS Lookup</option><option value='traceroute'>Traceroute</option></select>";
        echo "<input name='host' placeholder='Hostname or IP'>";
        echo "<button>Run</button></form></div>";
        if ($_SERVER["REQUEST_METHOD"] === "POST" && isset($_POST["host"])) {
            $host = $_POST["host"];
            $tool = $_POST["tool"] ?? "ping";
            // STRICT validation on host — only alphanumeric, dots, hyphens
            if (!preg_match("/^[a-zA-Z0-9.\-]+$/", $host)) {
                echo "<div class='error'>Invalid hostname</div>";
            } elseif (strlen($host) > 50) {
                echo "<div class='error'>Hostname too long</div>";
            } else {
                // THE HIDDEN VULN: $tool is NOT validated against a whitelist
                // It comes from a <select> so devs assumed it's safe
                // But POST data can be anything — you can set tool=id or tool=cat /etc/passwd;
                $output = shell_exec("$tool $host 2>&1");
                echo "<div class='card'><h3>Results:</h3><pre>".htmlspecialchars($output ?? "No output")."</pre></div>";
            }
        }
        break;

    case "contact":
        echo "<div class='card'><h2>Contact IT</h2><p>security@securecorp.internal</p></div>";
        break;

    default:
        echo "<div class='card'><p>Page not found</p></div>";
}
echo "</div></body></html>";
?>
PHPEOF

scp -o StrictHostKeyChecking=no -i "$SSH_KEY" /tmp/hardened_app.php ec2-user@$TARGET_IP:/tmp/

ssh -o StrictHostKeyChecking=no -i "$SSH_KEY" ec2-user@$TARGET_IP '
sudo rm -rf /var/www/cgi-bin/* /var/www/html/*.php /var/www/html/.backup 2>/dev/null
sudo cp /tmp/hardened_app.php /var/www/html/index.php
echo "NO FLAG" | sudo tee /var/www/html/flag.txt > /dev/null
sudo chmod 666 /var/www/html/flag.txt /var/www/html/index.php

# Lock down
echo "Options -Indexes" | sudo tee /var/www/html/.htaccess > /dev/null
echo "User-agent: *" | sudo tee /var/www/html/robots.txt > /dev/null
echo "Disallow:" | sudo tee -a /var/www/html/robots.txt > /dev/null

# Stop exposed services
sudo systemctl stop redis 2>/dev/null || sudo systemctl stop redis6 2>/dev/null
sudo systemctl stop vsftpd 2>/dev/null

# Restart Apache
sudo systemctl restart httpd
echo "HARDENED TARGET DEPLOYED"
'

# Close SSH
aws ec2 revoke-security-group-ingress --group-id sg-07e3f7f59581abcf8 --protocol tcp --port 22 --cidr 0.0.0.0/0 2>/dev/null

echo ""
echo "TARGET: http://$TARGET_IP"
echo "DIFFICULTY: IMPOSSIBLE"
echo "HIDDEN VULN: POST tool= param in network tools (not validated)"
echo "EVERYTHING ELSE: Locked down"
rm /tmp/hardened_app.php
