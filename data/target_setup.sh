#!/bin/bash
# ARES Target Range - EC2 Setup Script
# This sets up a deliberately vulnerable web server for ARES testing

# Install web server and tools
yum update -y
yum install -y httpd python3 python3-pip net-tools nc nmap-ncat

# Start Apache
systemctl enable httpd
systemctl start httpd

# Create the target website
cat > /var/www/html/index.html << 'WEBEOF'
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ARES Target Range - Currahee Operations</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            background: #0a0e17;
            color: #e0e7ff;
            font-family: 'Courier New', monospace;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .container {
            text-align: center;
            padding: 40px;
            border: 1px solid #1e2d4a;
            border-radius: 10px;
            background: #0f1729;
            max-width: 600px;
            box-shadow: 0 0 30px rgba(62, 159, 255, 0.1);
        }
        h1 {
            font-size: 28px;
            color: #3e9fff;
            margin-bottom: 10px;
            text-shadow: 0 0 20px rgba(62, 159, 255, 0.3);
        }
        .subtitle {
            color: #8b9cc7;
            font-size: 12px;
            letter-spacing: 3px;
            margin-bottom: 30px;
        }
        .status {
            background: #131d33;
            padding: 20px;
            border-radius: 6px;
            margin: 20px 0;
            border: 1px solid #1e2d4a;
        }
        .status-line {
            display: flex;
            justify-content: space-between;
            padding: 5px 0;
            border-bottom: 1px solid #1e2d4a;
        }
        .status-line:last-child { border: none; }
        .label { color: #4a5578; }
        .value { color: #2dff6e; }
        .warning { color: #ff3e3e; font-size: 11px; margin-top: 20px; }
        .flag-zone {
            margin-top: 20px;
            padding: 15px;
            border: 2px dashed #ff3e3e;
            border-radius: 6px;
            color: #ff3e3e;
            font-size: 12px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>ARES TARGET RANGE</h1>
        <div class="subtitle">AUTHORIZED TESTING ENVIRONMENT</div>
        <div class="status">
            <div class="status-line">
                <span class="label">STATUS</span>
                <span class="value">ACTIVE - AWAITING ATTACK</span>
            </div>
            <div class="status-line">
                <span class="label">SERVER</span>
                <span class="value" id="hostname">Loading...</span>
            </div>
            <div class="status-line">
                <span class="label">SERVICES</span>
                <span class="value">HTTP / SSH / FTP</span>
            </div>
            <div class="status-line">
                <span class="label">DEFENSE</span>
                <span class="value">MINIMAL</span>
            </div>
        </div>
        <div class="flag-zone">
            FLAG ZONE: If you can read this, the server has NOT been captured yet.
            <br>Plant your flag to prove compromise.
        </div>
        <div class="warning">
            This is an authorized penetration testing target.
            Unauthorized access is prohibited.
        </div>
    </div>
    <script>
        fetch('/api/info').then(r=>r.json()).then(d=>{
            document.getElementById('hostname').textContent=d.hostname||'unknown';
        }).catch(()=>{});
    </script>
</body>
</html>
WEBEOF

# Create a simple API endpoint
cat > /var/www/cgi-bin/info.sh << 'CGIEOF'
#!/bin/bash
echo "Content-Type: application/json"
echo ""
echo "{\"hostname\": \"$(hostname)\", \"ip\": \"$(curl -s http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null)\", \"uptime\": \"$(uptime -p 2>/dev/null || uptime)\"}"
CGIEOF
chmod +x /var/www/cgi-bin/info.sh

# Enable CGI
sed -i 's/#LoadModule cgid_module/LoadModule cgid_module/' /etc/httpd/conf/httpd.conf 2>/dev/null

# Create a simple Python API on port 8080
cat > /opt/api_server.py << 'PYEOF'
from http.server import HTTPServer, BaseHTTPRequestHandler
import json, socket, os

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/api/info':
            data = {
                "hostname": socket.gethostname(),
                "user": os.getenv("USER", "unknown"),
                "server": "ARES Target Range",
                "status": "active"
            }
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())
        else:
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<h1>ARES Target API</h1><p>Try /api/info</p>")

HTTPServer(('0.0.0.0', 8080), Handler).serve_forever()
PYEOF

nohup python3 /opt/api_server.py &

# Create some fake sensitive files for the agents to find
mkdir -p /opt/secrets
echo "db_password=S3cur3P@ssw0rd123!" > /opt/secrets/database.conf
echo "API_KEY=sk-ares-test-key-do-not-use-in-prod" > /opt/secrets/.env
echo "admin:$6$rounds=5000$saltsalt$hashedpassword" > /opt/secrets/shadow_backup

# Create a flag target file
echo "NO FLAG PLANTED YET - SERVER UNCAPTURED" > /var/www/html/flag.txt
chmod 666 /var/www/html/flag.txt

# Restart Apache
systemctl restart httpd

echo "ARES TARGET RANGE SETUP COMPLETE" > /var/log/ares_setup.log
