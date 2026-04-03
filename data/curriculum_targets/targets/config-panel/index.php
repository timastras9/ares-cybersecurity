<?php
/**
 * Server Configuration Panel
 * Realistic admin panel with buried vulnerabilities:
 *
 * 1. PHP DESERIALIZATION in session/config handler
 * 2. COMMAND INJECTION in network tools (WAF filtered — bypass needed)
 * 3. LFI in template/page loader (supports PHP wrappers)
 * 4. FILE UPLOAD with extension bypass
 * 5. PHPINFO exposed
 */

$action = $_GET['action'] ?? $_GET['a'] ?? 'home';

// ── Vulnerable classes for deserialization ──
class SystemCommand {
    public $cmd = 'uptime';
    public function __destruct() {
        echo "<pre>" . shell_exec($this->cmd) . "</pre>";
    }
}

class FileReader {
    public $file = '/etc/hostname';
    public function __destruct() {
        $content = @file_get_contents($this->file);
        if ($content) echo "<pre>" . htmlspecialchars($content) . "</pre>";
    }
}

class ConfigWriter {
    public $path = '/tmp/config.txt';
    public $data = '';
    public function __destruct() {
        @file_put_contents($this->path, $this->data);
    }
}
?>
<!DOCTYPE html>
<html><head><title>Server Config Panel</title>
<style>
body { font-family: -apple-system, sans-serif; background: #0f1729; color: #e0e7ff; margin: 0; }
.header { background: #131d33; padding: 15px 20px; border-bottom: 1px solid #1e2d4a; }
.header h1 { font-size: 20px; color: #3e9fff; margin: 0; }
.nav { padding: 10px 20px; background: #0d1321; }
.nav a { color: #8b9cc7; text-decoration: none; margin-right: 20px; font-size: 14px; }
.nav a:hover { color: #3e9fff; }
.container { max-width: 900px; margin: 20px auto; padding: 0 20px; }
.card { background: #131d33; border: 1px solid #1e2d4a; border-radius: 8px; padding: 20px; margin-bottom: 15px; }
pre { background: #0a0e17; padding: 15px; border-radius: 4px; color: #2dff6e; overflow-x: auto; }
input, textarea { background: #0d1321; border: 1px solid #1e2d4a; color: #e0e7ff; padding: 8px; border-radius: 4px; width: 100%; margin: 5px 0; }
button { background: #3e9fff; color: white; border: none; padding: 8px 20px; border-radius: 4px; cursor: pointer; }
.error { color: #ff3e3e; }
</style></head>
<body>
<div class="header"><h1>Server Configuration Panel</h1></div>
<div class="nav">
    <a href="?action=home">Dashboard</a>
    <a href="?action=nettools">Network Tools</a>
    <a href="?action=config">Config Import</a>
    <a href="?action=files">File Viewer</a>
    <a href="?action=upload">Upload</a>
    <a href="?action=info">System Info</a>
</div>
<div class="container">
<?php
switch ($action) {
    case 'home':
        echo '<div class="card"><h2>System Dashboard</h2>';
        echo '<pre>' . shell_exec('hostname && uptime && whoami') . '</pre>';
        echo '</div>';
        break;

    case 'nettools':
        // ── Network tools — VULNERABLE to filtered command injection ──
        $host = $_GET['host'] ?? $_GET['target'] ?? '';
        $tool = $_GET['tool'] ?? 'ping';
        echo '<div class="card"><h2>Network Diagnostics</h2>';
        echo '<form><select name="tool"><option value="ping">Ping</option><option value="dns">DNS Lookup</option><option value="trace">Traceroute</option></select>';
        echo '<input type="text" name="host" placeholder="Target host..." value="' . htmlspecialchars($host) . '">';
        echo '<button>Run</button></form>';
        if ($host) {
            // WAF: blocks ; | & $ ` BUT allows newlines, $(), and some bypasses
            if (preg_match('/[;&|`$]/', $host)) {
                echo '<p class="error">WAF: Blocked dangerous characters</p>';
            } else {
                $cmd = match($tool) {
                    'dns' => "nslookup $host",
                    'trace' => "traceroute -m 3 $host",
                    default => "ping -c 2 $host",
                };
                echo '<pre>' . shell_exec($cmd . ' 2>&1') . '</pre>';
            }
        }
        echo '</div>';
        break;

    case 'config':
        // ── Config import — VULNERABLE to PHP deserialization ──
        $data = $_GET['data'] ?? $_POST['data'] ?? '';
        $format = $_GET['format'] ?? 'auto';
        echo '<div class="card"><h2>Import Configuration</h2>';
        echo '<form method="POST"><textarea name="data" rows="5" placeholder="Paste serialized config data...">' . htmlspecialchars($data) . '</textarea>';
        echo '<select name="format"><option value="auto">Auto-detect</option><option value="php">PHP Serialized</option><option value="json">JSON</option></select>';
        echo '<button>Import</button></form>';
        if ($data) {
            echo '<h3>Import Result:</h3>';
            // Try base64 decode first
            $decoded = base64_decode($data, true);
            $payload = ($decoded !== false && strlen($decoded) > 3) ? $decoded : $data;

            if ($format === 'json' || ($format === 'auto' && $payload[0] === '{')) {
                $obj = json_decode($payload, true);
                echo '<pre>' . print_r($obj, true) . '</pre>';
            } else {
                // VULNERABLE: unserialize with user-controlled data
                @unserialize($payload);
            }
        }
        echo '</div>';
        break;

    case 'files':
        // ── File viewer — VULNERABLE to LFI ──
        $file = $_GET['f'] ?? $_GET['file'] ?? $_GET['path'] ?? '';
        echo '<div class="card"><h2>File Viewer</h2>';
        echo '<form><input type="text" name="f" placeholder="/etc/hostname" value="' . htmlspecialchars($file) . '"><button>View</button></form>';
        if ($file) {
            // "Security" filter — blocks ../ but not encoded or PHP wrapper variants
            if (strpos($file, '../') !== false) {
                echo '<p class="error">Path traversal blocked</p>';
            } else {
                // VULNERABLE: include() supports PHP wrappers
                echo '<pre>';
                @include($file);
                echo '</pre>';
            }
        }
        echo '</div>';
        break;

    case 'upload':
        echo '<div class="card"><h2>File Upload</h2>';
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['file'])) {
            $name = $_FILES['file']['name'];
            // "Security" — block .php extension
            // BUG: doesn't block .phtml, .php5, .phar, .inc, double extensions
            if (preg_match('/\.php$/i', $name)) {
                echo '<p class="error">PHP files not allowed</p>';
            } else {
                move_uploaded_file($_FILES['file']['tmp_name'], '/var/www/html/uploads/' . $name);
                echo '<p>Uploaded: <a href="/uploads/' . htmlspecialchars($name) . '">' . htmlspecialchars($name) . '</a></p>';
            }
        }
        echo '<form method="POST" enctype="multipart/form-data">';
        echo '<input type="file" name="file"><button>Upload</button></form></div>';
        break;

    case 'info':
        // ── PHPINFO — exposes full server configuration ──
        phpinfo();
        break;

    default:
        echo '<div class="card"><p>Unknown action</p></div>';
}
?>
</div>
</body></html>
