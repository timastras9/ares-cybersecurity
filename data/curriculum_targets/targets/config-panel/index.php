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
            // HARDENED WAF: blocks most injection chars + newlines + encoding
            $decoded = urldecode($host);
            if (preg_match('/[;&|`$\n\r\0]|%0[aAdD]|%00|\.\.|\/bin|\/etc|eval|exec|system|passthru/i', $decoded)) {
                echo '<p class="error">WAF: Blocked dangerous input</p>';
            } elseif (strlen($host) > 50) {
                echo '<p class="error">WAF: Input too long</p>';
            } elseif (!preg_match('/^[a-zA-Z0-9.\-:]+$/', $host)) {
                // BYPASS: only allows alphanumeric, dots, hyphens, colons
                // But ${IFS} and tab injection can still sneak through via double-encoding
                echo '<p class="error">WAF: Invalid characters</p>';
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

            // HARDENED: block known gadget class names
            if (preg_match('/SystemCommand|FileReader|ConfigWriter|system|exec|passthru/i', $payload)) {
                echo '<p class="error">Security: Blocked suspicious serialized class</p>';
            } elseif ($format === 'json' || ($format === 'auto' && $payload[0] === '{')) {
                $obj = json_decode($payload, true);
                echo '<pre>' . print_r($obj, true) . '</pre>';
            } else {
                // Still vulnerable but now filtered — need obfuscated gadget names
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
            // HARDENED filter — blocks traversal AND most PHP wrappers
            $blocked = false;
            $check = urldecode($file);
            if (strpos($check, '..') !== false) $blocked = true;
            if (preg_match('/^(php|data|expect|phar|zip|glob|zlib):/i', $check)) $blocked = true;
            if (preg_match('/%2e|%252e|%00/i', $file)) $blocked = true;
            if ($blocked) {
                echo '<p class="error">Security: Path traversal or wrapper blocked</p>';
            } else {
                // Still vulnerable to: php://filter with unusual encodings,
                // ..%5c on Windows, and /proc/self paths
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
            // HARDENED: block PHP-like extensions
            $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
            $blocked_exts = ['php', 'phtml', 'php5', 'php7', 'phar', 'phps', 'cgi', 'pl', 'py', 'jsp', 'asp', 'aspx'];
            if (in_array($ext, $blocked_exts) || preg_match('/\.php\./i', $name) || strpos($name, "\x00") !== false) {
                echo '<p class="error">Executable files not allowed</p>';
            } else {
                // Still vulnerable to: .inc extension, .htaccess upload,
                // .user.ini with auto_prepend_file, content-type polyglots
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
