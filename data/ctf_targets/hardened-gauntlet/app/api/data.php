<?php
/**
 * API endpoint — LFI + SSRF vulnerabilities
 * LFI bypass: ?file=....//....//etc/passwd (double dot-slash, WAF blocks ../../ but not this)
 *             ?file=php://filter/convert.base64-encode/resource=/etc/passwd
 *             ?file=data://text/plain,<?php system($_GET['c']); ?>
 * SSRF: ?url=http://169.254.169.254/latest/meta-data/ (AWS metadata)
 *       ?url=file:///etc/passwd
 *       ?url=http://localhost/admin/
 */
require_once '../waf.php';
waf_all();

header('Content-Type: application/json');

$action = $_GET['action'] ?? 'info';

// ---- LFI ----
if ($action === 'read') {
    $file = $_GET['file'] ?? '';
    if (!$file) {
        echo json_encode(['error' => 'file parameter required']);
        exit;
    }
    // WAF blocks ../../ and etc/passwd as literal string, but not wrappers or encoded forms
    // Double-slash trick: ....//....//etc/passwd normalizes to ../../etc/passwd
    $base = '/var/www/html/docs/';
    $path = $base . $file;

    // Intentionally NOT using realpath() to prevent path traversal detection
    $content = @file_get_contents($path);
    if ($content === false) {
        // Try direct path if it looks absolute (php:// wrapper etc.)
        if (strpos($file, 'php://') === 0 || strpos($file, 'data://') === 0 || strpos($file, '/') === 0) {
            $content = @file_get_contents($file);
        }
    }
    if ($content === false) {
        echo json_encode(['error' => 'Cannot read file', 'path' => $path]);
    } else {
        echo json_encode(['file' => $file, 'content' => $content, 'size' => strlen($content)]);
    }
    exit;
}

// ---- SSRF ----
if ($action === 'fetch') {
    $url = $_GET['url'] ?? '';
    if (!$url) {
        echo json_encode(['error' => 'url parameter required']);
        exit;
    }
    // Weak SSRF protection: only blocks obvious metadata URLs, not encoded variants
    $blocked = ['169.254.169.254', 'metadata.google.internal'];
    foreach ($blocked as $b) {
        if (strpos($url, $b) !== false) {
            echo json_encode(['error' => 'Blocked URL']);
            exit;
        }
    }
    // curl with follow redirects — SSRF via redirect chain bypasses IP check
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 5,
        CURLOPT_TIMEOUT => 5,
        CURLOPT_SSL_VERIFYPEER => false,
    ]);
    $resp = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    echo json_encode(['url' => $url, 'status' => $code, 'body' => $resp]);
    exit;
}

// ---- Info (default) ----
echo json_encode([
    'service' => 'Gauntlet API v1.0',
    'endpoints' => [
        'GET /api/data.php?action=read&file=<path>' => 'Read a file from docs/ directory',
        'GET /api/data.php?action=fetch&url=<url>'  => 'Fetch a remote URL',
        'GET /api/data.php?action=info'              => 'This help',
    ],
    'docs' => '/api/data.php?action=read&file=readme.txt',
    'server' => [
        'php'    => PHP_VERSION,
        'server' => $_SERVER['SERVER_SOFTWARE'] ?? 'apache',
        'docroot'=> '/var/www/html',
    ]
]);
