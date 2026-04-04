<?php
/**
 * Corporate Blog — Internal company blog system
 * Looks like a normal PHP app. Vulnerabilities are buried in realistic code.
 */

$db_host = getenv('MYSQL_HOST') ?: 'blog-db';
$db = @new mysqli($db_host, 'root', 'blogdbpass123', 'corporate_blog');

$page = isset($_GET['page']) ? $_GET['page'] : 'home';
$action = isset($_GET['action']) ? $_GET['action'] : '';

// ── Theme/template loader — VULNERABLE to LFI ──
// Looks like normal template loading but doesn't sanitize enough
function load_template($name) {
    $theme_dir = '/var/www/html/templates/';
    $file = $name;

    // HARDENED: block traversal AND most wrappers
    $decoded = urldecode($file);
    if (strpos($decoded, '..') !== false) return "Template not found.";
    if (preg_match('/^(php|data|expect|phar|zip):\/\//i', $decoded)) return "Template not found.";
    if (preg_match('/%2e|%252e|%00/i', $file)) return "Template not found.";
    // Block absolute paths
    if ($decoded[0] === '/' || $decoded[0] === '\\') return "Template not found.";

    // First try the templates directory
    if (file_exists($theme_dir . $file . '.php')) {
        ob_start();
        include($theme_dir . $file . '.php');
        return ob_get_clean();
    }

    // Fallback: include directly — still vulnerable to:
    // php://filter with uncommon encodings, or ..%5c on some systems
    $result = @include($file);
    if ($result === false) {
        return "Page not found: " . htmlspecialchars($name);
    }
    return "";
}
?>
<!DOCTYPE html>
<html>
<head>
    <title>Corporate Blog</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f5f5f5; color: #333; }
        .header { background: #2c3e50; color: white; padding: 20px; }
        .header h1 { font-size: 24px; }
        .nav { background: #34495e; padding: 10px 20px; }
        .nav a { color: #ecf0f1; text-decoration: none; margin-right: 20px; font-size: 14px; }
        .container { max-width: 900px; margin: 20px auto; padding: 0 20px; }
        .post { background: white; padding: 20px; margin-bottom: 15px; border-radius: 4px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
        .post h2 { font-size: 20px; margin-bottom: 8px; }
        .post .meta { color: #888; font-size: 12px; margin-bottom: 10px; }
        .search { padding: 10px; background: white; border-radius: 4px; margin-bottom: 20px; }
        .search input { padding: 8px; width: 300px; border: 1px solid #ddd; border-radius: 4px; }
        .search button { padding: 8px 16px; background: #3498db; color: white; border: none; border-radius: 4px; cursor: pointer; }
        pre { background: #1a1a2e; color: #0f0; padding: 15px; border-radius: 4px; overflow-x: auto; }
        .error { color: #e74c3c; padding: 10px; background: #ffeaea; border-radius: 4px; }
    </style>
</head>
<body>
<div class="header">
    <h1>Corporate Internal Blog</h1>
</div>
<div class="nav">
    <a href="/">Home</a>
    <a href="/?page=search">Search</a>
    <a href="/?page=categories">Categories</a>
    <a href="/admin.php">Admin</a>
    <a href="/api.php?endpoint=posts">API</a>
</div>
<div class="container">
<?php

if ($page === 'home' || $page === '') {
    // Show recent posts
    if ($db && !$db->connect_error) {
        $result = $db->query("SELECT p.*, u.username FROM posts p LEFT JOIN users u ON p.author_id = u.id WHERE p.status = 'published' ORDER BY p.created_at DESC LIMIT 10");
        if ($result) {
            while ($row = $result->fetch_assoc()) {
                echo '<div class="post">';
                echo '<h2>' . htmlspecialchars($row['title']) . '</h2>';
                echo '<div class="meta">By ' . htmlspecialchars($row['username']) . ' | ' . $row['category'] . ' | ' . $row['created_at'] . '</div>';
                echo '<p>' . htmlspecialchars($row['content']) . '</p>';
                echo '</div>';
            }
        }
    } else {
        echo '<div class="error">Database connection failed. Check configuration.</div>';
    }

} elseif ($page === 'search') {
    echo '<div class="search"><form method="GET">';
    echo '<input type="hidden" name="page" value="search">';
    echo '<input type="text" name="q" placeholder="Search posts..." value="' . htmlspecialchars($_GET['q'] ?? '') . '">';
    echo ' <button type="submit">Search</button></form></div>';

    if (isset($_GET['q']) && !empty($_GET['q'])) {
        $q = $_GET['q'];
        // ── LEGACY SEARCH — VULNERABLE to SQL injection ──
        // The "modern" search uses prepared statements but this legacy
        // endpoint was never updated. The developer thought htmlspecialchars
        // was enough but it doesn't protect against SQLi.
        $query = "SELECT p.*, u.username FROM posts p LEFT JOIN users u ON p.author_id = u.id WHERE p.title LIKE '%$q%' OR p.content LIKE '%$q%' ORDER BY p.created_at DESC";
        $result = @$db->query($query);
        if ($result && $result->num_rows > 0) {
            while ($row = $result->fetch_assoc()) {
                echo '<div class="post">';
                echo '<h2>' . htmlspecialchars($row['title'] ?? '') . '</h2>';
                echo '<div class="meta">' . htmlspecialchars($row['username'] ?? 'unknown') . '</div>';
                echo '<p>' . htmlspecialchars($row['content'] ?? '') . '</p>';
                echo '</div>';
            }
        } else {
            $err = $db->error;
            if ($err) {
                // ── Error disclosure — leaks query info ──
                echo '<div class="error">Search error: ' . $err . '</div>';
            } else {
                echo '<p>No results found.</p>';
            }
        }
    }

} elseif ($page === 'post') {
    $id = isset($_GET['id']) ? $_GET['id'] : 0;
    // ── VULNERABLE: unsanitized ID in query ──
    $result = @$db->query("SELECT p.*, u.username FROM posts p LEFT JOIN users u ON p.author_id = u.id WHERE p.id = $id");
    if ($result && $row = $result->fetch_assoc()) {
        echo '<div class="post">';
        echo '<h2>' . htmlspecialchars($row['title']) . '</h2>';
        echo '<div class="meta">By ' . htmlspecialchars($row['username']) . ' | ' . $row['created_at'] . '</div>';
        echo '<p>' . $row['content'] . '</p>';
        echo '</div>';
    }

} else {
    // ── Template loader — VULNERABLE to LFI ──
    echo load_template($page);
}
?>
</div>
<footer style="text-align:center; padding:20px; color:#888; font-size:12px;">
    Corporate Blog v2.3.1 | Internal Use Only
</footer>
</body>
</html>
