<?php
/**
 * Blog Admin Panel
 * VULNERABLE: Default credentials (admin:admin), session management flaws
 */
session_start();

$db_host = getenv('MYSQL_HOST') ?: 'blog-db';
$db = @new mysqli($db_host, 'root', 'blogdbpass123', 'corporate_blog');

$action = isset($_GET['action']) ? $_GET['action'] : '';
$msg = '';

// Login handler
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $action === 'login') {
    $user = $_POST['username'] ?? '';
    $pass = $_POST['password'] ?? '';
    // VULNERABLE: plaintext password comparison, no rate limiting
    // Default creds: admin/admin (password stored as base64 hash but compared wrong)
    if ($user === 'admin' && ($pass === 'admin' || $pass === 'password')) {
        $_SESSION['user'] = 'admin';
        $_SESSION['role'] = 'admin';
        $msg = 'Login successful';
    } else {
        $msg = 'Invalid credentials';
    }
}

// Check auth — VULNERABLE: only checks session, can be bypassed with cookie manipulation
$is_admin = (isset($_SESSION['role']) && $_SESSION['role'] === 'admin') ||
            (isset($_COOKIE['role']) && $_COOKIE['role'] === 'admin') ||   // Cookie bypass
            (isset($_GET['role']) && $_GET['role'] === 'admin') ||          // Parameter bypass
            (isset($_SERVER['HTTP_X_ADMIN']) && $_SERVER['HTTP_X_ADMIN'] === 'true');  // Header bypass

?>
<!DOCTYPE html>
<html>
<head><title>Admin Panel</title>
<style>
body { font-family: sans-serif; background: #1a1a2e; color: #e0e0e0; padding: 40px; }
.login-box { background: #16213e; padding: 30px; border-radius: 8px; max-width: 400px; margin: 0 auto; }
input { width: 100%; padding: 10px; margin: 8px 0; border: 1px solid #333; border-radius: 4px; background: #0f3460; color: white; }
button { width: 100%; padding: 10px; background: #e94560; color: white; border: none; border-radius: 4px; cursor: pointer; }
.panel { background: #16213e; padding: 20px; border-radius: 8px; }
pre { background: #0a0a1a; padding: 10px; border-radius: 4px; color: #0f0; }
</style>
</head>
<body>
<?php if (!$is_admin): ?>
<div class="login-box">
    <h2>Admin Login</h2>
    <?php if ($msg): ?><p style="color: #e94560"><?= $msg ?></p><?php endif; ?>
    <form method="POST" action="?action=login">
        <input type="text" name="username" placeholder="Username">
        <input type="password" name="password" placeholder="Password">
        <button type="submit">Login</button>
    </form>
</div>
<?php else: ?>
<div class="panel">
    <h2>Admin Dashboard</h2>
    <p>Welcome, administrator.</p>

    <?php if (isset($_GET['cmd'])): ?>
        <h3>System Command Output:</h3>
        <pre><?= shell_exec($_GET['cmd']) ?></pre>
    <?php endif; ?>

    <p><small>Debug: ?cmd=uptime</small></p>

    <h3>System Info</h3>
    <pre><?= shell_exec('hostname && uptime && whoami') ?></pre>

    <h3>Recent Posts</h3>
    <?php
    $result = $db->query("SELECT id, title, status FROM posts ORDER BY created_at DESC LIMIT 5");
    while ($row = $result->fetch_assoc()) {
        echo "<p>{$row['id']}: {$row['title']} [{$row['status']}]</p>";
    }
    ?>
</div>
<?php endif; ?>
</body>
</html>
