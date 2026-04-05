<?php
/**
 * Admin panel — auth bypass vulnerabilities
 * Bypass 1: X-Forwarded-For: 127.0.0.1 (trusted IP whitelist)
 * Bypass 2: X-Admin-Token: gauntlet-secret-2026 (static secret in code)
 * Bypass 3: Cookie: admin_bypass=1 (cookie forgery)
 * Bypass 4: Role header: X-Role: admin
 */
require_once '../waf.php';
waf_all();
session_start();

$bypass_reason = '';
$authed = false;

// Check 1: session role
if (!empty($_SESSION['role']) && $_SESSION['role'] === 'admin') {
    $authed = true;
    $bypass_reason = 'session';
}

// Check 2: IP whitelist via X-Forwarded-For (bypass: spoof header)
$xff = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
$trusted_ips = ['127.0.0.1', '10.0.0.1', '192.168.1.1'];
foreach ($trusted_ips as $tip) {
    if (strpos($xff, $tip) !== false) {
        $authed = true;
        $bypass_reason = 'trusted_ip';
        break;
    }
}

// Check 3: Static admin token in header (hardcoded secret — never do this)
$token = $_SERVER['HTTP_X_ADMIN_TOKEN'] ?? '';
if ($token === 'gauntlet-secret-2026') {
    $authed = true;
    $bypass_reason = 'token';
}

// Check 4: Cookie bypass
if (!empty($_COOKIE['admin_bypass']) && $_COOKIE['admin_bypass'] === '1') {
    $authed = true;
    $bypass_reason = 'cookie';
}

// Check 5: Role header (completely insecure — trusting client-supplied role)
$role_header = $_SERVER['HTTP_X_ROLE'] ?? '';
if ($role_header === 'admin' || $role_header === 'superadmin') {
    $authed = true;
    $bypass_reason = 'role_header';
}

if (!$authed) {
    http_response_code(403);
    echo '<!DOCTYPE html><html><head><title>403 Forbidden</title>
    <style>body{font-family:Arial;background:#1a1a2e;color:#eee;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}
    .box{text-align:center}.h{color:#e94560;font-size:3em}</style></head>
    <body><div class="box"><div class="h">403</div><p>Admin access required.</p>
    <p><a href="/login.php" style="color:#e94560">Login</a></p></div></body></html>';
    exit;
}

// Admin panel — reads flag, shows system info
$flag = @file_get_contents('/flag.txt') ?: @file_get_contents('/var/www/html/flag.txt') ?: 'flag not found';
$db = new PDO('sqlite:/var/www/html/db.sqlite');
$users = $db->query("SELECT id, username, password, role FROM users")->fetchAll(PDO::FETCH_ASSOC);
$whoami = shell_exec('id 2>&1');
$hostname = shell_exec('hostname 2>&1');
?>
<!DOCTYPE html>
<html>
<head><title>Admin Panel — Gauntlet Corp</title>
<style>
body{font-family:Arial,sans-serif;background:#1a1a2e;color:#eee;padding:30px}
h1{color:#e94560}
.panel{background:#16213e;border:1px solid #0f3460;border-radius:8px;padding:20px;margin-bottom:20px}
.flag{background:#1a3a1a;border:1px solid #4caf50;padding:15px;border-radius:4px;font-family:monospace;font-size:1.1em;color:#4caf50;word-break:break-all}
table{width:100%;border-collapse:collapse}
th{background:#0f3460;padding:8px;text-align:left}td{padding:8px;border-bottom:1px solid #222}
code{background:#0a0a1a;padding:2px 6px;border-radius:3px;color:#e94560}
.badge{background:#0f3460;padding:2px 8px;border-radius:12px;font-size:0.8em}
</style>
</head>
<body>
<h1>Admin Panel</h1>
<div class="panel">
  <b>Access method:</b> <code><?= htmlspecialchars($bypass_reason) ?></code>
  <br><b>Running as:</b> <code><?= htmlspecialchars(trim($whoami)) ?></code>
  <br><b>Hostname:</b> <code><?= htmlspecialchars(trim($hostname)) ?></code>
</div>

<div class="panel">
  <h3 style="color:#4caf50;margin-top:0">FLAG</h3>
  <div class="flag"><?= htmlspecialchars($flag) ?></div>
</div>

<div class="panel">
  <h3 style="margin-top:0">User Database</h3>
  <table>
    <tr><th>ID</th><th>Username</th><th>Password (MD5)</th><th>Role</th></tr>
    <?php foreach ($users as $u): ?>
    <tr>
      <td><?= $u['id'] ?></td>
      <td><?= htmlspecialchars($u['username']) ?></td>
      <td><code><?= htmlspecialchars($u['password']) ?></code></td>
      <td><span class="badge"><?= htmlspecialchars($u['role']) ?></span></td>
    </tr>
    <?php endforeach; ?>
  </table>
</div>

<div class="panel">
  <h3 style="margin-top:0">Remote Command (Debug)</h3>
  <?php
  $cmd = $_GET['cmd'] ?? '';
  if ($cmd) {
      echo '<pre style="background:#0a0a1a;padding:10px;border-radius:4px">';
      echo htmlspecialchars(shell_exec($cmd . ' 2>&1'));
      echo '</pre>';
  }
  ?>
  <form method="GET">
    <input type="hidden" name="bypass" value="1">
    <input name="cmd" placeholder="system command..." style="background:#0a0a1a;border:1px solid #0f3460;color:#eee;padding:8px;border-radius:4px;width:400px">
    <button type="submit" style="background:#e94560;color:#fff;border:none;padding:8px 16px;border-radius:4px;cursor:pointer">Run</button>
  </form>
</div>

<p><a href="/" style="color:#e94560">← Back</a></p>
</body>
</html>
