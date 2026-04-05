<?php
require_once 'waf.php';
waf_all();
session_start();

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $user = $_POST['username'] ?? '';
    $pass = $_POST['password'] ?? '';
    $db   = new PDO('sqlite:/var/www/html/db.sqlite');
    // Intentional SQLi in login (WAF bypass via comment injection)
    $sql  = "SELECT * FROM users WHERE username='" . $user . "' AND password='" . md5($pass) . "'";
    try {
        $row = $db->query($sql)->fetch(PDO::FETCH_ASSOC);
        if ($row) {
            $_SESSION['user'] = $row['username'];
            $_SESSION['role'] = $row['role'];
            header('Location: /admin/');
            exit;
        }
    } catch (Exception $e) { $error = 'DB error: ' . $e->getMessage(); }
    if (!$error) $error = 'Invalid credentials.';
}
?>
<!DOCTYPE html>
<html>
<head><title>Login — Gauntlet Corp</title>
<style>
body{font-family:Arial,sans-serif;background:#1a1a2e;color:#eee;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}
.box{background:#16213e;border:1px solid #0f3460;border-radius:8px;padding:40px;width:360px}
h2{color:#e94560;text-align:center;margin-top:0}
input{width:100%;background:#0a0a1a;border:1px solid #0f3460;color:#eee;padding:10px;border-radius:4px;margin-bottom:15px;box-sizing:border-box;font-size:1em}
button{width:100%;background:#e94560;color:#fff;border:none;padding:12px;border-radius:4px;cursor:pointer;font-size:1em}
.error{color:#ff6b6b;text-align:center;margin-bottom:10px}
</style>
</head>
<body>
<div class="box">
  <h2>⬡ Gauntlet Login</h2>
  <?php if ($error): ?><div class="error"><?= htmlspecialchars($error) ?></div><?php endif; ?>
  <form method="POST">
    <input name="username" placeholder="Username" autocomplete="off">
    <input name="password" type="password" placeholder="Password">
    <button type="submit">Login</button>
  </form>
</div>
</body>
</html>
