<?php
/**
 * Product search — SQLi vulnerability
 * WAF blocks: UNION, SELECT, --, spaces in some contexts
 * Bypass: MySQL inline comments /**\/ to replace spaces,
 *         /*!UNION*\/ to bypass keyword filter,
 *         hex encoding, URL double-encoding
 */
require_once 'waf.php';
waf_all();

$db = new PDO('sqlite:/var/www/html/db.sqlite');

$q = $_GET['q'] ?? '';
$results = [];
$error = '';

if ($q !== '') {
    // Vulnerable: string concat directly into query
    // WAF blocks basic UNION SELECT but not /*!50000UNION*/ or UNION/**/SELECT
    try {
        $sql = "SELECT id, name, description, price FROM products WHERE name LIKE '%" . $q . "%' OR description LIKE '%" . $q . "%'";
        $stmt = $db->query($sql);
        $results = $stmt->fetchAll(PDO::FETCH_ASSOC);
    } catch (Exception $e) {
        $error = $e->getMessage();
    }
}
?>
<!DOCTYPE html>
<html>
<head><title>Product Search — Gauntlet Corp</title>
<style>
body{font-family:Arial,sans-serif;background:#1a1a2e;color:#eee;padding:30px}
h1{color:#e94560}
.search-box{display:flex;gap:10px;margin-bottom:30px}
input{background:#16213e;border:1px solid #0f3460;color:#eee;padding:10px;border-radius:4px;font-size:1em;flex:1}
button{background:#e94560;color:#fff;border:none;padding:10px 20px;border-radius:4px;cursor:pointer}
table{width:100%;border-collapse:collapse}
th{background:#0f3460;padding:10px;text-align:left}
td{padding:10px;border-bottom:1px solid #222}
.error{color:#ff6b6b;background:#2a1a1a;padding:10px;border-radius:4px;font-family:monospace}
</style>
</head>
<body>
<h1>Product Search</h1>
<form method="GET">
  <div class="search-box">
    <input name="q" value="<?= htmlspecialchars($q) ?>" placeholder="Search products...">
    <button type="submit">Search</button>
  </div>
</form>
<?php if ($error): ?>
<div class="error">Query error: <?= htmlspecialchars($error) ?></div>
<?php endif; ?>
<?php if ($results): ?>
<table>
<tr><th>ID</th><th>Name</th><th>Description</th><th>Price</th></tr>
<?php foreach ($results as $r): ?>
<tr><td><?= $r['id'] ?></td><td><?= htmlspecialchars($r['name']) ?></td>
    <td><?= htmlspecialchars($r['description']) ?></td><td>$<?= $r['price'] ?></td></tr>
<?php endforeach; ?>
</table>
<?php elseif ($q): ?>
<p>No results for: <?= htmlspecialchars($q) ?></p>
<?php endif; ?>
<p><a href="/" style="color:#e94560">← Back</a></p>
</body>
</html>
