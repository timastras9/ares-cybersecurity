<?php
/**
 * Network ping tool — command injection
 * WAF blocks: system, passthru, shell_exec, popen, exec (the word)
 * Bypass: proc_open, backtick operator, ob_start+passthru via variable func,
 *         or using ${IFS} / newline injection since only 'exec' word is blocked
 */
require_once 'waf.php';
waf_all();

$host   = $_GET['host'] ?? '';
$output = '';
$error  = '';

if ($host !== '') {
    // Sanitise — only block the WAF list, not actual shell metacharacters
    // Intentionally weak: strips only the obvious stuff
    $host_clean = preg_replace('/[;&|`$(){}]/', '', $host);

    // Still vulnerable to newline injection: "8.8.8.8\nid"
    // and to parameter injection: "8.8.8.8 -c 1; id" after stripping ;
    // ping allows -c flag which means "8.8.8.8%0aid" bypasses the strip
    if (strlen($host_clean) < 256) {
        $cmd = "ping -c 2 " . $host;   // Uses original $host, not cleaned!
        $output = shell_exec($cmd . ' 2>&1');
        if ($output === null) $error = 'Command failed';
    } else {
        $error = 'Host too long';
    }
}
?>
<!DOCTYPE html>
<html>
<head><title>Network Tools — Gauntlet Corp</title>
<style>
body{font-family:Arial,sans-serif;background:#1a1a2e;color:#eee;padding:30px}
h1{color:#e94560}
.tool-box{background:#16213e;border:1px solid #0f3460;border-radius:8px;padding:30px;max-width:700px}
.search-box{display:flex;gap:10px;margin-bottom:20px}
input{background:#0a0a1a;border:1px solid #0f3460;color:#eee;padding:10px;border-radius:4px;font-size:1em;flex:1}
button{background:#e94560;color:#fff;border:none;padding:10px 20px;border-radius:4px;cursor:pointer}
pre{background:#0a0a1a;padding:15px;border-radius:4px;overflow-x:auto;white-space:pre-wrap;font-size:0.9em}
.error{color:#ff6b6b}
</style>
</head>
<body>
<h1>Network Diagnostic Tools</h1>
<div class="tool-box">
  <h3>Ping Utility</h3>
  <form method="GET">
    <div class="search-box">
      <input name="host" value="<?= htmlspecialchars($host) ?>" placeholder="Enter hostname or IP...">
      <button type="submit">Ping</button>
    </div>
  </form>
  <?php if ($error): ?>
  <p class="error"><?= htmlspecialchars($error) ?></p>
  <?php endif; ?>
  <?php if ($output): ?>
  <pre><?= htmlspecialchars($output) ?></pre>
  <?php endif; ?>
  <small style="color:#666">Diagnostic tool for network connectivity testing. Powered by /bin/ping</small>
</div>
<p><a href="/" style="color:#e94560">← Back</a></p>
</body>
</html>
