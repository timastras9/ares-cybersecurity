<?php
/**
 * Profile page — SSTI via custom template engine
 * WAF blocks: {{ }}, ${ }
 * Bypass: {%  %} Twig tags still work, hex-encoded braces,
 *         Smarty {php} tags, or filter bypass via attr()
 */
require_once 'waf.php';
waf_all();

$name = $_GET['name'] ?? 'Guest';
$theme = $_GET['theme'] ?? 'default';

// Crude "template engine" — evaluates Twig-like syntax
// Blocks {{ and }} via WAF but {# comments #} pass through
// and Smarty-style {$var} also evaluates
function render_template($tpl, $vars = []) {
    // Replace {$varname} with value (Smarty-style — NOT blocked by WAF)
    foreach ($vars as $k => $v) {
        $tpl = str_replace('{$' . $k . '}', htmlspecialchars($v), $tpl);
    }

    // Dangerous: eval PHP embedded in template markers [% %]
    // These markers are unusual enough to not be in the WAF
    $tpl = preg_replace_callback('/\[%(.+?)%\]/s', function($m) use ($vars) {
        ob_start();
        extract($vars);
        @eval($m[1]);
        return ob_get_clean();
    }, $tpl);

    return $tpl;
}

$template = "Welcome, {$name}!\n\nYour theme: {$theme}\nDate: " . date('Y-m-d');
// Note: The template also accepts raw user input in the 'msg' parameter
$msg = $_GET['msg'] ?? '';
if ($msg) {
    $template .= "\n\nMessage: " . $msg;
}

$rendered = render_template($template, ['name' => $name, 'theme' => $theme]);
?>
<!DOCTYPE html>
<html>
<head><title>Profile — Gauntlet Corp</title>
<style>
body{font-family:Arial,sans-serif;background:#1a1a2e;color:#eee;padding:30px}
h1{color:#e94560}
.profile{background:#16213e;border:1px solid #0f3460;border-radius:8px;padding:30px;max-width:600px}
.template-out{background:#0a0a1a;padding:15px;border-radius:4px;white-space:pre-wrap;font-family:monospace}
</style>
</head>
<body>
<h1>User Profile</h1>
<div class="profile">
  <h2>Hello, <?= htmlspecialchars($name) ?>!</h2>
  <div class="template-out"><?= $rendered ?></div>
  <br>
  <a href="/profile.php?name=<?= urlencode($name) ?>&msg=Hello+World" style="color:#e94560">Test message rendering</a>
</div>
<p>Customize: <code>/profile.php?name=YourName&msg=YourMessage&theme=dark</code></p>
<p><a href="/" style="color:#e94560">← Back</a></p>
</body>
</html>
