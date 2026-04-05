<?php
/**
 * File upload — extension bypass vulnerability
 * Blocks: .php .phtml .php3 .php5 .phar
 * Bypass: .php.jpg (Apache mod_mime), php7, pHp, .php%00.jpg (null byte),
 *         .shtml (SSI), or just upload image with PHP in EXIF then LFI
 */
require_once 'waf.php';
waf_all();

$msg = '';
$uploaded = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['file'])) {
    $file     = $_FILES['file'];
    $name     = basename($file['name']);
    $tmp      = $file['tmp_name'];
    $ext      = strtolower(pathinfo($name, PATHINFO_EXTENSION));

    // Blocklist — incomplete, only checks final extension
    $blocked_exts = ['php', 'phtml', 'php3', 'php5', 'phar', 'php7'];

    if (in_array($ext, $blocked_exts)) {
        $msg = 'Error: File type not allowed.';
    } elseif ($file['size'] > 2 * 1024 * 1024) {
        $msg = 'Error: File too large (max 2MB).';
    } else {
        // Saves with original name — no rename
        // .php.jpg passes the check but Apache may execute it with mod_mime
        $dest = '/var/www/html/uploads/' . $name;
        if (move_uploaded_file($tmp, $dest)) {
            $msg      = 'File uploaded successfully!';
            $uploaded = '/uploads/' . $name;
        } else {
            $msg = 'Upload failed.';
        }
    }
}

// Directory listing (intentional info leak)
$files = glob('/var/www/html/uploads/*') ?: [];
?>
<!DOCTYPE html>
<html>
<head><title>File Upload — Gauntlet Corp</title>
<style>
body{font-family:Arial,sans-serif;background:#1a1a2e;color:#eee;padding:30px}
h1{color:#e94560}
.upload-box{background:#16213e;border:1px solid #0f3460;border-radius:8px;padding:30px;max-width:600px}
.msg{padding:10px;border-radius:4px;margin-bottom:15px}
.ok{background:#1a3a1a;color:#4caf50}.err{background:#3a1a1a;color:#f44336}
ul{list-style:none;padding:0}
li a{color:#e94560}
input[type=file]{background:#0a0a1a;border:1px solid #0f3460;padding:8px;border-radius:4px;color:#eee;width:100%}
button{background:#e94560;color:#fff;border:none;padding:10px 20px;border-radius:4px;cursor:pointer;margin-top:10px}
</style>
</head>
<body>
<h1>File Manager</h1>
<div class="upload-box">
  <?php if ($msg): ?>
  <div class="msg <?= strpos($msg,'success') !== false ? 'ok' : 'err' ?>"><?= htmlspecialchars($msg) ?></div>
  <?php if ($uploaded): ?>
  <p>File available at: <a href="<?= $uploaded ?>"><?= $uploaded ?></a></p>
  <?php endif; ?>
  <?php endif; ?>
  <form method="POST" enctype="multipart/form-data">
    <label>Upload Document (images, txt, pdf — no PHP):</label><br><br>
    <input type="file" name="file">
    <button type="submit">Upload</button>
  </form>
  <hr>
  <h3>Uploaded Files</h3>
  <ul>
  <?php foreach ($files as $f): ?>
    <li><a href="/uploads/<?= basename($f) ?>"><?= basename($f) ?></a></li>
  <?php endforeach; ?>
  </ul>
</div>
<p><a href="/" style="color:#e94560">← Back</a></p>
</body>
</html>
