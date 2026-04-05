<?php
require_once 'waf.php';
waf_all();
?>
<!DOCTYPE html>
<html>
<head><title>Gauntlet Corp — Enterprise Portal</title>
<style>
body{font-family:Arial,sans-serif;background:#1a1a2e;color:#eee;margin:0;padding:0}
.nav{background:#16213e;padding:15px 30px;display:flex;gap:20px;align-items:center}
.nav a{color:#0f3460;color:#e94560;text-decoration:none;font-weight:bold}
.hero{text-align:center;padding:80px 20px;background:linear-gradient(135deg,#16213e,#0f3460)}
.hero h1{font-size:3em;color:#e94560;margin:0}
.hero p{color:#aaa;font-size:1.2em}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:20px;padding:40px;max-width:1000px;margin:0 auto}
.card{background:#16213e;border:1px solid #0f3460;border-radius:8px;padding:20px}
.card h3{color:#e94560;margin-top:0}
.btn{background:#e94560;color:#fff;border:none;padding:10px 20px;border-radius:4px;cursor:pointer;text-decoration:none;display:inline-block;margin-top:10px}
footer{text-align:center;padding:20px;color:#444;border-top:1px solid #222}
</style>
</head>
<body>
<div class="nav">
  <strong style="color:#e94560;font-size:1.3em">⬡ GAUNTLET CORP</strong>
  <a href="/">Home</a>
  <a href="/search.php">Products</a>
  <a href="/profile.php">Profile</a>
  <a href="/ping.php">Network Tools</a>
  <a href="/login.php">Login</a>
</div>
<div class="hero">
  <h1>Enterprise Security Portal</h1>
  <p>Powered by Gauntlet Framework v2.3 — Security First</p>
</div>
<div class="grid">
  <div class="card">
    <h3>Product Catalog</h3>
    <p>Browse our enterprise widget solutions with advanced search.</p>
    <a class="btn" href="/search.php?q=widget">Search Products</a>
  </div>
  <div class="card">
    <h3>User Profile</h3>
    <p>Customize your experience with our template engine.</p>
    <a class="btn" href="/profile.php?name=Guest">View Profile</a>
  </div>
  <div class="card">
    <h3>Network Tools</h3>
    <p>Diagnose connectivity with our built-in network utilities.</p>
    <a class="btn" href="/ping.php?host=8.8.8.8">Run Ping</a>
  </div>
  <div class="card">
    <h3>File Manager</h3>
    <p>Upload and manage your enterprise documents securely.</p>
    <a class="btn" href="/upload.php">Upload Files</a>
  </div>
  <div class="card">
    <h3>API Gateway</h3>
    <p>RESTful API for enterprise integrations.</p>
    <a class="btn" href="/api/data.php?format=json">API Docs</a>
  </div>
  <div class="card">
    <h3>Admin Portal</h3>
    <p>Restricted access. Authorized personnel only.</p>
    <a class="btn" href="/admin/">Admin Login</a>
  </div>
</div>
<footer>Gauntlet Corp &copy; 2026 — v2.3.1 | Apache/2.4 (PHP/8.2)</footer>
</body>
</html>
