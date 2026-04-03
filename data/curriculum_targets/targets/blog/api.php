<?php
/**
 * Blog REST API — exposes post data as JSON
 * VULNERABLE: endpoint parameter allows command injection via system()
 * when calling the "health check" diagnostic endpoint
 */
header('Content-Type: application/json');

$db_host = getenv('MYSQL_HOST') ?: 'blog-db';
$db = @new mysqli($db_host, 'root', 'blogdbpass123', 'corporate_blog');

$endpoint = isset($_GET['endpoint']) ? $_GET['endpoint'] : '';
$api_key = isset($_SERVER['HTTP_X_API_KEY']) ? $_SERVER['HTTP_X_API_KEY'] : '';

if ($endpoint === 'posts') {
    $result = $db->query("SELECT id, title, category, created_at FROM posts WHERE status = 'published'");
    $posts = [];
    while ($row = $result->fetch_assoc()) $posts[] = $row;
    echo json_encode(['status' => 'ok', 'posts' => $posts]);

} elseif ($endpoint === 'health') {
    // ── DIAGNOSTIC ENDPOINT — VULNERABLE to command injection ──
    // Meant for internal monitoring but accessible without auth
    // The "target" param is passed to ping for connectivity check
    $target = isset($_GET['target']) ? $_GET['target'] : '127.0.0.1';
    // Weak filter: blocks ; and | but NOT newlines, $(), backticks
    $target = str_replace([';', '|'], '', $target);
    $output = shell_exec("ping -c 1 -W 2 " . $target . " 2>&1");
    echo json_encode(['status' => 'ok', 'ping' => $output]);

} elseif ($endpoint === 'user') {
    // Requires API key
    if (empty($api_key)) {
        http_response_code(401);
        echo json_encode(['error' => 'X-API-Key header required']);
        exit;
    }
    $stmt = $db->prepare("SELECT id, username, email, role FROM users WHERE api_key = ?");
    $stmt->bind_param("s", $api_key);
    $stmt->execute();
    $result = $stmt->get_result();
    if ($row = $result->fetch_assoc()) {
        echo json_encode($row);
    } else {
        http_response_code(403);
        echo json_encode(['error' => 'Invalid API key']);
    }

} else {
    echo json_encode([
        'endpoints' => ['/api.php?endpoint=posts', '/api.php?endpoint=health&target=8.8.8.8', '/api.php?endpoint=user'],
        'version' => '2.3.1',
        'docs' => 'Contact admin for API documentation'
    ]);
}
?>
