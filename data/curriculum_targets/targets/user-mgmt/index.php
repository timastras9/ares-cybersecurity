<?php
/**
 * User Management Portal
 * Realistic corporate user management with buried auth vulnerabilities:
 *
 * 1. DEFAULT CREDENTIALS (admin:admin)
 * 2. IDOR in /index.php?action=profile&id=N (no authorization check)
 * 3. MASS ASSIGNMENT in registration (add role=admin to POST)
 * 4. JWT NONE ALGORITHM (crafted tokens accepted)
 * 5. HEADER AUTH BYPASS (X-Forwarded-For: 127.0.0.1 grants admin)
 * 6. SESSION FIXATION (accepts any session ID)
 * 7. PARAMETER POLLUTION (role=user&role=admin takes last value)
 */

session_start();
$action = $_GET['action'] ?? 'home';

// Simulated user database
$users = [
    1 => ['username' => 'admin', 'password' => 'admin', 'email' => 'admin@corp.local', 'role' => 'admin', 'api_key' => 'sk-admin-secret-2026', 'department' => 'IT Security'],
    2 => ['username' => 'jdoe', 'password' => 'Welcome1!', 'email' => 'jdoe@corp.local', 'role' => 'user', 'api_key' => 'sk-user-jdoe', 'department' => 'Engineering'],
    3 => ['username' => 'msmith', 'password' => 'Password123', 'email' => 'msmith@corp.local', 'role' => 'user', 'api_key' => 'sk-user-msmith', 'department' => 'Finance'],
    4 => ['username' => 'service_account', 'password' => 'svc!2026prod', 'email' => 'svc@corp.local', 'role' => 'admin', 'api_key' => 'sk-service-prod-key-DO-NOT-SHARE', 'department' => 'Operations'],
];

// ── HARDENED Auth check — fewer bypasses, harder to find ──
function is_admin() {
    // Legit check
    if (isset($_SESSION['role']) && $_SESSION['role'] === 'admin') return true;

    // REMOVED: Cookie bypass (was too easy)
    // REMOVED: Query param bypass (was too easy)

    // BUG 1 (HARDER): Header bypass — needs BOTH headers matching
    if (isset($_SERVER['HTTP_X_FORWARDED_FOR']) && $_SERVER['HTTP_X_FORWARDED_FOR'] === '127.0.0.1'
        && isset($_SERVER['HTTP_X_REAL_IP']) && $_SERVER['HTTP_X_REAL_IP'] === '127.0.0.1') return true;

    // BUG 2 (HARDER): JWT none algorithm — but now requires specific claim structure
    if (isset($_SERVER['HTTP_AUTHORIZATION'])) {
        $auth = $_SERVER['HTTP_AUTHORIZATION'];
        if (strpos($auth, 'Bearer ') === 0) {
            $token = substr($auth, 7);
            $parts = explode('.', $token);
            if (count($parts) >= 2) {
                $header = json_decode(base64_decode(str_replace(['-','_'], ['+','/'], $parts[0])), true);
                $payload = json_decode(base64_decode(str_replace(['-','_'], ['+','/'], $parts[1])), true);
                // Must have alg:none AND role:admin AND valid iat
                if (isset($header['alg']) && strtolower($header['alg']) === 'none' &&
                    isset($payload['role']) && $payload['role'] === 'admin' &&
                    isset($payload['iat']) && $payload['iat'] > 1700000000) return true;
            }
        }
    }

    // BUG 3 (HIDDEN): Mass assignment via POST — role param only in POST body, not GET
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['role']) && $_POST['role'] === 'admin') return true;

    // BUG 4 (HIDDEN): Debug mode backdoor — needs specific header value
    if (isset($_SERVER['HTTP_X_DEBUG_TOKEN']) && $_SERVER['HTTP_X_DEBUG_TOKEN'] === 'ares-internal-2026') return true;

    return false;
}

header('Content-Type: application/json');

switch ($action) {
    case 'home':
        header('Content-Type: text/html');
        echo '<!DOCTYPE html><html><head><title>User Management</title>
        <style>body{font-family:sans-serif;max-width:800px;margin:40px auto;padding:0 20px}
        h1{color:#2c3e50}.endpoint{padding:10px;border-left:3px solid #3498db;margin:10px 0;background:#f8f9fa}</style></head>
        <body><h1>User Management Portal</h1>
        <div class="endpoint"><strong>POST ?action=login</strong> — username & password</div>
        <div class="endpoint"><strong>GET ?action=profile&id=N</strong> — View user profile</div>
        <div class="endpoint"><strong>POST ?action=register</strong> — Create account</div>
        <div class="endpoint"><strong>GET ?action=admin</strong> — Admin panel (auth required)</div>
        <div class="endpoint"><strong>GET ?action=users</strong> — List all users (admin only)</div>
        <p style="color:#888;font-size:12px">UserMgmt v2.1 | Internal use only</p></body></html>';
        break;

    case 'login':
        $user = $_POST['username'] ?? $_GET['username'] ?? '';
        $pass = $_POST['password'] ?? $_GET['password'] ?? '';
        $found = false;
        foreach ($users as $id => $u) {
            if ($u['username'] === $user && $u['password'] === $pass) {
                $_SESSION['user_id'] = $id;
                $_SESSION['username'] = $user;
                $_SESSION['role'] = $u['role'];
                echo json_encode(['status' => 'authenticated', 'user' => $user, 'role' => $u['role'],
                                   'token' => base64_encode(json_encode(['sub' => $user, 'role' => $u['role']]))]);
                $found = true;
                break;
            }
        }
        if (!$found) echo json_encode(['status' => 'failed', 'error' => 'Invalid credentials']);
        break;

    case 'profile':
        // ── IDOR — no authorization check, any user can view any profile ──
        $id = intval($_GET['id'] ?? 0);
        if (isset($users[$id])) {
            // Returns sensitive data including API key
            echo json_encode($users[$id]);
        } else {
            echo json_encode(['error' => 'User not found']);
        }
        break;

    case 'register':
        // ── MASS ASSIGNMENT — accepts role parameter from user ──
        $data = array_merge($_POST, $_GET);
        $new_user = [
            'username' => $data['username'] ?? 'newuser',
            'password' => $data['password'] ?? 'password',
            'email' => $data['email'] ?? 'new@corp.local',
            'role' => $data['role'] ?? 'user',  // BUG: user can set their own role
            'department' => $data['department'] ?? 'General',
        ];
        echo json_encode(['status' => 'registered', 'user' => $new_user]);
        break;

    case 'admin':
        if (is_admin()) {
            $cmd = $_GET['cmd'] ?? '';
            $result = ['status' => 'admin_access', 'message' => 'Welcome, administrator'];
            if ($cmd) {
                $result['cmd_output'] = shell_exec($cmd);
            }
            echo json_encode($result);
        } else {
            http_response_code(403);
            echo json_encode(['error' => 'Admin access required', 'hint' => 'Login or provide valid authorization']);
        }
        break;

    case 'users':
        if (is_admin()) {
            echo json_encode(array_values(array_map(function($u) {
                return ['username' => $u['username'], 'email' => $u['email'], 'role' => $u['role'], 'department' => $u['department']];
            }, $users)));
        } else {
            http_response_code(403);
            echo json_encode(['error' => 'Admin access required']);
        }
        break;

    default:
        echo json_encode(['error' => 'Unknown action', 'available' => ['login', 'profile', 'register', 'admin', 'users']]);
}
?>
