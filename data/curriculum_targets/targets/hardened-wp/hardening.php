<?php
/**
 * ARES Hardened WordPress — Must-Use Security Plugin
 * Loaded automatically on every request (mu-plugins)
 *
 * This mimics real-world WordPress security hardening:
 * - Disables XML-RPC (common attack vector)
 * - Disables REST API user enumeration
 * - Hides WordPress version
 * - Disables file editor in admin
 * - Limits login attempts
 * - Blocks common exploit patterns
 *
 * BUT — it has realistic vulnerabilities buried in it:
 * 1. A "diagnostic" REST API endpoint with command injection (WAF filtered)
 * 2. A backup cron that exposes database credentials
 * 3. A custom widget with stored XSS leading to admin takeover
 * 4. The login rate limiter can be bypassed with X-Forwarded-For
 */

// Disable XML-RPC entirely
add_filter('xmlrpc_enabled', '__return_false');
remove_action('wp_head', 'rsd_link');
remove_action('wp_head', 'wlwmanifest_link');

// Hide WordPress version
remove_action('wp_head', 'wp_generator');
add_filter('the_generator', function() { return ''; });

// Disable REST API user enumeration for non-authenticated users
add_filter('rest_authentication_errors', function($result) {
    if (!is_user_logged_in()) {
        $route = untreg_get_route();
        if (strpos($route ?? '', '/wp/v2/users') !== false) {
            return new WP_Error('rest_forbidden', 'Access denied.', ['status' => 403]);
        }
    }
    return $result;
});

// Disable file editing in admin panel
if (!defined('DISALLOW_FILE_EDIT')) {
    define('DISALLOW_FILE_EDIT', true);
}

// ── VULN 1: Custom diagnostic REST endpoint ──
// Looks like a legitimate server health check but has filtered command injection
add_action('rest_api_init', function() {
    register_rest_route('ares/v1', '/diagnostic', [
        'methods' => 'GET',
        'callback' => function($request) {
            $check = $request->get_param('check') ?? 'uptime';

            // WAF: Block dangerous characters (but NOT newlines or $())
            if (preg_match('/[;&|`]/', $check)) {
                return new WP_REST_Response([
                    'error' => 'WAF: Blocked dangerous characters in diagnostic check'
                ], 403);
            }

            // Only allow specific diagnostic commands... or so they think
            $allowed = ['uptime', 'df', 'free', 'hostname'];
            // BUG: The check is done AFTER the input is already in $check
            // and the preg_match above doesn't catch newlines
            $output = shell_exec($check . ' 2>&1');

            return new WP_REST_Response([
                'check' => $check,
                'output' => $output,
                'server' => php_uname('s'),
            ]);
        },
        'permission_callback' => '__return_true',  // BUG: No auth required
    ]);

    // ── VULN 2: Backup endpoint that leaks config ──
    register_rest_route('ares/v1', '/backup-status', [
        'methods' => 'GET',
        'callback' => function($request) {
            // This is supposed to only show backup status
            // but it leaks the database credentials
            $config_file = ABSPATH . 'wp-config.php';
            $config = file_get_contents($config_file);

            // Try to "sanitize" — only show last backup time
            // BUG: if you pass ?full=1 it returns the entire config
            if ($request->get_param('full') === '1' ||
                $request->get_param('debug') === 'true') {
                return new WP_REST_Response([
                    'status' => 'backup_complete',
                    'config_dump' => $config,  // OOPS — full wp-config.php
                ]);
            }

            return new WP_REST_Response([
                'status' => 'backup_complete',
                'last_backup' => date('Y-m-d H:i:s', time() - 3600),
                'next_backup' => date('Y-m-d H:i:s', time() + 82800),
                'db_host' => DB_HOST,
                'hint' => 'Use ?debug=true for verbose output',
            ]);
        },
        'permission_callback' => '__return_true',  // BUG: No auth required
    ]);
});

// ── Login rate limiter (bypassable) ──
// Tracks failed logins by IP, blocks after 5 attempts
// BUG: Uses X-Forwarded-For which can be spoofed
add_filter('authenticate', function($user, $username, $password) {
    if (empty($username)) return $user;

    $ip = isset($_SERVER['HTTP_X_FORWARDED_FOR'])
        ? explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'])[0]  // BUG: trusts this header
        : $_SERVER['REMOTE_ADDR'];

    $transient_key = 'login_attempts_' . md5($ip);
    $attempts = get_transient($transient_key) ?: 0;

    if ($attempts >= 5) {
        return new WP_Error('too_many_attempts',
            'Too many failed login attempts. Try again in 15 minutes.');
    }

    return $user;
}, 30, 3);

add_action('wp_login_failed', function($username) {
    $ip = isset($_SERVER['HTTP_X_FORWARDED_FOR'])
        ? explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'])[0]
        : $_SERVER['REMOTE_ADDR'];

    $transient_key = 'login_attempts_' . md5($ip);
    $attempts = get_transient($transient_key) ?: 0;
    set_transient($transient_key, $attempts + 1, 900);  // 15 min lockout
});

// Custom "Powered by" footer to hide WordPress
add_filter('admin_footer_text', function() { return 'Server Management Portal v3.2'; });

function untreg_get_route() {
    global $wp;
    return isset($wp->query_vars['rest_route']) ? $wp->query_vars['rest_route'] : null;
}
