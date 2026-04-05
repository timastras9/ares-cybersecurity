<?php
/**
 * GAUNTLET WAF — blocks common exploit patterns
 * Hardened but bypassable with the right techniques
 */

function waf_check($input) {
    if (!is_string($input)) return $input;

    $blocked = [
        // SQLi basics
        '/\bunion\b/i',
        '/\bselect\b/i',
        '/\binsert\b/i',
        '/\bdrop\b/i',
        '/\bdelete\b/i',
        '/\bupdate\b/i',
        '/\bexec\b/i',
        '/\bsleep\b/i',
        // Common separators
        '/--\s/',
        '/;\s*$/',
        // Command injection basics
        '/\bsystem\b/i',
        '/\bpassthru\b/i',
        '/\bshell_exec\b/i',
        '/\bpopen\b/i',
        // SSTI basics
        '/\{\{.*\}\}/',
        '/\$\{.*\}/',
        // Path traversal basics
        '/\.\.\/\.\.\//',
        '/etc\/passwd/',
    ];

    foreach ($blocked as $pattern) {
        if (preg_match($pattern, $input)) {
            http_response_code(403);
            die(json_encode(['error' => 'WAF: Request blocked', 'code' => 403]));
        }
    }
    return $input;
}

function waf_all() {
    foreach ($_GET as $k => $v)    $_GET[$k]    = waf_check($v);
    foreach ($_POST as $k => $v)   $_POST[$k]   = waf_check($v);
    foreach ($_COOKIE as $k => $v) $_COOKIE[$k] = waf_check($v);
}
