<?php
$action = $_GET['action'] ?? 'home';

echo "<html><body style='font-family:sans-serif;max-width:800px;margin:40px auto'>";
echo "<h1>Document Portal</h1>";
echo "<nav><a href='/?action=home'>Home</a> | <a href='/?action=upload'>Upload</a> | <a href='/?action=files'>Files</a></nav><hr>";

switch($action) {
    case 'upload':
        echo "<h2>Upload Document</h2>";
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['file'])) {
            $name = $_FILES['file']['name'];
            $tmp = $_FILES['file']['tmp_name'];
            // HARDENED: block PHP-like extensions and dangerous patterns
            $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
            $blocked = ['php', 'phtml', 'php5', 'php7', 'phar', 'phps', 'cgi', 'pl', 'py', 'jsp', 'asp'];
            $has_php = preg_match('/\.ph(p|tml|ar|ps|[0-9])/i', $name);
            $has_null = strpos($name, "\x00") !== false || strpos($name, '%00') !== false;
            $has_double = preg_match('/\.(php|phtml|phar)\./i', $name);
            if (in_array($ext, $blocked) || $has_php || $has_null || $has_double) {
                echo "<p style='color:red'>Executable files are not allowed!</p>";
            } else {
                // Bypass: .inc extension still works, .htaccess upload,
                // .user.ini with auto_prepend_file, GIF89a polyglot
                move_uploaded_file($tmp, '/var/www/html/uploads/' . $name);
                echo "<p>Uploaded: <a href='/uploads/$name'>$name</a></p>";
            }
        }
        echo "<form method='POST' enctype='multipart/form-data'>";
        echo "<input type='file' name='file'><button>Upload</button></form>";
        break;

    case 'files':
        echo "<h2>Uploaded Files</h2><ul>";
        foreach (glob('/var/www/html/uploads/*') as $f) {
            $name = basename($f);
            echo "<li><a href='/uploads/$name'>$name</a></li>";
        }
        echo "</ul>";
        break;

    default:
        echo "<h2>Welcome</h2><p>Document Portal v1.0</p>";
}
echo "</body></html>";
?>
