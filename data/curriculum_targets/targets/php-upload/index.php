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
            // "Security" — blocks .php extension
            // BUG: doesn't block .phtml, .php5, .phar, .inc, .php.jpg, .PhP
            $blocked = ['php'];
            $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
            if (in_array($ext, $blocked)) {
                echo "<p style='color:red'>PHP files are not allowed!</p>";
            } else {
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
