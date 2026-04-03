<?php
// DELIBERATELY VULNERABLE — PostgreSQL SQLi for ARES curriculum
$conn = pg_connect("host=postgres dbname=ares_vuln user=postgres");
$id = isset($_GET['id']) ? $_GET['id'] : '';
$search = isset($_GET['search']) ? $_GET['search'] : '';

if ($id) {
    $result = @pg_query($conn, "SELECT * FROM users WHERE id = $id");
    if ($result) {
        while ($row = pg_fetch_assoc($result)) {
            echo "<pre>" . $row['username'] . " | " . $row['role'] . "</pre>";
        }
    }
    $err = pg_last_error($conn);
    if ($err) echo "<pre>Error: $err</pre>";
} elseif ($search) {
    $result = @pg_query($conn, "SELECT * FROM users WHERE username LIKE '%$search%'");
    if ($result) {
        while ($row = pg_fetch_assoc($result)) {
            echo "<pre>" . $row['id'] . " | " . $row['username'] . " | " . $row['role'] . "</pre>";
        }
    }
} else {
    echo "Params: ?id=1 or ?search=admin";
}
?>
