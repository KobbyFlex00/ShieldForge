<?php
// Semgrep rule test fixture for php.yml (run: semgrep --test rules/). Never executed.
$id = $_GET['id'];
// ruleid: sf-php-sqli
$r = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
// ruleid: sf-php-sqli
$r = $pdo->query("SELECT * FROM users WHERE name = '" . $_POST['name'] . "'");
// ok: sf-php-sqli
$r = mysqli_query($conn, "SELECT * FROM users WHERE id = " . intval($id));
// ok: sf-php-sqli
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
// ruleid: sf-php-xss
echo "Hello " . $_GET['name'];
// ok: sf-php-xss
echo "Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
// ruleid: sf-php-command-injection
system("ping -c 1 " . $_GET['host']);
// ok: sf-php-command-injection
system("ping -c 1 " . escapeshellarg($_GET['host']));
// ruleid: sf-php-insecure-cookie
setcookie("session", $token);
// ruleid: sf-php-insecure-cookie
setcookie("session", $token, ['expires' => 0, 'httponly' => true]);
// ok: sf-php-insecure-cookie
setcookie("session", $token, ['expires' => 0, 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
// ok: sf-php-insecure-cookie
setcookie("session", $token, 0, "/", "", true, true);
// ruleid: sf-php-insecure-cookie
setcookie("session", $token, 0, "/", "", false, true);
// ok: sf-php-insecure-cookie
setcookie("session", $token, ['httponly' => true, 'secure' => true]);
