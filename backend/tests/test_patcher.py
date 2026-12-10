import ast
import sqlite3
import unittest

from sfcore.patcher import generate

DEMO = '''import secrets
import sqlite3

from flask import Flask, make_response, request

app = Flask(__name__)
db = sqlite3.connect(":memory:")


@app.route("/")
def index():
    resp = make_response("hi")
    resp.set_cookie("session", "anon-" + secrets.token_hex(8))
    return resp


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    query = "SELECT id, role FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    row = db.execute(query).fetchone()
    resp = make_response("Welcome, " + username)
    resp.set_cookie("session", "uid-" + str(row[0]), secure=False)
    return resp


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return PAGE.format(body="<p>Results for " + q + "</p>")


@app.route("/ping")
def ping():
    host = request.args["host"]
    os.system("ping -c 1 " + host)
    code = os.system(f"nslookup {host}")
    subprocess.run("traceroute " + host, shell=True, check=False)
    return "ok"
'''


def patched(cwe, line, src=DEMO, lang="PYTHON", path="app.py"):
    """Generate a patch, then rebuild the new file from the diff text alone (proves the diff is complete)."""
    p = generate(cwe, lang, path, src, line)
    if p is None:
        return None, None
    return "".join(_apply_unified(src.splitlines(keepends=True), p.diff)), p


def _apply_unified(old, diff):
    out, i = [], 0
    lines = diff.splitlines(keepends=True)[2:]
    import re
    for ln in lines:
        m = re.match(r"@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@", ln)
        if m:
            start = int(m.group(1)) - 1 if m.group(2) != "0" else int(m.group(1))
            out += old[i:start]
            i = start
        elif ln.startswith("-"):
            i += 1
        elif ln.startswith("+"):
            out.append(ln[1:])
        elif ln.startswith(" "):
            out.append(old[i])
            i += 1
    return out + old[i:]


def line_of(text, needle):
    return next(i for i, l in enumerate(text.splitlines(), 1) if needle in l)


class PythonPatchTests(unittest.TestCase):
    def test_sqli_parameterized_and_actually_safe(self):
        new, p = patched("CWE-89", line_of(DEMO, "db.execute(query)"))
        ast.parse(new)
        self.assertIn('query = "SELECT id, role FROM users WHERE username = ? AND password = ?"', new)
        self.assertIn("db.execute(query, (username, password)).fetchone()", new)
        self.assertTrue(p.diff.startswith("--- a/app.py\n+++ b/app.py\n"))
        # Run the patched query: the classic bypass no longer logs in.
        con = sqlite3.connect(":memory:")
        con.executescript("CREATE TABLE users (id INTEGER, role TEXT, username TEXT, password TEXT);"
                          "INSERT INTO users VALUES (1, 'admin', 'admin', 'secret');")
        sql = "SELECT id, role FROM users WHERE username = ? AND password = ?"
        self.assertIsNone(con.execute(sql, ("admin' --", "x")).fetchone())
        self.assertEqual(con.execute(sql, ("admin", "secret")).fetchone(), (1, "admin"))

    def test_sqli_inline_fstring_and_percent_styles(self):
        src = "import psycopg\ndef f(c, name, n):\n    c.execute(f\"SELECT * FROM t WHERE name = '{name}' AND pct LIKE '5%'\")\n" \
              "    c.execute(\"DELETE FROM t WHERE id = %s\" % n)\n"
        new, _ = patched("CWE-89", 3, src)
        self.assertIn("c.execute(\"SELECT * FROM t WHERE name = %s AND pct LIKE '5%%'\", (name,))", new)
        new, _ = patched("CWE-89", 4, src)
        self.assertIn('c.execute("DELETE FROM t WHERE id = %s", (n,))', new)

    def test_sqli_already_parameterized_or_constant_gives_no_patch(self):
        src = "def f(c, x):\n    c.execute('SELECT 1 WHERE a = ?', (x,))\n    c.execute('SELECT 1')\n"
        self.assertIsNone(generate("CWE-89", "PYTHON", "a.py", src, 2))
        self.assertIsNone(generate("CWE-89", "PYTHON", "a.py", src, 3))

    def test_xss_escapes_only_user_input(self):
        new, p = patched("CWE-79", line_of(DEMO, "Results for"))
        ast.parse(new)
        self.assertIn('return PAGE.format(body="<p>Results for " + html.escape(q) + "</p>")', new)
        self.assertIn("import html\n", new)
        new, _ = patched("CWE-79", line_of(DEMO, "Welcome, "))
        self.assertIn('make_response("Welcome, " + html.escape(username))', new)
        self.assertEqual(new.count("import html"), 1)

    def test_xss_nothing_tainted_gives_no_patch(self):
        self.assertIsNone(generate("CWE-79", "PYTHON", "app.py", DEMO, line_of(DEMO, 'make_response("hi")')))

    def test_cookie_flags_added_or_fixed(self):
        new, _ = patched("CWE-614", line_of(DEMO, '"anon-"'))
        self.assertIn('resp.set_cookie("session", "anon-" + secrets.token_hex(8), secure=True, httponly=True, samesite="Lax")', new)
        new, _ = patched("CWE-1004", line_of(DEMO, '"uid-"'))
        self.assertIn('resp.set_cookie("session", "uid-" + str(row[0]), secure=True, httponly=True, samesite="Lax")', new)
        ok = 'r.set_cookie("s", v, secure=settings.SECURE, httponly=True, samesite="Strict")\n'
        self.assertIsNone(generate("CWE-614", "PYTHON", "a.py", ok, 1))

    def test_command_injection(self):
        new, _ = patched("CWE-78", line_of(DEMO, 'os.system("ping'))
        ast.parse(new)
        self.assertIn('    subprocess.run(["ping", "-c", "1", host], check=False)\n', new)
        self.assertIn("import subprocess\n", new)
        new, _ = patched("CWE-78", line_of(DEMO, "nslookup"))
        self.assertIn('code = subprocess.run(["nslookup", host], check=False).returncode', new)
        new, _ = patched("CWE-78", line_of(DEMO, "traceroute"))
        self.assertIn('subprocess.run(["traceroute", host], check=False)', new)
        self.assertNotIn("shell=True", new.split("traceroute")[1].split("\n")[0])
        glued = "import os\ndef f(h):\n    os.system('ping --host=' + h)\n"
        self.assertIsNone(generate("CWE-78", "PYTHON", "a.py", glued, 3))

    def test_out_of_scope_and_broken_input(self):
        self.assertIsNone(generate("CWE-284", "PYTHON", "a.py", DEMO, 5))
        self.assertIsNone(generate("CWE-89", "JAVA", "a.java", DEMO, 5))
        self.assertIsNone(generate("CWE-89", "PYTHON", "a.py", "def broken(:\n", 1))
        self.assertIsNone(generate("CWE-89", "PYTHON", "a.py", DEMO, 9999))


PHP = """<?php
$id = $_GET['id'];
$sql = "SELECT * FROM users WHERE id = '" . $id . "'";
$result = mysqli_query($conn, $sql);
$rows = $pdo->query("SELECT * FROM posts WHERE author = '" . $_POST['name'] . "' LIMIT 5");
echo "Hello " . $_GET['name'] . " and " . $id;
    system("ping -c 1 " . $_GET['host']);
setcookie("session", $token);
setcookie("theme", $t, ['expires' => 0, 'httponly' => true]);
echo "Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
"""


class PhpPatchTests(unittest.TestCase):
    def test_mysqli_prepared_statement_from_earlier_sql_variable(self):
        new, _ = patched("CWE-89", 4, PHP, "PHP", "index.php")
        self.assertNotIn("$sql = ", new)
        self.assertIn('$stmt = mysqli_prepare($conn, "SELECT * FROM users WHERE id = ?");\n'
                      'mysqli_stmt_bind_param($stmt, "s", $id);\n'
                      'mysqli_stmt_execute($stmt);\n'
                      '$result = mysqli_stmt_get_result($stmt);\n', new)

    def test_pdo_prepared_statement(self):
        new, _ = patched("CWE-89", 5, PHP, "PHP")
        self.assertIn('$stmt = $pdo->prepare("SELECT * FROM posts WHERE author = ? LIMIT 5");\n'
                      "$stmt->execute([$_POST['name']]);\n$rows = $stmt;\n", new)

    def test_echo_and_system_wrapping(self):
        new, _ = patched("CWE-79", 6, PHP, "PHP")
        self.assertIn("echo \"Hello \" . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') . \" and \" . "
                      "htmlspecialchars($id, ENT_QUOTES, 'UTF-8');", new)
        self.assertIsNone(generate("CWE-79", "PHP", "a.php", PHP, 10))  # already encoded
        new, _ = patched("CWE-78", 7, PHP, "PHP")
        self.assertIn("    system(\"ping -c 1 \" . escapeshellarg($_GET['host']));", new)

    def test_cookies(self):
        new, _ = patched("CWE-614", 8, PHP, "PHP")
        self.assertIn("setcookie(\"session\", $token, ['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);", new)
        new, _ = patched("CWE-614", 9, PHP, "PHP")
        self.assertIn("setcookie(\"theme\", $t, ['expires' => 0, 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);", new)

    def test_unsupported_php_shapes(self):
        self.assertIsNone(generate("CWE-89", "PHP", "a.php", '<?php\n$r = mysqli_query($c, "SELECT $id");\n', 2))
        self.assertIsNone(generate("CWE-614", "PHP", "a.php", '<?php\nsetcookie("a", $b, 0, "/", "", false);\n', 2))


if __name__ == "__main__":
    unittest.main()
