"""Seed data for the remediation_templates table (Doc 05). Loaded by `manage.py seed_templates`."""

TEMPLATES = [
    {
        "cwe_id": "CWE-89", "language": "PHP", "title": "Use prepared statements (PDO)",
        "vulnerable_pattern": "$conn->query(\"SELECT * FROM users WHERE name = '\" . $_POST['name'] . \"'\");",
        "secure_template": "$stmt = $pdo->prepare('SELECT * FROM users WHERE name = :name');\n$stmt->execute([':name' => $_POST['name']]);",
        "explanation": "User input is sent as a bound parameter, never concatenated into SQL.",
    },
    {
        "cwe_id": "CWE-89", "language": "PYTHON", "title": "Use parameterized queries",
        "vulnerable_pattern": "cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")",
        "secure_template": "cursor.execute(\"SELECT * FROM users WHERE name = ?\", (name,))  # %s with psycopg",
        "explanation": "The driver binds the value; the SQL text stays constant. With the Django ORM use filter(name=name).",
    },
    {
        "cwe_id": "CWE-79", "language": "PHP", "title": "Encode output",
        "vulnerable_pattern": "echo $_GET['q'];",
        "secure_template": "echo htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');",
        "explanation": "Output encoding neutralizes HTML metacharacters in the response context.",
    },
    {
        "cwe_id": "CWE-79", "language": "PYTHON", "title": "Escape output / use autoescaping templates",
        "vulnerable_pattern": "return \"<p>Results for \" + q + \"</p>\"",
        "secure_template": "from markupsafe import escape\nreturn \"<p>Results for \" + str(escape(q)) + \"</p>\"",
        "explanation": "Prefer Jinja2/Django templates with autoescaping enabled; escape manually only when building strings.",
    },
    {
        "cwe_id": "CWE-78", "language": "PHP", "title": "Validate input and escape shell arguments",
        "vulnerable_pattern": "system(\"ping -c 1 \" . $_GET['host']);",
        "secure_template": "$host = filter_var($_GET['host'], FILTER_VALIDATE_IP);\nif ($host === false) { http_response_code(400); exit; }\nsystem('ping -c 1 ' . escapeshellarg($host));",
        "explanation": "Allowlist-validate the value, then escape it. Avoid the shell entirely where possible.",
    },
    {
        "cwe_id": "CWE-78", "language": "PYTHON", "title": "Avoid the shell; pass an argument list",
        "vulnerable_pattern": "os.system(\"ping -c 1 \" + host)",
        "secure_template": "import ipaddress, subprocess\nipaddress.ip_address(host)  # raises ValueError on bad input\nsubprocess.run([\"ping\", \"-c\", \"1\", host], check=True)",
        "explanation": "No shell is involved, so metacharacters in the value have no special meaning.",
    },
    {
        "cwe_id": "CWE-614", "language": "PHP", "title": "Set Secure, HttpOnly and SameSite on cookies",
        "vulnerable_pattern": "setcookie('session', $id);",
        "secure_template": "setcookie('session', $id, ['secure' => true, 'httponly' => true, 'samesite' => 'Strict']);",
        "explanation": "Covers CWE-614 (Secure) and CWE-1004 (HttpOnly); SameSite limits cross-site sending.",
    },
    {
        "cwe_id": "CWE-614", "language": "PYTHON", "title": "Set Secure, HttpOnly and SameSite on cookies",
        "vulnerable_pattern": "resp.set_cookie('session', sid)",
        "secure_template": "resp.set_cookie('session', sid, secure=True, httponly=True, samesite='Strict')",
        "explanation": "Covers CWE-614 (Secure) and CWE-1004 (HttpOnly); SameSite limits cross-site sending.",
    },
]
