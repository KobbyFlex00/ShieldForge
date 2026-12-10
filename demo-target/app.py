"""ShieldForge demo target: a DELIBERATELY VULNERABLE student results portal.

Run it only on localhost or an isolated Docker network. It exists so ShieldForge has something
to scan (SQL injection, reflected XSS, insecure cookie, missing security headers).
"""
import secrets
import sqlite3

from flask import Flask, make_response, request

app = Flask(__name__)

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript(
    """
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
    INSERT INTO users (username, password, role) VALUES ('admin', 'admin123', 'admin'), ('student', 'student1', 'student');
    CREATE TABLE results (id INTEGER PRIMARY KEY, student_id INTEGER, course TEXT, grade TEXT);
    INSERT INTO results (student_id, course, grade) VALUES (2, 'Web Application Security', 'A'), (1, 'Admin Only', 'N/A');
    """
)

PAGE = "<html><body><h1>Student Results Portal</h1>{body}</body></html>"


@app.route("/")
def index():
    resp = make_response(PAGE.format(body='<a href="/login">Login</a> | <a href="/search?q=">Search courses</a>'))
    if "session" not in request.cookies:
        # VULNERABLE (CWE-614 / CWE-1004): anonymous session cookie without Secure, HttpOnly or SameSite
        resp.set_cookie("session", "anon-" + secrets.token_hex(8))
    return resp


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return PAGE.format(body='<form method="post"><input name="username"><input name="password" type="password">'
                                '<button>Login</button></form>')
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    # VULNERABLE (CWE-89): string concatenation into SQL
    query = "SELECT id, role FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    row = db.execute(query).fetchone()
    if not row:
        return PAGE.format(body="Invalid login"), 401
    resp = make_response(PAGE.format(body="Welcome, " + username))
    # VULNERABLE (CWE-614 / CWE-1004): no Secure, no HttpOnly, no SameSite
    resp.set_cookie("session", "uid-" + str(row[0]))
    return resp


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # VULNERABLE (CWE-79): reflected input, no output encoding
    return PAGE.format(body="<p>Results for " + q + "</p>")


@app.route("/results/<int:student_id>")
def results(student_id):
    # VULNERABLE (CWE-639, IDOR): no ownership check -- any student id is readable
    rows = db.execute("SELECT course, grade FROM results WHERE student_id = ?", (student_id,)).fetchall()
    return PAGE.format(body="<br>".join(f"{c}: {g}" for c, g in rows) or "No results")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
