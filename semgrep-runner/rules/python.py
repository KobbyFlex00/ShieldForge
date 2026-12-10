# Semgrep rule test fixture for python.yml (run: semgrep --test rules/). Never executed.
import os
import shlex
import subprocess

from flask import Flask, escape, jsonify, make_response, render_template, request

app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    # ruleid: sf-python-sqli
    row = db.execute(query).fetchone()
    # ok: sf-python-sqli
    db.execute("SELECT * FROM users WHERE name = ?", (username,))
    # ok: sf-python-sqli
    db.execute("SELECT * FROM t WHERE id = " + str(int(request.args["id"])))
    resp = make_response("ok")
    # ruleid: sf-python-insecure-cookie
    resp.set_cookie("session", "x")
    # ok: sf-python-insecure-cookie
    resp.set_cookie("session", "x", secure=True, httponly=True, samesite="Lax")
    # ok: sf-python-insecure-cookie
    resp.set_cookie("refresh", "x", httponly=True, secure=settings.COOKIE_SECURE, samesite="Strict")
    # ruleid: sf-python-insecure-cookie
    resp.set_cookie("session", "x", secure=False, httponly=True)
    # ruleid: sf-python-insecure-cookie
    resp.set_cookie("session", "x", secure=True)
    # ruleid: sf-python-xss
    return "Welcome, " + username


@app.route("/search")
def search():
    q = request.args.get("q", "")
    if q == "json":
        # ok: sf-python-xss
        return jsonify(q=q)
    if q == "tpl":
        # ok: sf-python-xss
        return render_template("search.html", q=q)
    if q == "esc":
        # ok: sf-python-xss
        return "<p>" + escape(q) + "</p>", 200
    # ruleid: sf-python-xss
    return "<p>Results for " + q + "</p>", 200


@app.get("/ping")
def ping():
    host = request.args["host"]
    # ruleid: sf-python-command-injection
    os.system("ping -c 1 " + host)
    # ruleid: sf-python-command-injection
    subprocess.run("ping -c 1 " + host, shell=True)
    # ok: sf-python-command-injection
    subprocess.run(["ping", "-c", "1", host])
    # ok: sf-python-command-injection
    os.system("ping -c 1 " + shlex.quote(host))
    # ok: sf-python-xss
    return "done"


def django_view(request):
    name = request.GET["name"]
    # ruleid: sf-python-sqli
    User.objects.raw("SELECT * FROM auth_user WHERE username = '%s'" % name)
