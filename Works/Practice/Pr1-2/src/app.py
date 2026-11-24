
from flask import Flask, request, render_template, redirect, make_response, session
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash
import os
import sqlite3
import logging
import time
from collections import deque
from threading import Lock

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
csrf = CSRFProtect(app)
DB_PATH = os.environ.get("DB_PATH", "demo.sqlite3")
app.logger.setLevel(logging.INFO)

failed_logins = {}
login_lock = Lock()
LOGIN_LIMIT = 5
LOGIN_WINDOW = 60

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/")
def index():
    return render_template("index.html")

@app.route("/echo")
def echo():
    msg = request.args.get("msg", "")
    return render_template("echo.html", msg=msg)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = get_db()

    try:
        rows = conn.execute(
            "SELECT id, title, body FROM posts "
            "WHERE title LIKE ? OR body LIKE ?",
            (f"%{q}%", f"%{q}%"),
        ).fetchall()
    finally:
        conn.close()

    return render_template("search.html", q=q, rows=rows)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    ip = request.remote_addr or "unknown"

    with login_lock:
        now = time.monotonic()

        # Прибираємо невдалі спроби, старші за одну хвилину.
        for address in list(failed_logins):
            attempts = failed_logins[address]
            while attempts and now - attempts[0] >= LOGIN_WINDOW:
                attempts.popleft()
            if not attempts:
                del failed_logins[address]

        attempts = failed_logins.get(ip)

        if attempts and len(attempts) >= LOGIN_LIMIT:
            app.logger.warning("login_blocked ip=%s", ip)
            return (
                render_template(
                    "login.html",
                    error="Too many failed attempts. Try again in one minute.",
                ),
                429,
            )

        conn = get_db()
        try:
            row = conn.execute(
                "SELECT id, password FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        finally:
            conn.close()

        if row and check_password_hash(row["password"], password):
            session.clear()
            session["user_id"] = row["id"]
            app.logger.info("login_success ip=%s user_id=%s", ip, row["id"])
            return redirect("/profile")

        failed_logins.setdefault(ip, deque()).append(time.monotonic())
        app.logger.warning("login_failed ip=%s", ip)

        return render_template(
            "login.html",
            error="Invalid credentials",
        ), 401


@app.route("/profile")
def profile():
    if "user_id" not in session:
        return redirect("/login")
    conn = get_db()
    cur = conn.cursor()
    user = cur.execute("SELECT id, username FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    return render_template("profile.html", user=user)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
