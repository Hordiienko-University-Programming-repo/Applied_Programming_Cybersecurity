
from flask import Flask, request, render_template, redirect, make_response, session
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash
import os
import sqlite3

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "hardcoded-dev-secret")  # intentionally weak
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
csrf = CSRFProtect(app)
DB_PATH = os.environ.get("DB_PATH", "demo.sqlite3")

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
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = get_db()
        cur = conn.cursor()
        # Passwords stored in plaintext (intentionally bad)
        row = cur.execute("SELECT id, username, password FROM users WHERE username = ?", (username,)).fetchone()
        if row and check_password_hash(row["password"], password):
            session["user_id"] = row["id"]
            resp = make_response(redirect("/profile"))
            # Missing security flags intentionally
            return resp
        return render_template("login.html", error="Invalid credentials")
    return render_template("login.html")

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
