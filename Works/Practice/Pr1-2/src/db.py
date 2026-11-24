import os
import sqlite3
from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("DB_PATH", "demo.sqlite3")

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()

cur.executescript(
    """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        body TEXT NOT NULL
    );
    """
)

# Навчальні облікові записи.
demo_users = [
    ("alice", "alice123"),
    ("bob", "bob12345"),
]

for username, password in demo_users:
    row = cur.execute(
        "SELECT password FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if row is None:
        cur.execute(
            "INSERT INTO users(username, password) VALUES (?, ?)",
            (username, generate_password_hash(password, method="scrypt")),
        )
    elif row[0] == password:
        # Замінюємо старий відкритий пароль на хеш.
        cur.execute(
            "UPDATE users SET password = ? WHERE username = ?",
            (generate_password_hash(password, method="scrypt"), username),
        )

if cur.execute("SELECT COUNT(*) FROM posts").fetchone()[0] == 0:
    cur.executemany(
        "INSERT INTO posts(title, body) VALUES (?, ?)",
        [
            ("Welcome", "This is a demo post."),
            (
                "Security Tips",
                "Never trust user input. Use parameterized queries.",
            ),
        ],
    )

conn.commit()
conn.close()
print("Database ready")
