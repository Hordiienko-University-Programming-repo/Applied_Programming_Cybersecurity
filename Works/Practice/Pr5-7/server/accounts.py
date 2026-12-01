import argparse
import os
import re
import sqlite3
import bcrypt

from pathlib import Path
from getpass import getpass
from contextlib import closing

DB_PATH = Path(__file__).resolve().parent / "data" / "users.sqlite3"


def open_db():
    DB_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(DB_PATH.parent, 0o700)

    conn = sqlite3.connect(DB_PATH)
    os.chmod(DB_PATH, 0o600)
    conn.row_factory = sqlite3.Row

    return conn


def init_db():
    with closing(open_db()) as conn, conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
                    CHECK (role IN ('user', 'admin'))
            )
        """)


def create_user(username, password, role):
    username = username.strip().lower()

    if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
        raise ValueError("Некоректне ім'я користувача")

    if role not in ("user", "admin"):
        raise ValueError("Некоректна роль")

    password_bytes = password.encode("utf-8")

    if len(password) < 15 or len(password_bytes) > 72:
        raise ValueError("Пароль: мінімум 15 символів, максимум 72 байти")

    if "\x00" in password:
        raise ValueError("Некоректний пароль")

    password_hash = bcrypt.hashpw(
        password_bytes,
        bcrypt.gensalt(rounds=12)
    ).decode("ascii")

    init_db()

    with closing(open_db()) as conn, conn:
        conn.execute(
            """
            INSERT INTO users (username, password_hash, role)
            VALUES (?, ?, ?)
            """,
            (username, password_hash, role)
        )


def get_user(username):
    with closing(open_db()) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username.strip().lower(),)
        ).fetchone()

        return dict(row) if row else None


def verify_password(password, password_hash):
    data = password.encode("utf-8")

    if len(data) > 72 or "\x00" in password:
        return False

    try:
        return bcrypt.checkpw(data, password_hash.encode("ascii"))
    except ValueError:
        return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("username")
    parser.add_argument("--role", choices=["user", "admin"], required=True)

    args = parser.parse_args()

    password = getpass("Пароль: ")
    confirmation = getpass("Повтори пароль: ")

    if password != confirmation:
        raise SystemExit("Паролі не збігаються")

    try:
        create_user(args.username, password, args.role)
    except sqlite3.IntegrityError:
        raise SystemExit("Користувач уже існує") from None
    except ValueError as error:
        raise SystemExit(str(error)) from None

    print(f"Користувача {args.username} створено. Роль: {args.role}")


if __name__ == "__main__":
    main()
