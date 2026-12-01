import argparse
import re
import time
from contextlib import closing
from getpass import getpass

import pyotp

from server.accounts import (
    open_db, init_db, get_user, verify_password
)


def init_mfa():
    with closing(open_db()) as conn, conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS mfa (
                username TEXT PRIMARY KEY,
                secret TEXT NOT NULL,
                last_step INTEGER NOT NULL
            )
        """)


def mfa_enabled(username):
    with closing(open_db()) as conn:
        row = conn.execute(
            "SELECT 1 FROM mfa WHERE username = ?",
            (username,)
        ).fetchone()

        return row is not None


def valid_otp(secret, code, now):
    if not code or not re.fullmatch(r"[0-9]{6}", code):
        return False

    return pyotp.TOTP(secret).verify(
        code, for_time=now, valid_window=0
    )


def verify_login_otp(username, code):
    with closing(open_db()) as conn, conn:
        row = conn.execute(
            "SELECT secret FROM mfa WHERE username = ?",
            (username,)
        ).fetchone()

        if row is None:
            return True, False

        now = int(time.time())

        if not valid_otp(row["secret"], code, now):
            return False, True

        step = now // 30

        result = conn.execute(
            """
            UPDATE mfa
            SET last_step = ?
            WHERE username = ? AND last_step < ?
            """,
            (step, username, step)
        )

        return result.rowcount == 1, True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("username")
    args = parser.parse_args()

    init_db()
    init_mfa()

    username = args.username.strip().lower()
    user = get_user(username)

    if not user:
        raise SystemExit("Користувача не знайдено")

    if mfa_enabled(username):
        raise SystemExit("MFA вже підключено")

    password = getpass("Пароль: ")

    if not verify_password(password, user["password_hash"]):
        raise SystemExit("Неправильний пароль")

    secret = pyotp.random_base32()

    print("Додай обліковий запис в Authenticator")
    print("Назва:", f"SecureNetApp:{username}")
    print("Тип: TOTP")
    print("Секретний ключ:", secret)

    code = getpass("Поточний OTP: ")
    now = int(time.time())

    if not valid_otp(secret, code, now):
        raise SystemExit("Некоректний OTP")

    with closing(open_db()) as conn, conn:
        conn.execute(
            """
            INSERT INTO mfa (username, secret, last_step)
            VALUES (?, ?, ?)
            """,
            (username, secret, now // 30)
        )

    print("Двофакторну автентифікацію підключено")


if __name__ == "__main__":
    main()
