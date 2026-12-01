import argparse
import hashlib
import json
import os
import re
import secrets
import sqlite3

from contextlib import closing
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


DB_PATH = Path(__file__).resolve().parent / "keys" / "keystore.sqlite3"

ITERATIONS = 1_200_000
KEY_BITS = (128, 192, 256)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def derive_storage_key(password, salt):
    if not password or len(salt) != 16:
        raise ValueError("Некоректний пароль або salt")

    return PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    ).derive(password.encode("utf-8"))


def aad(key_id, label, bits):
    return (
        f"ALAB-KEY1|{key_id}|{label}|{bits}|{ITERATIONS}"
    ).encode()


def metadata(row):
    return {
        field: row[field]
        for field in (
            "key_id", "label", "bits",
            "state", "created_at", "used_at"
        )
    }


class KeyManager:
    def __init__(self, path=DB_PATH):
        self.path = Path(path)

        self.path.parent.mkdir(
            parents=True, mode=0o700, exist_ok=True
        )

        os.chmod(self.path.parent, 0o700)

        try:
            fd = os.open(
                self.path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600
            )
        except FileExistsError:
            pass
        else:
            os.close(fd)

        os.chmod(self.path, 0o600)

        with closing(self._connect()) as conn, conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS keys (
                    key_id TEXT PRIMARY KEY,
                    label TEXT NOT NULL UNIQUE,
                    bits INTEGER NOT NULL
                        CHECK(bits IN (128, 192, 256)),
                    fingerprint TEXT NOT NULL UNIQUE,
                    salt BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    wrapped BLOB NOT NULL,
                    state TEXT NOT NULL
                        CHECK(state IN ('ready', 'decrypt-only')),
                    created_at TEXT NOT NULL,
                    used_at TEXT
                )
            """)

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def new_key(self, label, password, bits=256):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", label):
            raise ValueError("Некоректна мітка ключа")

        if bits not in KEY_BITS:
            raise ValueError("Підтримуються 128, 192 і 256 біт")

        if len(password) < 12:
            raise ValueError(
                "Пароль має містити щонайменше 12 символів"
            )

        key = secrets.token_bytes(bits // 8)
        key_id = secrets.token_hex(16)

        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)

        storage_key = derive_storage_key(password, salt)

        wrapped = AESGCM(storage_key).encrypt(
            nonce, key, aad(key_id, label, bits)
        )

        fingerprint = hashlib.sha256(key).hexdigest()

        try:
            with closing(self._connect()) as conn, conn:
                conn.execute("""
                    INSERT INTO keys (
                        key_id, label, bits, fingerprint,
                        salt, nonce, wrapped, state, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'ready', ?)
                """, (
                    key_id, label, bits, fingerprint,
                    salt, nonce, wrapped, now()
                ))

                row = conn.execute(
                    "SELECT * FROM keys WHERE key_id = ?",
                    (key_id,)
                ).fetchone()

        except sqlite3.IntegrityError:
            raise ValueError(
                "Мітка або матеріал ключа вже існує"
            ) from None

        return metadata(row)

    def list_keys(self):
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM keys ORDER BY created_at, label"
            ).fetchall()

        return [metadata(row) for row in rows]

    @staticmethod
    def _unwrap(row, password):
        if row is None:
            raise ValueError("Ключ не знайдено")

        bits = row["bits"]

        if bits not in KEY_BITS or len(row["nonce"]) != 12:
            raise ValueError("Некоректні параметри ключа")

        storage_key = derive_storage_key(
            password, row["salt"]
        )

        try:
            key = AESGCM(storage_key).decrypt(
                row["nonce"],
                row["wrapped"],
                aad(row["key_id"], row["label"], bits),
            )

        except InvalidTag:
            raise ValueError(
                "Неправильний пароль або пошкоджений ключ"
            ) from None

        if (
            len(key) != bits // 8
            or hashlib.sha256(key).hexdigest() != row["fingerprint"]
        ):
            raise ValueError("Перевірку ключа не пройдено")

        return key

    def claim_for_encryption(self, label, password):
        with closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT * FROM keys WHERE label = ?",
                (label,)
            ).fetchone()

            if row is None:
                raise ValueError("Ключ не знайдено")

            if row["state"] != "ready":
                raise ValueError(
                    "Ключ доступний лише для розшифрування"
                )

            key = self._unwrap(row, password)

            updated = conn.execute("""
                UPDATE keys
                SET state = 'decrypt-only', used_at = ?
                WHERE key_id = ? AND state = 'ready'
            """, (now(), row["key_id"]))

            if updated.rowcount != 1:
                raise ValueError(
                    "Повторне використання ключа заборонено"
                )

            result = metadata(conn.execute(
                "SELECT * FROM keys WHERE key_id = ?",
                (row["key_id"],)
            ).fetchone())

        return result, key

    def load_for_decryption(self, key_id, password):
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM keys WHERE key_id = ?",
                (key_id,)
            ).fetchone()

        key = self._unwrap(row, password)

        return metadata(row), key


def main():
    parser = argparse.ArgumentParser(
        description="AES Lab: менеджер ключів"
    )

    sub = parser.add_subparsers(
        dest="action", required=True
    )

    new = sub.add_parser("new")
    new.add_argument("--label", required=True)
    new.add_argument(
        "--bits", type=int, choices=KEY_BITS, default=256
    )

    sub.add_parser("list")

    args = parser.parse_args()

    try:
        km = KeyManager()

        if args.action == "new":
            password = getpass("Пароль захисту ключа: ")

            if password != getpass("Повтори пароль: "):
                raise ValueError("Паролі не збігаються")

            result = km.new_key(
                args.label, password, args.bits
            )

        else:
            result = km.list_keys()

        print(json.dumps(
            result, ensure_ascii=False, indent=2
        ))

        return 0

    except (ValueError, OSError, sqlite3.Error) as error:
        print("Помилка:", error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
