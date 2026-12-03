import argparse
from getpass import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import ssl

from protocol import ROOT, MAX_MSG, TIMEOUT, audit, receive, send, tls_fields

ACCOUNT = ROOT / "private" / "user.json"
ITERATIONS = 600_000


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS
    ).hex()


def init_user(name):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", name):
        raise ValueError("Некоректне ім’я користувача")
    if ACCOUNT.exists():
        raise FileExistsError("Обліковий запис уже створено")

    password = getpass("Новий пароль: ")
    if len(password) < 12 or len(password.encode("utf-8")) > 256:
        raise ValueError("Потрібно щонайменше 12 символів і не більше 256 байтів")
    if password != getpass("Повтори пароль: "):
        raise ValueError("Паролі не збігаються")

    salt = secrets.token_bytes(16)
    record = {
        "name": name,
        "salt": salt.hex(),
        "hash": password_hash(password, salt),
    }
    ACCOUNT.parent.mkdir(mode=0o700, exist_ok=True)
    with ACCOUNT.open("x", encoding="utf-8") as output:
        json.dump(record, output)
    print("Локальний обліковий запис створено")


def handle(conn, account, peer):
    auth = receive(conn)
    name, password = auth.get("user"), auth.get("password")
    valid = (
        auth.get("op") == "auth"
        and isinstance(name, str)
        and isinstance(password, str)
        and len(password.encode("utf-8")) <= 256
    )
    if valid:
        same_user = hmac.compare_digest(name.encode(), account["name"].encode())
        supplied = password_hash(password, bytes.fromhex(account["salt"]))
        valid = same_user and hmac.compare_digest(supplied, account["hash"])

    if not valid:
        audit("server", "auth.fail", peer=peer, code=401)
        send(conn, {"code": 401})
        return

    audit("server", "auth.ok", peer=peer, user=name, code=200)
    send(conn, {"code": 200})

    request = receive(conn)
    msg = request.get("msg")
    if request.get("op") != "echo" or not isinstance(msg, str):
        raise ValueError("Очікується повідомлення echo")

    data = msg.encode("utf-8")
    if not 1 <= len(data) <= MAX_MSG:
        raise ValueError("Некоректний розмір повідомлення")

    digest = hashlib.sha256(data).hexdigest()
    if request.get("sha256") != digest:
        audit("server", "data.bad_digest", peer=peer, code=422, bytes=len(data))
        send(conn, {"code": 422})
        return

    send(conn, {"code": 200, "echo": msg, "sha256": digest})
    audit("server", "data.ok", peer=peer, user=name, code=200, bytes=len(data))


def serve(host, port):
    account = json.loads(ACCOUNT.read_text(encoding="utf-8"))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(ROOT / "certs/server.crt", ROOT / "certs/server.key")

    with socket.create_server((host, port)) as listener:
        print("Сервер TLS слухає", listener.getsockname(), flush=True)
        while True:
            raw, addr = listener.accept()
            peer = addr[0]
            with raw:
                raw.settimeout(TIMEOUT)
                try:
                    conn = ctx.wrap_socket(raw, server_side=True)
                except OSError as error:
                    reason = getattr(error, "reason", None) or type(error).__name__
                    audit("server", "tls.fail", peer=peer, reason=reason)
                    continue

                with conn:
                    audit("server", "tls.ok", peer=peer, **tls_fields(conn))
                    try:
                        handle(conn, account, peer)
                    except (ValueError, RecursionError):
                        audit("server", "request.fail", peer=peer, code=400)
                        try:
                            send(conn, {"code": 400})
                        except OSError:
                            pass
                    except (OSError, EOFError) as error:
                        audit("server", "conn.fail", peer=peer, reason=type(error).__name__)
                    finally:
                        audit("server", "conn.closed", peer=peer)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--init-user", metavar="NAME")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9443)
    args = parser.parse_args()

    try:
        if args.init_user:
            init_user(args.init_user)
        else:
            serve(args.host, args.port)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Помилка: {error}\n")
    except KeyboardInterrupt:
        print("\nСервер зупинено")


if __name__ == "__main__":
    main()
