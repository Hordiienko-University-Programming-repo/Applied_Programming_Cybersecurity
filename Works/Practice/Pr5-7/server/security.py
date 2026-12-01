import time
import secrets
import bcrypt
import jwt

from pathlib import Path
from server.accounts import get_user, verify_password

KEY_PATH = Path(__file__).resolve().parent / "data" / "jwt.key"
JWT_KEY = KEY_PATH.read_bytes()

if len(JWT_KEY) != 32:
    raise RuntimeError("Некоректний JWT-ключ")

JWT_ALG = "HS256"
JWT_TTL = 900
JWT_ISSUER = "SecureNetApp"
JWT_AUDIENCE = "SecureNetClient"

DUMMY_HASH = bcrypt.hashpw(
    secrets.token_hex(24).encode(),
    bcrypt.gensalt(rounds=12)
).decode("ascii")


def authenticate(username, password):
    user = get_user(username)

    password_hash = user["password_hash"] if user else DUMMY_HASH
    valid = verify_password(password, password_hash)

    return user if user and valid else None


def create_token(username, mfa=False):
    now = int(time.time())

    payload = {
        "sub": username,
        "iat": now,
        "exp": now + JWT_TTL,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "mfa": mfa
    }

    return jwt.encode(payload, JWT_KEY, algorithm=JWT_ALG)

def decode_token(token):
    return jwt.decode(
        token,
        JWT_KEY,
        algorithms=[JWT_ALG],
        issuer=JWT_ISSUER,
        audience=JWT_AUDIENCE,
        options={
            "require": ["sub", "iat", "exp", "iss", "aud"]
        }
    )
