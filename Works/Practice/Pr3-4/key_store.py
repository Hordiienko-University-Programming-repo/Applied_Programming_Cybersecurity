import secrets
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.exceptions import InvalidTag

def generate_aes_key(bits=256):
    if bits not in (128, 192, 256):
        raise ValueError("Ключ AES повинен мати 128, 192 або 256 біт")

    return secrets.token_bytes(bits // 8)


def derive_storage_key(password, salt):
    if not password:
        raise ValueError("Пароль не може бути порожнім")

    if len(salt) != 16:
        raise ValueError("Сіль повинна містити 16 байтів")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=1_200_000,
    )

    return kdf.derive(password.encode("utf-8"))
def save_aes_key(path, key, password):
    if len(key) not in (16, 24, 32):
        raise ValueError("Неправильна довжина AES-ключа")

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    storage_key = derive_storage_key(password, salt)

    header = b"KST1" + salt + nonce
    encrypted_key = AESGCM(storage_key).encrypt(
        nonce, key, header
    )

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(fd, "wb") as file:
        file.write(header + encrypted_key)
def load_aes_key(path, password):
    with open(path, "rb") as file:
        data = file.read(81)

    if len(data) not in (64, 72, 80):
        raise ValueError("Неправильний розмір файлу ключа")

    if data[:4] != b"KST1":
        raise ValueError("Невідомий формат файлу ключа")

    salt = data[4:20]
    nonce = data[20:32]
    header = data[:32]
    encrypted_key = data[32:]

    storage_key = derive_storage_key(password, salt)

    try:
        return AESGCM(storage_key).decrypt(
            nonce, encrypted_key, header
        )
    except InvalidTag:
        raise ValueError(
            "Неправильний пароль або файл ключа пошкоджено"
        ) from None
