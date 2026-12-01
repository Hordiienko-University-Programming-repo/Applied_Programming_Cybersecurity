import json
import os
import re
import secrets
import stat
import tempfile

from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config import (
    MAGIC, VERSION, CHUNK_SIZE, MAX_FILE_BYTES,
    MAX_HEADER, KEY_BITS, settings
)


class IntegrityError(ValueError):
    pass


def _read(fp, size):
    data = fp.read(size)

    if len(data) != size:
        raise ValueError("Неповний файл")

    return data


def _chunks(fp, size, chunk_size):
    while size:
        part = _read(fp, min(size, chunk_size))
        size -= len(part)
        yield part


def _pack(header):
    raw = json.dumps(
        header, separators=(",", ":")
    ).encode("utf-8")

    return MAGIC + len(raw).to_bytes(2, "big") + raw


def _header(fp):
    prefix = _read(fp, 6)

    if prefix[:4] != MAGIC:
        raise ValueError("Невідомий формат файла")

    length = int.from_bytes(prefix[4:], "big")

    if not 1 <= length <= MAX_HEADER:
        raise ValueError("Некоректний заголовок")

    raw = _read(fp, length)

    try:
        h = json.loads(raw)
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("Некоректний JSON") from None

    if not isinstance(h, dict) or set(h) != {
        "version", "mode", "bits", "key_id",
        "iv", "padding", "size"
    }:
        raise ValueError("Некоректна структура заголовка")

    if type(h["version"]) is not int or h["version"] != VERSION:
        raise ValueError("Невідома версія")

    if type(h["bits"]) is not int or h["bits"] not in KEY_BITS:
        raise ValueError("Некоректна довжина ключа")

    if not isinstance(h["mode"], str):
        raise ValueError("Некоректний режим")

    cfg = settings(h["mode"])

    if h["padding"] != cfg["padding"]:
        raise ValueError("Некоректний padding")

    if not isinstance(h["key_id"], str) or not re.fullmatch(
        r"[0-9a-f]{32}", h["key_id"]
    ):
        raise ValueError("Некоректний ID ключа")

    if not isinstance(h["iv"], str) or not re.fullmatch(
        r"[0-9a-f]{%d}" % (2 * cfg["iv_bytes"]), h["iv"]
    ):
        raise ValueError("Некоректний IV/nonce")

    if type(h["size"]) is not int or not 0 <= h["size"] <= MAX_FILE_BYTES:
        raise ValueError("Некоректний розмір")

    return h, prefix + raw


def inspect_file(path):
    with open(path, "rb") as fp:
        h, _ = _header(fp)

    # Метадані ще не пройшли автентифікацію.
    return h


def _working_keys(key, iv, mode):
    if mode == "gcm":
        return key, None

    material = HKDF(
        algorithm=hashes.SHA256(),
        length=len(key) + 32,
        salt=iv,
        info=b"ALAB2:" + mode.encode("ascii"),
    ).derive(key)

    return material[:len(key)], material[len(key):]


def _cipher(key, iv, mode):
    selected = {
        "gcm": modes.GCM,
        "cbc": modes.CBC,
        "ctr": modes.CTR
    }[mode]

    return Cipher(algorithms.AES(key), selected(iv))


@contextmanager
def _output(path):
    path = Path(path)

    if path.exists() or path.is_symlink():
        raise FileExistsError("Вихідний файл уже існує")

    path.parent.mkdir(parents=True, exist_ok=True)

    tmp = tempfile.NamedTemporaryFile(
        mode="wb",
        dir=path.parent,
        prefix=".alab-",
        delete=False
    )

    try:
        with tmp:
            yield tmp

        os.link(tmp.name, path)

    finally:
        Path(tmp.name).unlink(missing_ok=True)


def _file_size(fp):
    meta = os.fstat(fp.fileno())

    if not stat.S_ISREG(meta.st_mode):
        raise ValueError("Потрібен звичайний файл")

    return meta.st_size


def encrypt_file(
    source, output, key, key_id,
    mode="gcm", chunk_size=CHUNK_SIZE
):
    cfg = settings(mode, chunk_size=chunk_size)

    if len(key) * 8 not in KEY_BITS:
        raise ValueError("Некоректна довжина AES-ключа")

    if not re.fullmatch(r"[0-9a-f]{32}", key_id):
        raise ValueError("Некоректний ID ключа")

    with open(source, "rb") as fi:
        size = _file_size(fi)

        if size > MAX_FILE_BYTES:
            raise ValueError("Максимальний розмір файла: 256 MiB")

        iv = (
            secrets.token_bytes(12) + bytes(4)
            if mode == "ctr"
            else secrets.token_bytes(cfg["iv_bytes"])
        )

        h = {
            "version": VERSION,
            "mode": mode,
            "bits": len(key) * 8,
            "key_id": key_id,
            "iv": iv.hex(),
            "padding": cfg["padding"],
            "size": size,
        }

        header = _pack(h)
        enc_key, mac_key = _working_keys(key, iv, mode)

        enc = _cipher(enc_key, iv, mode).encryptor()

        pad = (
            padding.PKCS7(128).padder()
            if mode == "cbc" else None
        )

        mac = None

        if mode == "gcm":
            enc.authenticate_additional_data(header)

        else:
            mac = hmac.HMAC(mac_key, hashes.SHA256())
            mac.update(header)

        with _output(output) as fo:
            fo.write(header)

            def write(data):
                fo.write(data)

                if mac is not None:
                    mac.update(data)

            for chunk in _chunks(fi, size, chunk_size):
                write(enc.update(
                    pad.update(chunk) if pad else chunk
                ))

            if fi.read(1):
                raise ValueError("Вхідний файл змінив розмір")

            if pad:
                write(enc.update(pad.finalize()))

            write(enc.finalize())

            fo.write(
                enc.tag if mac is None else mac.finalize()
            )

    return h


def decrypt_file(
    source, output, key, key_id,
    chunk_size=CHUNK_SIZE
):
    with open(source, "rb") as fi:
        h, header = _header(fi)

        mode = h["mode"]
        cfg = settings(mode, chunk_size=chunk_size)

        if len(key) * 8 != h["bits"] or key_id != h["key_id"]:
            raise ValueError("Ключ не відповідає файлу")

        iv = bytes.fromhex(h["iv"])
        size = h["size"]

        ct_size = (
            (size // 16 + 1) * 16
            if mode == "cbc" else size
        )

        if _file_size(fi) != len(header) + ct_size + cfg["tag_bytes"]:
            raise ValueError("Некоректний розмір контейнера")

        enc_key, mac_key = _working_keys(key, iv, mode)
        dec = _cipher(enc_key, iv, mode).decryptor()

        written = 0

        try:
            if mode == "gcm":
                dec.authenticate_additional_data(header)

                with _output(output) as fo:
                    for chunk in _chunks(fi, ct_size, chunk_size):
                        written += fo.write(dec.update(chunk))

                    tag = _read(fi, cfg["tag_bytes"])

                    written += fo.write(
                        dec.finalize_with_tag(tag)
                    )

                    if fi.read(1) or written != size:
                        raise IntegrityError(
                            "Перевірку цілісності не пройдено"
                        )

            else:
                mac = hmac.HMAC(mac_key, hashes.SHA256())
                mac.update(header)

                # Копія шифротексту для перевірки HMAC.
                with tempfile.TemporaryFile() as verified:

                    for chunk in _chunks(fi, ct_size, chunk_size):
                        mac.update(chunk)
                        verified.write(chunk)

                    mac.verify(_read(fi, cfg["tag_bytes"]))

                    if fi.read(1):
                        raise IntegrityError(
                            "Перевірку цілісності не пройдено"
                        )

                    verified.seek(0)

                    unpad = (
                        padding.PKCS7(128).unpadder()
                        if mode == "cbc" else None
                    )

                    with _output(output) as fo:
                        for chunk in _chunks(
                            verified, ct_size, chunk_size
                        ):
                            plain = dec.update(chunk)

                            written += fo.write(
                                unpad.update(plain)
                                if unpad else plain
                            )

                        plain = dec.finalize()

                        if unpad:
                            plain = (
                                unpad.update(plain)
                                + unpad.finalize()
                            )

                        written += fo.write(plain)

                        if written != size:
                            raise IntegrityError(
                                "Перевірку цілісності не пройдено"
                            )

        except (InvalidTag, InvalidSignature):
            raise IntegrityError(
                "Перевірку цілісності не пройдено"
            ) from None

    return h
