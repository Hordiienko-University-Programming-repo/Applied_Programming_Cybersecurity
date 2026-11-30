import os, json, struct, secrets
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from typing import Optional
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes, hmac as hmac_lib

MAGIC = b'CSYM'
VERSION = 1

CHUNK = 1024*1024

class SymKeyStore:
    def __init__(self, path='keystore.json'):
        self.path = path
        self.db = {'keys': []}
        if os.path.exists(path):
            self.db = json.load(open(path,'r',encoding='utf-8'))

    def new(self, label: str, bits: int = 256):
        key = secrets.token_bytes(bits//8)
        key_id = secrets.token_hex(8)
        meta = {'label': label, 'key_id': key_id, 'bits': bits, 'created': int(secrets.randbelow(2**31)), 'uses': 0}
        self.db['keys'].append(meta)
        self.save()
        # Ключ **не** зберігаємо у файлі; для демо повертаємо його виклику
        return meta, key

    def save(self):
        json.dump(self.db, open(self.path,'w',encoding='utf-8'), ensure_ascii=False, indent=2)


def _pack_header(h: dict) -> bytes:
    blob = json.dumps(h, separators=(',',':')).encode('utf-8')
    return MAGIC + struct.pack('>H', len(blob)) + blob

def _unpack_header(fp) -> dict:
    def read_exact(size):
        data = fp.read(size)
        if len(data) != size:
            raise ValueError("Симетричний файл обрізано")
        return data

    if read_exact(4) != MAGIC:
        raise ValueError("Невідомий формат симетричного файла")

    header_size = int.from_bytes(read_exact(2), "big")
    if not 1 <= header_size <= 4096:
        raise ValueError("Неправильний розмір заголовка")

    raw_header = read_exact(header_size)

    try:
        header = json.loads(raw_header.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("Пошкоджений JSON-заголовок") from None

    if not isinstance(header, dict):
        raise ValueError("Заголовок повинен бути JSON-об'єктом")

    mode = header.get("mode")
    version = header.get("v")

    if type(version) is not int:
        raise ValueError("Некоректна версія формату")

    if mode == "GCM" and version == 1:
        allowed_algorithms = {
            "AES-128-GCM", "AES-192-GCM", "AES-256-GCM"
        }
        hex_fields = {"nonce": 12}
    elif mode == "CBC-HMAC" and version == 2:
        allowed_algorithms = {
            "AES-128-CBC", "AES-192-CBC", "AES-256-CBC"
        }
        hex_fields = {"salt": 32, "iv": 16}

        if header.get("mac") != "HMAC-SHA256":
            raise ValueError("Непідтримуваний алгоритм HMAC")
    else:
        raise ValueError("Непідтримувана версія або режим")

    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or algorithm not in allowed_algorithms:
        raise ValueError("Непідтримуваний алгоритм AES")

    for name, expected_size in hex_fields.items():
        value = header.get(name)

        if not isinstance(value, str):
            raise ValueError(f"Відсутнє або некоректне поле {name}")

        try:
            decoded = bytes.fromhex(value)
        except ValueError:
            raise ValueError(f"Некоректне поле {name}") from None

        if len(decoded) != expected_size:
            raise ValueError(f"Неправильна довжина поля {name}")

    return header

def encrypt_gcm(in_path: str, out_path: str, key: bytes, aad: Optional[bytes]=None):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(key)
    h = {'v': VERSION, 'mode':'GCM', 'nonce': nonce.hex(), 'alg':'AES-%d-GCM'% (len(key)*8)}
    header = _pack_header(h)
    data = open(in_path,'rb').read()
    ct = aesgcm.encrypt(nonce, data, header if aad is None else aad)
    with open(out_path,'wb') as f:
        f.write(header)
        f.write(ct)


def decrypt_gcm(in_path: str, out_path: str, key: bytes, aad: Optional[bytes]=None):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    with open(in_path,'rb') as f:
        hdr = _unpack_header(f)
        data = f.read()
    nonce = bytes.fromhex(hdr['nonce'])
    aesgcm = AESGCM(key)
    pt = aesgcm.decrypt(nonce, data, _pack_header(hdr) if aad is None else aad)
    open(out_path,'wb').write(pt)

def derive_cbc_keys(key: bytes, salt: bytes):
    if len(key) not in (16, 24, 32):
        raise ValueError("Неправильна довжина AES-ключа")

    if len(salt) != 32:
        raise ValueError("Сіль для HKDF повинна містити 32 байти")

    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=len(key) + 32,
        salt=salt,
        info=b"CSYM-CBC-HMAC-v2",
    ).derive(key)

    enc_key = derived[:len(key)]
    mac_key = derived[len(key):]

    return enc_key, mac_key

def encrypt_cbc_hmac(in_path: str, out_path: str, key: bytes):
    salt = secrets.token_bytes(32)
    iv = secrets.token_bytes(16)
    enc_key, mac_key = derive_cbc_keys(key, salt)

    h = {
        "v": 2,
        "mode": "CBC-HMAC",
        "salt": salt.hex(),
        "iv": iv.hex(),
        "alg": f"AES-{len(enc_key) * 8}-CBC",
        "mac": "HMAC-SHA256",
    }
    header = _pack_header(h)

    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    enc = cipher.encryptor()
    padder = padding.PKCS7(128).padder()

    mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
    mac.update(header)

    with open(in_path, "rb") as fi, open(out_path, "wb") as fo:
        fo.write(header)

        while True:
            chunk = fi.read(CHUNK)
            if not chunk:
                break

            encrypted = enc.update(padder.update(chunk))
            fo.write(encrypted)
            mac.update(encrypted)

        encrypted = enc.update(padder.finalize()) + enc.finalize()
        fo.write(encrypted)
        mac.update(encrypted)

        fo.write(mac.finalize())


def decrypt_cbc_hmac(in_path: str, out_path: str, key: bytes):
    with open(in_path, "rb") as f:
        hdr = _unpack_header(f)
        header_size = f.tell()

        f.seek(0)
        header = f.read(header_size)
        body = f.read()

    if hdr.get("v") != 2 or hdr.get("mode") != "CBC-HMAC":
        raise ValueError("Непідтримуваний формат CBC-HMAC")

    salt = bytes.fromhex(hdr["salt"])
    iv = bytes.fromhex(hdr["iv"])

    if len(iv) != 16:
        raise ValueError("Неправильна довжина IV")

    if len(body) < 48:
        raise ValueError("Файл CBC-HMAC закороткий")

    encrypted = body[:-32]
    tag = body[-32:]

    if len(encrypted) % 16 != 0:
        raise ValueError("Неправильна довжина шифротексту")

    enc_key, mac_key = derive_cbc_keys(key, salt)

    mac = hmac_lib.HMAC(mac_key, hashes.SHA256())
    mac.update(header)
    mac.update(encrypted)
    mac.verify(tag)

    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(encrypted) + dec.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()

    with open(out_path, "wb") as f:
        f.write(plaintext)
