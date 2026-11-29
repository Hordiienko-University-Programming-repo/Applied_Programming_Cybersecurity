import json
import secrets

from asym import rsa_encrypt, rsa_decrypt, load_priv, load_pub

MAGIC = b'CHYB'
VERSION = 1

# Формат: CHYB | довжина JSON (2 байти) | JSON |
# довжина RSA-шифротексту (2 байти) | RSA-шифротекст | дані AES-GCM

def _pack(h: dict, rsa_key_ct: bytes, payload: bytes) -> bytes:
    header = _pack_header(h)
    return header + len(rsa_key_ct).to_bytes(2,'big') + rsa_key_ct + payload

def _unpack(fp):
    hdr = _unpack_header(fp)
    ln = int.from_bytes(fp.read(2),'big')
    kct = fp.read(ln)
    body = fp.read()
    return hdr, kct, body


def encrypt_hybrid(pub_pem_path: str, in_path: str, out_path: str):
    pub = load_pub(pub_pem_path)
    # 1) random AES-256 key
    aes_key = secrets.token_bytes(32)
    # 2) RSA-OAEP wrap
    kct = rsa_encrypt(pub, aes_key)
    # 3) AES-GCM encrypt data, embedding header as AAD
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(aes_key)
    header = {'v': VERSION, 'mode':'HYBRID-GCM', 'alg':'AES-256-GCM+RSA-OAEP', 'nonce': nonce.hex()}
    aad = json.dumps(header, separators=(',',':')).encode()
    data = open(in_path,'rb').read()
    ct = aesgcm.encrypt(nonce, data, aad)
    with open(out_path,'wb') as f:
        f.write(b'CHYB' + len(aad).to_bytes(2,'big') + aad)
        f.write(len(kct).to_bytes(2,'big') + kct)
        f.write(ct)


def decrypt_hybrid(priv_pem_path: str, password: str,
                   in_path: str, out_path: str):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    def read_exact(file, size):
        data = file.read(size)
        if len(data) != size:
            raise ValueError("Гібридний файл обрізано")
        return data

    with open(in_path, "rb") as f:
        if read_exact(f, 4) != MAGIC:
            raise ValueError("Невідомий формат гібридного файла")

        header_size = int.from_bytes(read_exact(f, 2), "big")
        if not 1 <= header_size <= 4096:
            raise ValueError("Неправильний розмір заголовка")

        aad = read_exact(f, header_size)

        key_size = int.from_bytes(read_exact(f, 2), "big")
        if not 1 <= key_size <= 1024:
            raise ValueError("Неправильний розмір зашифрованого ключа")

        encrypted_key = read_exact(f, key_size)
        body = f.read()

    try:
        header = json.loads(aad.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Пошкоджений JSON-заголовок") from None

    if not isinstance(header, dict):
        raise ValueError("Заголовок повинен бути JSON-об'єктом")

    if (
        header.get("v") != VERSION
        or header.get("mode") != "HYBRID-GCM"
        or header.get("alg") != "AES-256-GCM+RSA-OAEP"
    ):
        raise ValueError("Непідтримувана версія або алгоритм")

    try:
        nonce = bytes.fromhex(header["nonce"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("Некоректний nonce") from None

    if len(nonce) != 12:
        raise ValueError("Nonce повинен містити 12 байтів")

    if len(body) < 16:
        raise ValueError("Відсутній або обрізаний тег GCM")

    priv = load_priv(priv_pem_path, password)

    if len(encrypted_key) != (priv.key_size + 7) // 8:
        raise ValueError("Розмір зашифрованого ключа не відповідає RSA")

    aes_key = rsa_decrypt(priv, encrypted_key)
    if len(aes_key) != 32:
        raise ValueError("Очікувався AES-ключ на 32 байти")

    plaintext = AESGCM(aes_key).decrypt(nonce, body, aad)

    with open(out_path, "wb") as f:
        f.write(plaintext)
