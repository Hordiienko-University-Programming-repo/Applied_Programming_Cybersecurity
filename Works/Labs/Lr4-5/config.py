MAGIC = b"ALAB"
VERSION = 2

BLOCK_BITS = 128
KEY_BITS = (128, 192, 256)

CHUNK_SIZE = 1024 * 1024
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_HEADER = 2048

PROFILES = {
    "gcm": (12, "none", 16),
    "cbc": (16, "pkcs7", 32),
    "ctr": (16, "none", 32),
}


def settings(
    mode, block_bits=128, iv_bytes=None,
    padding=None, chunk_size=CHUNK_SIZE
):
    if mode not in PROFILES:
        raise ValueError("Непідтримуваний режим")

    expected_iv, expected_pad, tag_bytes = PROFILES[mode]

    if block_bits != BLOCK_BITS:
        raise ValueError("Розмір блока AES завжди 128 біт")

    if iv_bytes is not None and iv_bytes != expected_iv:
        raise ValueError("Неправильна довжина IV/nonce")

    if padding is not None and padding != expected_pad:
        raise ValueError("Неправильний padding")

    if type(chunk_size) is not int or not 4096 <= chunk_size <= 4 * CHUNK_SIZE:
        raise ValueError("Буфер: від 4 KiB до 4 MiB")

    return {
        "mode": mode,
        "block_bits": BLOCK_BITS,
        "iv_bytes": expected_iv,
        "padding": expected_pad,
        "tag_bytes": tag_bytes,
        "chunk_size": chunk_size,
    }
