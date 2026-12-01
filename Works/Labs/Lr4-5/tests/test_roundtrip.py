import secrets
import tempfile
import unittest

from pathlib import Path

from config import settings
from crypto_aes import (
    encrypt_file, decrypt_file, inspect_file
)


class AESTests(unittest.TestCase):

    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)

            for mode in ("gcm", "cbc", "ctr"):
                for bits in (128, 192, 256):
                    for size in (0, 1, 15, 16, 17, 8193):

                        with self.subTest(
                            mode=mode, bits=bits, size=size
                        ):
                            source = root / "plain"
                            encrypted = root / "encrypted"
                            restored = root / "restored"

                            data = secrets.token_bytes(size)
                            source.write_bytes(data)

                            key = secrets.token_bytes(bits // 8)
                            kid = secrets.token_hex(16)

                            encrypt_file(
                                source, encrypted,
                                key, kid, mode, 4096
                            )

                            self.assertEqual(
                                inspect_file(encrypted)["mode"],
                                mode
                            )

                            decrypt_file(
                                encrypted, restored,
                                key, kid, 4096
                            )

                            self.assertEqual(
                                restored.read_bytes(), data
                            )

                            encrypted.unlink()
                            restored.unlink()

    def test_settings(self):
        self.assertEqual(settings("gcm")["iv_bytes"], 12)
        self.assertEqual(settings("cbc")["padding"], "pkcs7")
        self.assertEqual(settings("ctr")["tag_bytes"], 32)

        for options in (
            {"block_bits": 256},
            {"iv_bytes": 16},
            {"padding": "pkcs7"},
            {"chunk_size": 0},
        ):
            with self.assertRaises(ValueError):
                settings("gcm", **options)

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "file"
            path.write_bytes(b"test")

            with self.assertRaises(FileExistsError):
                encrypt_file(
                    path, path,
                    secrets.token_bytes(32),
                    secrets.token_hex(16)
                )

            self.assertEqual(path.read_bytes(), b"test")


if __name__ == "__main__":
    unittest.main()
