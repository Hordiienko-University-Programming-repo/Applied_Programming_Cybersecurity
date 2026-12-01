import secrets
import tempfile
import unittest

from pathlib import Path
from key_manager import KeyManager


class KeyTests(unittest.TestCase):

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

        self.path = (
            Path(self.folder.name) / "keys" / "test.sqlite3"
        )

        self.km = KeyManager(self.path)
        self.password = secrets.token_urlsafe(24)

    def test_key_lengths(self):
        for bits in (128, 192, 256):
            with self.subTest(bits=bits):
                created = self.km.new_key(
                    f"aes-{bits}", self.password, bits
                )

                _, key = self.km.load_for_decryption(
                    created["key_id"], self.password
                )

                self.assertEqual(len(key), bits // 8)

        with self.assertRaises(ValueError):
            self.km.new_key("invalid", self.password, 64)

    def test_single_use_persists(self):
        created = self.km.new_key("one-use", self.password)

        meta, key = self.km.claim_for_encryption(
            "one-use", self.password
        )

        self.assertEqual(meta["state"], "decrypt-only")

        reopened = KeyManager(self.path)

        with self.assertRaises(ValueError):
            reopened.claim_for_encryption(
                "one-use", self.password
            )

        _, restored = reopened.load_for_decryption(
            created["key_id"], self.password
        )

        self.assertEqual(key, restored)

    def test_wrong_password_keeps_key_ready(self):
        self.km.new_key("protected", self.password)

        with self.assertRaises(ValueError):
            self.km.claim_for_encryption(
                "protected", secrets.token_urlsafe(24)
            )

        self.assertEqual(
            self.km.list_keys()[0]["state"], "ready"
        )

    def test_duplicate_label(self):
        self.km.new_key("duplicate", self.password)

        with self.assertRaises(ValueError):
            self.km.new_key("duplicate", self.password)


if __name__ == "__main__":
    unittest.main()
