import json
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aes_cli import App, parser
from key_manager import KeyManager
from logger_setup import AuditLogger


class CLITests(unittest.TestCase):
    def test_shell_modes_and_audit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)

            source = root / "sample.txt"
            source.write_text("AES lab sample\n")

            log = root / "logs" / "aes.jsonl"

            app = App(
                KeyManager(root / "keys" / "test.sqlite3"),
                AuditLogger(log)
            )

            p = parser()
            password = secrets.token_hex(16)

            def run(command):
                return app.run(p.parse_args(command.split()))

            with patch("aes_cli.getpass", return_value=password):
                for mode in ("gcm", "cbc", "ctr"):
                    label = "test_" + mode
                    encrypted = root / (mode + ".alab")
                    restored = root / (mode + ".txt")

                    self.assertEqual(run(f"mode {mode}"), 0)

                    self.assertEqual(
                        run(f"key new --label {label}"), 0
                    )

                    self.assertEqual(
                        run(
                            f"enc --in {source} "
                            f"--out {encrypted} --label {label}"
                        ),
                        0
                    )

                    self.assertEqual(
                        run(
                            f"dec --in {encrypted} --out {restored}"
                        ),
                        0
                    )

                    self.assertEqual(
                        restored.read_bytes(),
                        source.read_bytes()
                    )

                    self.assertEqual(
                        run(
                            f"enc --in {source} "
                            f"--out {root / 'unused.alab'} "
                            f"--label {label}"
                        ),
                        1
                    )

                    self.assertFalse(
                        (root / "unused.alab").exists()
                    )

            entries = [
                json.loads(line)
                for line in log.read_text().splitlines()
            ]

            self.assertEqual(
                sum(e["event"] == "encrypt.ok" for e in entries),
                3
            )

            self.assertEqual(
                sum(e["event"] == "decrypt.ok" for e in entries),
                3
            )

            self.assertEqual(
                sum(e["event"] == "encrypt.failed" for e in entries),
                3
            )

            self.assertNotIn(password, log.read_text())

            self.assertEqual(
                log.stat().st_mode & 0o777,
                0o600
            )
