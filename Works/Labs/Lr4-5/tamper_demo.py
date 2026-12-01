import secrets
import tempfile
from pathlib import Path
from unittest.mock import patch

from aes_cli import App, parser
from config import PROFILES
from key_manager import KeyManager
from logger_setup import AuditLogger


def run_demo(audit):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)

        source = root / "sample.txt"
        source.write_bytes(b"AES integrity test data")

        km = KeyManager(root / "keys" / "test.sqlite3")
        app = App(km, audit)
        p = parser()

        password = secrets.token_hex(16)

        def run(*args):
            return app.run(p.parse_args(list(args)))

        with patch("aes_cli.getpass", return_value=password):
            for mode in PROFILES:
                print(f"\n=== {mode.upper()} ===")

                label = "integrity_" + mode
                km.new_key(label, password, 256)

                encrypted = root / f"{mode}.alab"
                restored = root / f"{mode}.txt"
                invalid = root / f"{mode}_invalid.alab"
                rejected = root / f"{mode}_rejected.txt"

                status = run(
                    "enc",
                    "--in", str(source),
                    "--out", str(encrypted),
                    "--label", label,
                    "--mode", mode
                )

                if status != 0:
                    raise RuntimeError("Помилка шифрування")

                status = run(
                    "dec",
                    "--in", str(encrypted),
                    "--out", str(restored)
                )

                if status != 0 or restored.read_bytes() != source.read_bytes():
                    raise RuntimeError("Помилка відновлення")

                print("Коректний контейнер: прийнято")

                # Некоректний тег у синтетичному тестовому контейнері
                tag_size = PROFILES[mode][2]
                data = encrypted.read_bytes()
                invalid_tag = bytes(tag_size)

                if data[-tag_size:] == invalid_tag:
                    invalid_tag = bytes([1]) * tag_size

                invalid.write_bytes(data[:-tag_size] + invalid_tag)

                status = run(
                    "dec",
                    "--in", str(invalid),
                    "--out", str(rejected)
                )

                if status != 1 or rejected.exists():
                    raise RuntimeError("Перевірку цілісності не пройдено")

                print("Некоректний контейнер: відхилено")
                print("Вихідний файл не створено")

    print("\nУсі перевірки пройдено")


if __name__ == "__main__":
    run_demo(AuditLogger())
