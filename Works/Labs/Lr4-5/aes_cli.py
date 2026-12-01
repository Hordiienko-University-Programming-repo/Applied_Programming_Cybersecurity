import argparse
import json
import shlex
import sqlite3
import time
from getpass import getpass
from pathlib import Path

from config import KEY_BITS, PROFILES, MAX_FILE_BYTES, settings
from crypto_aes import encrypt_file, decrypt_file, inspect_file, IntegrityError
from key_manager import KeyManager
from logger_setup import AuditLogger


def parser():
    p = argparse.ArgumentParser(description="AES Lab")
    sub = p.add_subparsers(dest="action", required=True)

    keys = sub.add_parser("key").add_subparsers(
        dest="key_action", required=True
    )
    new = keys.add_parser("new")
    new.add_argument("--label", required=True)
    new.add_argument("--bits", type=int, choices=KEY_BITS, default=256)
    keys.add_parser("list")

    enc = sub.add_parser("enc")
    dec = sub.add_parser("dec")

    for cmd in (enc, dec):
        cmd.add_argument("--in", dest="source", type=Path, required=True)
        cmd.add_argument("--out", type=Path, required=True)

    enc.add_argument("--label", required=True)
    cfg = sub.add_parser("settings")

    for cmd in (enc, cfg):
        cmd.add_argument("--mode", choices=PROFILES)
        cmd.add_argument("--block-bits", type=int, default=128)
        cmd.add_argument("--iv-bytes", type=int)
        cmd.add_argument("--padding", choices=("none", "pkcs7"))

    for cmd in (enc, dec, cfg):
        cmd.add_argument("--chunk-kib", type=int, default=1024)

    view = sub.add_parser("inspect")
    view.add_argument("--in", dest="source", type=Path, required=True)

    sub.add_parser("mode").add_argument("value", choices=PROFILES)
    sub.add_parser("shell")

    return p


def show(data):
    print(json.dumps(data, ensure_ascii=False, indent=2))


class App:
    def __init__(self, km, audit):
        self.km = km
        self.audit = audit
        self.mode = "gcm"

    def record(self, event, **fields):
        try:
            self.audit.write(event, **fields)
        except OSError:
            print("Увага: не вдалося записати журнал")

    def run(self, args):
        action = args.action

        event = {
            "enc": "encrypt",
            "dec": "decrypt",
            "key": "key"
        }.get(action, action)

        if action == "key":
            event = "key." + args.key_action

        fields = {}
        phase = "input"
        start = time.perf_counter()

        try:
            if action == "mode":
                self.mode = args.value
                fields["mode"] = self.mode
                print("Режим:", self.mode.upper())

            elif action == "settings":
                show(self.profile(args))

            elif action == "inspect":
                if not args.source.is_file():
                    raise ValueError("Потрібен звичайний файл")

                print("Заголовок ще не автентифіковано")
                show(inspect_file(args.source))

            elif action == "key":
                phase = "key"

                if args.key_action == "new":
                    password = getpass("Пароль захисту ключа: ")

                    if password != getpass("Повтори пароль: "):
                        raise ValueError("Паролі не збігаються")

                    start = time.perf_counter()

                    result = self.km.new_key(
                        args.label, password, args.bits
                    )

                    fields.update(
                        key_id=result["key_id"],
                        bits=result["bits"],
                        state=result["state"]
                    )

                    show(result)

                else:
                    show(self.km.list_keys())

            elif action in ("enc", "dec"):
                if not args.source.is_file():
                    raise ValueError("Потрібен звичайний файл")

                if args.out.exists() or args.out.is_symlink():
                    raise FileExistsError("Вихідний файл уже існує")

                if action == "enc":
                    cfg = self.profile(args)

                    if args.source.stat().st_size > MAX_FILE_BYTES:
                        raise ValueError(
                            "Максимальний розмір файла: 256 MiB"
                        )

                else:
                    h = inspect_file(args.source)

                    cfg = settings(
                        h["mode"],
                        chunk_size=args.chunk_kib * 1024
                    )

                fields.update(
                    mode=cfg["mode"],
                    chunk_kib=args.chunk_kib
                )

                phase = "key"
                password = getpass("Пароль захисту ключа: ")
                start = time.perf_counter()

                if action == "enc":
                    meta, key = self.km.claim_for_encryption(
                        args.label, password
                    )
                else:
                    meta, key = self.km.load_for_decryption(
                        h["key_id"], password
                    )

                fields.update(
                    key_id=meta["key_id"],
                    bits=meta["bits"]
                )

                phase = "crypto"

                if action == "enc":
                    h = encrypt_file(
                        args.source,
                        args.out,
                        key,
                        meta["key_id"],
                        cfg["mode"],
                        cfg["chunk_size"]
                    )

                else:
                    h = decrypt_file(
                        args.source,
                        args.out,
                        key,
                        meta["key_id"],
                        cfg["chunk_size"]
                    )

                fields["bytes"] = h["size"]

                print(
                    f"OK: {h['mode'].upper()}, "
                    f"AES-{h['bits']}, {h['size']} B"
                )

                print("Файл:", args.out)

            else:
                raise ValueError(
                    "Використай shell лише для запуску консолі"
                )

        except (ValueError, OSError, sqlite3.Error) as exc:
            if isinstance(exc, IntegrityError):
                code = "integrity_failed"

            elif isinstance(exc, sqlite3.Error):
                code = "store_error"

            elif isinstance(exc, OSError):
                code = "io_error"

            else:
                code = (
                    "key_rejected"
                    if phase == "key"
                    else "invalid_data"
                )

            self.record(
                event + ".failed",
                **fields,
                phase=phase,
                error_code=code,
                duration_ms=round(
                    (time.perf_counter() - start) * 1000, 3
                )
            )

            print("Помилка:", exc)
            return 1

        self.record(
            event + ".ok",
            **fields,
            duration_ms=round(
                (time.perf_counter() - start) * 1000, 3
            )
        )

        return 0

    def profile(self, args):
        return settings(
            args.mode or self.mode,
            args.block_bits,
            args.iv_bytes,
            args.padding,
            args.chunk_kib * 1024
        )

    def shell(self, p):
        print(
            "Команди: key, enc, dec, mode, "
            "settings, inspect, help, exit"
        )

        while True:
            try:
                line = input(f"aes[{self.mode}]> ").strip()

                if line == "exit":
                    return 0

                if line == "help":
                    p.print_help()
                    continue

                if line:
                    self.run(
                        p.parse_args(shlex.split(line))
                    )

            except (EOFError, KeyboardInterrupt):
                print()
                return 0

            except SystemExit:
                pass

            except ValueError as exc:
                print("Помилка:", exc)


def main():
    p = parser()
    args = p.parse_args()

    try:
        app = App(KeyManager(), AuditLogger())

        if args.action == "shell":
            return app.shell(p)

        return app.run(args)

    except (OSError, sqlite3.Error) as exc:
        print("Помилка ініціалізації:", exc)
        return 1

    except (EOFError, KeyboardInterrupt):
        print("\nОперацію скасовано")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
