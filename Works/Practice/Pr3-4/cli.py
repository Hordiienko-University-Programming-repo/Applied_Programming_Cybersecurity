import argparse, os, time
from getpass import getpass
from key_store import generate_aes_key, save_aes_key, load_aes_key
from logger import get_logger
from sym import encrypt_gcm, decrypt_gcm, encrypt_cbc_hmac, decrypt_cbc_hmac
from asym import gen_rsa, save_priv_pem, save_pub_pem, load_priv, load_pub, rsa_encrypt, rsa_decrypt, sign, verify
from hybrid import encrypt_hybrid, decrypt_hybrid
from cryptography.exceptions import InvalidTag, InvalidSignature

logger = get_logger()

def ask_password(confirm=False):
    password = getpass("Пароль приватного RSA-ключа: ")

    if not password:
        raise SystemExit("Пароль не може бути порожнім")

    if confirm:
        confirmation = getpass("Повтори пароль: ")
        if password != confirmation:
            raise SystemExit("Паролі не збігаються")

    return password

def sym_cmd(args):
    if args.action == 'new':
        password = getpass("Пароль для захисту AES-ключа: ")
        confirmation = getpass("Повтори пароль: ")

        if not password:
            raise SystemExit("Пароль не може бути порожнім")
        if password != confirmation:
            raise SystemExit("Паролі не збігаються")

        key = generate_aes_key(args.bits)

        try:
            save_aes_key(args.keyfile, key, password)
        except FileExistsError:
            raise SystemExit("Файл ключа вже існує. Вкажи інше ім'я.") from None

        logger.info(
            'sym.new',
            extra={'extra': {'bits': args.bits, 'file': args.keyfile}}
        )
        print(f"AES-{args.bits}: ключ збережено у {args.keyfile}")

    elif args.action in ('enc', 'dec'):
        if os.path.lexists(args.outfile):
            raise SystemExit("Вихідний файл уже існує. Вкажи інше ім'я.")

        password = getpass("Пароль для AES-ключа: ")

        try:
            key = load_aes_key(args.keyfile, password)
        except (ValueError, OSError) as error:
            raise SystemExit(f"Не вдалося прочитати ключ: {error}") from None

        t0 = time.perf_counter()

        if args.action == 'enc':
            if args.mode == 'gcm':
                encrypt_gcm(args.infile, args.outfile, key)
            else:
                encrypt_cbc_hmac(args.infile, args.outfile, key)
        else:
            if args.mode == 'gcm':
                decrypt_gcm(args.infile, args.outfile, key)
            else:
                decrypt_cbc_hmac(args.infile, args.outfile, key)

        dt = time.perf_counter() - t0
        mode_name = "GCM" if args.mode == 'gcm' else "CBC + HMAC-SHA256"

        logger.info(
            f"sym.{args.action}",
            extra={'extra': {
                'mode': args.mode,
                'bits': len(key) * 8,
                'in': args.infile,
                'out': args.outfile,
                'sec': round(dt, 6)
            }}
        )

        print(f"Алгоритм: AES-{len(key) * 8}-{mode_name}")
        print(f"Результат: {args.outfile}")
        print(f"Час обробки файла: {dt:.6f} с")

def rsa_cmd(args):
    if args.action == 'gen':
        if os.path.realpath(args.priv) == os.path.realpath(args.pub):
            raise SystemExit(
                "Приватний і відкритий ключі повинні мати різні файли."
            )

        if os.path.lexists(args.priv) or os.path.lexists(args.pub):
            raise SystemExit("Файл ключа вже існує. Вкажи інші імена.")

        password = ask_password(confirm=True)
        start = time.perf_counter()

        priv, pub = gen_rsa(args.bits)

        for path in (args.priv, args.pub):
            parent = os.path.dirname(os.path.abspath(path))
            os.makedirs(parent, mode=0o700, exist_ok=True)

        save_priv_pem(priv, args.priv, password)
        save_pub_pem(pub, args.pub)

        elapsed = time.perf_counter() - start

        logger.info(
            'rsa.gen',
            extra={'extra': {
                'bits': args.bits,
                'priv': args.priv,
                'pub': args.pub,
                'sec': round(elapsed, 6),
            }},
        )

        print(f"Алгоритм: RSA-{args.bits}")
        print(f"Приватний ключ: {args.priv}")
        print(f"Відкритий ключ: {args.pub}")
        print(f"Час створення та збереження ключів: {elapsed:.6f} с")
        return

    if args.action in ('enc', 'verify'):
        key = load_pub(args.pub)
    else:
        password = ask_password()
        key = load_priv(args.priv, password)

    # Введення пароля та завантаження ключа не входять у цей час.
    start = time.perf_counter()

    with open(args.infile, 'rb') as file:
        data = file.read()

    ok = True

    if args.action == 'enc':
        result = rsa_encrypt(key, data)
        output = args.outfile
        algorithm = "RSA-OAEP / SHA-256"

    elif args.action == 'dec':
        result = rsa_decrypt(key, data)
        output = args.outfile
        algorithm = "RSA-OAEP / SHA-256"

    elif args.action == 'sign':
        result = sign(key, data)
        output = args.sig
        algorithm = "RSA-PSS / SHA-256"

    elif args.action == 'verify':
        with open(args.sig, 'rb') as file:
            signature = file.read()

        ok = verify(key, signature, data)
        output = None
        algorithm = "RSA-PSS / SHA-256"

    else:
        raise ValueError("Невідома операція RSA")

    if output is not None:
        with open(output, 'xb') as file:
            file.write(result)

    elapsed = time.perf_counter() - start

    print(f"Алгоритм: {algorithm}")
    print(f"Розмір RSA-ключа: {key.key_size} біт")

    if args.action == 'verify':
        print("VERIFY:", "OK" if ok else "FAIL")
    else:
        print(f"Результат: {output}")

    print(f"Час обробки файла: {elapsed:.6f} с")

    logger.info(
        f"rsa.{args.action}",
        extra={'extra': {
            'bits': key.key_size,
            'in': args.infile,
            'sec': round(elapsed, 6),
            'ok': ok,
        }},
    )

    if not ok:
        raise SystemExit(1)


def hybrid_cmd(args):
    if os.path.lexists(args.outfile):
        raise SystemExit("Вихідний файл уже існує. Вкажи інше ім'я.")

    password = ask_password() if args.action == 'dec' else None
    start = time.perf_counter()

    if args.action == 'enc':
        rsa_bits = encrypt_hybrid(
            args.pub, args.infile, args.outfile
        )
    else:
        rsa_bits = decrypt_hybrid(
            args.priv, password, args.infile, args.outfile
        )

    elapsed = time.perf_counter() - start

    print("Алгоритм: AES-256-GCM + RSA-OAEP / SHA-256")
    print(f"Розмір RSA-ключа: {rsa_bits} біт")
    print(f"Результат: {args.outfile}")
    print(f"Час операції із завантаженням ключа: {elapsed:.6f} с")

    logger.info(
        f"hybrid.{args.action}",
        extra={'extra': {
            'aes_bits': 256,
            'rsa_bits': rsa_bits,
            'in': args.infile,
            'out': args.outfile,
            'sec': round(elapsed, 6),
        }},
    )

def bench_cmd(args):
    import secrets
    from pathlib import Path
    from statistics import mean
    from tempfile import TemporaryDirectory

    repeats = 3
    sizes = []

    for value in args.sizes:
        text = value.lower()

        if text.endswith('mb'):
            size = int(float(text[:-2]) * 1024 * 1024)
        elif text.endswith('kb'):
            size = int(float(text[:-2]) * 1024)
        else:
            size = int(text)

        if not 1 <= size <= 100 * 1024 * 1024:
            raise ValueError("Розмір файла має бути від 1 байта до 100 MiB.")

        sizes.append(size)

    for bits in args.rsa_bits:
        if bits not in (2048, 3072, 4096):
            raise ValueError("Підтримуються RSA-2048, RSA-3072 і RSA-4096.")

    output_dir = Path("outputs")
    output_dir.mkdir(exist_ok=True)

    aes_results = []
    rsa_results = []

    # Тимчасові файли видаляються після завершення перевірки.
    with TemporaryDirectory(dir=output_dir) as folder:
        folder = Path(folder)
        source = folder / "source.bin"
        encrypted = folder / "encrypted.bin"
        restored = folder / "restored.bin"

        key = generate_aes_key(256)

        for size in sizes:
            original = secrets.token_bytes(size)
            source.write_bytes(original)

            for mode in args.modes:
                if mode == 'gcm':
                    encrypt = encrypt_gcm
                    decrypt = decrypt_gcm
                    name = "AES-256-GCM"
                else:
                    encrypt = encrypt_cbc_hmac
                    decrypt = decrypt_cbc_hmac
                    name = "AES-256-CBC + HMAC-SHA256"

                enc_times = []
                dec_times = []

                for _ in range(repeats):
                    start = time.perf_counter()
                    encrypt(str(source), str(encrypted), key)
                    enc_times.append(time.perf_counter() - start)

                    start = time.perf_counter()
                    decrypt(str(encrypted), str(restored), key)
                    dec_times.append(time.perf_counter() - start)

                    if restored.read_bytes() != original:
                        raise ValueError("Вміст після AES-розшифрування відрізняється.")

                aes_results.append(
                    (size, name, mean(enc_times), mean(dec_times))
                )
                print(f"{name}, {size} байтів: збіг у всіх повторах")

    # Однакове коротке повідомлення для всіх розмірів RSA-ключа.
    message = secrets.token_bytes(32)

    for bits in args.rsa_bits:
        gen_times = []
        enc_times = []
        dec_times = []

        for _ in range(repeats):
            start = time.perf_counter()
            priv, pub = gen_rsa(bits)
            gen_times.append(time.perf_counter() - start)

            start = time.perf_counter()
            ciphertext = rsa_encrypt(pub, message)
            enc_times.append(time.perf_counter() - start)

            start = time.perf_counter()
            plaintext = rsa_decrypt(priv, ciphertext)
            dec_times.append(time.perf_counter() - start)

            if plaintext != message:
                raise ValueError("Вміст після RSA-розшифрування відрізняється.")

        rsa_results.append(
            (bits, mean(gen_times), mean(enc_times), mean(dec_times))
        )
        print(f"RSA-{bits}, 32 байти: збіг у всіх повторах")

    lines = [
        "# Вимірювання швидкодії",
        "",
        f"Кількість повторів: {repeats}. Наведено середній час.",
        "Усі перевірки збігу даних пройдено.",
        "",
        "## AES",
        "",
        "Ключ: 256 біт. Час включає читання і запис файлів.",
        "Створення тестових даних, ключа та порівняння вмісту "
        "не входять у вимірювання.",
        "Для CBC враховано HKDF, доповнення та HMAC.",
        "Результати залежать від кешування файлів операційною системою.",
        "1 MiB = 1048576 байтів; параметри KB/MB трактуються як KiB/MiB.",
        "",
        "| Байтів | Алгоритм | Шифрування, с | Розшифрування, с | Шифрування, MiB/с | Розшифрування, MiB/с |",
        "|---:|---|---:|---:|---:|---:|"
    ]

    for size, name, enc_time, dec_time in aes_results:
        mib = size / (1024 * 1024)
        enc_speed = mib / enc_time if enc_time > 0 else 0
        dec_speed = mib / dec_time if dec_time > 0 else 0

        lines.append(
            f"| {size} | {name} | {enc_time:.6f} | {dec_time:.6f} "
            f"| {enc_speed:.2f} | {dec_speed:.2f} |"
        )

    lines.extend([
        "",
        "## RSA-OAEP / SHA-256",
        "",
        "Повідомлення: 32 байти. Шифрування і розшифрування "
        "виконуються в пам'яті, без читання та запису файлів.",
        "У кожному повторі створюється нова пара ключів.",
        "Час створення ключів вимірюється окремо.",
        "",
        "| Розмір ключа, біт | Створення ключів, с | Шифрування, с | Розшифрування, с |",
        "|---:|---:|---:|---:|"
    ])

    for bits, gen_time, enc_time, dec_time in rsa_results:
        lines.append(
            f"| {bits} | {gen_time:.6f} | {enc_time:.6f} | {dec_time:.6f} |"
        )

    report = output_dir / "bench.md"
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")

    logger.info(
        'bench.done',
        extra={'extra': {
            'repeats': repeats,
            'sizes': sizes,
            'modes': args.modes,
            'rsa_bits': args.rsa_bits,
            'report': str(report)
        }}
    )
    print(f"Результати збережено: {report}")

def main():
    p = argparse.ArgumentParser()
    sp = p.add_subparsers(dest='cmd', required=True)

    ps = sp.add_parser('sym')
    ssp = ps.add_subparsers(dest='action', required=True)

    ps_new = ssp.add_parser('new')
    ps_new.add_argument('--bits', type=int, choices=[128, 192, 256], default=256)
    ps_new.add_argument('--keyfile', required=True)

    ps_enc = ssp.add_parser('enc')
    ps_enc.add_argument('--keyfile', required=True)
    ps_enc.add_argument('--in', dest='infile', required=True)
    ps_enc.add_argument('--out', dest='outfile', required=True)
    ps_enc.add_argument('--mode', choices=['gcm', 'cbc'], required=True)

    ps_dec = ssp.add_parser('dec')
    ps_dec.add_argument('--keyfile', required=True)
    ps_dec.add_argument('--in', dest='infile', required=True)
    ps_dec.add_argument('--out', dest='outfile', required=True)
    ps_dec.add_argument('--mode', choices=['gcm', 'cbc'], required=True)

    pr = sp.add_parser('rsa')
    rsp = pr.add_subparsers(dest='action', required=True)

    pr_gen = rsp.add_parser('gen')
    pr_gen.add_argument(
        '--bits', type=int, choices=[2048, 3072, 4096], default=3072
    )
    pr_gen.add_argument('--priv', required=True)
    pr_gen.add_argument('--pub', required=True)

    pr_enc = rsp.add_parser('enc')
    pr_enc.add_argument('--pub', required=True)
    pr_enc.add_argument('--in', dest='infile', required=True)
    pr_enc.add_argument('--out', dest='outfile', required=True)

    pr_dec = rsp.add_parser('dec')
    pr_dec.add_argument('--priv', required=True)
    pr_dec.add_argument('--in', dest='infile', required=True)
    pr_dec.add_argument('--out', dest='outfile', required=True)

    pr_sig = rsp.add_parser('sign')
    pr_sig.add_argument('--priv', required=True)
    pr_sig.add_argument('--in', dest='infile', required=True)
    pr_sig.add_argument('--sig', required=True)

    pr_ver = rsp.add_parser('verify')
    pr_ver.add_argument('--pub', required=True)
    pr_ver.add_argument('--in', dest='infile', required=True)
    pr_ver.add_argument('--sig', required=True)

    ph = sp.add_parser('hybrid')
    hsp = ph.add_subparsers(dest='action', required=True)

    ph_enc = hsp.add_parser('enc')
    ph_enc.add_argument('--pub', required=True)
    ph_enc.add_argument('--in', dest='infile', required=True)
    ph_enc.add_argument('--out', dest='outfile', required=True)

    ph_dec = hsp.add_parser('dec')
    ph_dec.add_argument('--priv', required=True)
    ph_dec.add_argument('--in', dest='infile', required=True)
    ph_dec.add_argument('--out', dest='outfile', required=True)

    pb = sp.add_parser('bench'); pb.add_argument('--sizes', nargs='+', required=True); pb.add_argument('--modes', nargs='+', choices=['gcm','cbc'], default=['gcm','cbc']); pb.add_argument('--rsa-bits', nargs='+', type=int, default=[2048,3072,4096])

    args = p.parse_args()

    try:
        if args.cmd == 'sym':
            sym_cmd(args)
        elif args.cmd == 'rsa':
            rsa_cmd(args)
        elif args.cmd == 'hybrid':
            hybrid_cmd(args)
        elif args.cmd == 'bench':
            bench_cmd(args)

        logger.info(
            'command.done',
            extra={'extra': {
                'command': args.cmd,
                'action': getattr(args, 'action', None)
            }}
        )

    except (InvalidTag, InvalidSignature) as error:
        logger.warning(
            'command.failed',
            extra={'extra': {
                'command': args.cmd,
                'action': getattr(args, 'action', None),
                'error': type(error).__name__
            }}
        )
        raise SystemExit(
            "Перевірка цілісності не пройдена: "
            "неправильний ключ або пошкоджені дані."
        ) from None

    except (ValueError, OSError) as error:
        logger.warning(
            'command.failed',
            extra={'extra': {
                'command': args.cmd,
                'action': getattr(args, 'action', None),
                'error': type(error).__name__
            }}
        )

        if isinstance(error, FileNotFoundError):
            message = "Файл або папку не знайдено. Перевір шляхи."
        elif isinstance(error, FileExistsError):
            message = "Вихідний файл уже існує. Вкажи інше ім'я."
        elif isinstance(error, PermissionError):
            message = "Недостатньо прав для доступу до файла."
        elif isinstance(error, OSError):
            message = "Помилка читання або запису файла."
        else:
            message = (
                "Некоректні дані, формат файла або пароль. "
                "Перевір вхідний файл і ключ."
            )

        raise SystemExit(message) from None

    except SystemExit as error:
        if error.code not in (None, 0):
            logger.warning(
                'command.rejected',
                extra={'extra': {
                    'command': args.cmd,
                    'action': getattr(args, 'action', None),
                    'error': 'SystemExit'
                }}
            )
        raise

if __name__ == '__main__':
    main()
