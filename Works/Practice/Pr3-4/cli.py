import argparse, os, time
from getpass import getpass
from key_store import generate_aes_key, save_aes_key, load_aes_key
from logger import get_logger
from sym import encrypt_gcm, decrypt_gcm, encrypt_cbc_hmac, decrypt_cbc_hmac
from asym import gen_rsa, save_priv_pem, save_pub_pem, load_priv, load_pub, rsa_encrypt, rsa_decrypt, sign, verify
from hybrid import encrypt_hybrid, decrypt_hybrid
from getpass import getpass
from key_store import generate_aes_key, save_aes_key, load_aes_key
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
        priv, pub = gen_rsa(args.bits)

        for path in (args.priv, args.pub):
            parent = os.path.dirname(os.path.abspath(path))
            os.makedirs(parent, mode=0o700, exist_ok=True)

        save_priv_pem(priv, args.priv, password)
        save_pub_pem(pub, args.pub)

        logger.info(
            'rsa.gen',
            extra={'extra': {
                'bits': args.bits,
                'priv': args.priv,
                'pub': args.pub
            }}
        )
        print(f"RSA-{args.bits}: ключі збережено.")

    elif args.action == 'enc':
        pub = load_pub(args.pub)

        with open(args.infile, 'rb') as file:
            data = file.read()

        ciphertext = rsa_encrypt(pub, data)

        with open(args.outfile, 'xb') as file:
            file.write(ciphertext)

        print('RSA encrypt OK')

    elif args.action == 'dec':
        password = ask_password()
        priv = load_priv(args.priv, password)

        with open(args.infile, 'rb') as file:
            ciphertext = file.read()

        plaintext = rsa_decrypt(priv, ciphertext)

        with open(args.outfile, 'xb') as file:
            file.write(plaintext)

        print('RSA decrypt OK')

    elif args.action == 'sign':
        password = ask_password()
        priv = load_priv(args.priv, password)

        with open(args.infile, 'rb') as file:
            data = file.read()

        signature = sign(priv, data)

        with open(args.sig, 'xb') as file:
            file.write(signature)

        print('Signed')

    elif args.action == 'verify':
        pub = load_pub(args.pub)

        with open(args.infile, 'rb') as file:
            data = file.read()

        with open(args.sig, 'rb') as file:
            signature = file.read()

        ok = verify(pub, signature, data)
        print("VERIFY:", "OK" if ok else "FAIL")

        if not ok:
            raise SystemExit(1)


def hybrid_cmd(args):
    if os.path.lexists(args.outfile):
        raise SystemExit("Вихідний файл уже існує. Вкажи інше ім'я.")

    if args.action == 'enc':
        encrypt_hybrid(args.pub, args.infile, args.outfile)
        print('Hybrid encrypt OK')
    else:
        password = ask_password()
        decrypt_hybrid(
            args.priv, password, args.infile, args.outfile
        )
        print('Hybrid decrypt OK')


def bench_cmd(args):
    import secrets
    sizes=[]
    for s in args.sizes:
        if s.lower().endswith('mb'): sizes.append(int(float(s[:-2])*1024*1024))
        elif s.lower().endswith('kb'): sizes.append(int(float(s[:-2])*1024))
        else: sizes.append(int(s))
    os.makedirs('outputs', exist_ok=True)
    key = secrets.token_bytes(32)
    results=[]
    for size in sizes:
        path=f'outputs/bench_{size}.bin'
        if not os.path.exists(path):
            with open(path,'wb') as f: f.write(secrets.token_bytes(size))
        for mode in args.modes:
            t0=time.perf_counter();
            if mode=='gcm': encrypt_gcm(path, path+'.enc', key)
            else: encrypt_cbc_hmac(path, path+'.enc', key)
            e=time.perf_counter()-t0
            t1=time.perf_counter();
            if mode=='gcm': decrypt_gcm(path+'.enc', path+'.dec', key)
            else: decrypt_cbc_hmac(path+'.enc', path+'.dec', key)
            d=time.perf_counter()-t1
            results.append((size, mode, e, d))
    # RSA keygens timing
    for bits in args.rsa_bits:
        t0=time.perf_counter();
        from asym import gen_rsa
        gen_rsa(bits)
        e=time.perf_counter()-t0
        results.append((0, f'RSA-{bits}-keygen', e, 0))
    # write markdown
    lines=["| Size | Mode | Enc (s) | Dec (s) | Enc MB/s | Dec MB/s |","|---:|---|---:|---:|---:|---:|"]
    for size, mode, e, d in results:
        mb=size/1024/1024 if size else 0
        lines.append(f"| {mb:.1f} | {mode} | {e:.3f} | {d:.3f} | {mb/e if e>0 else 0:.1f} | {mb/d if d>0 else 0:.1f} |")
    open('outputs/bench.md','w',encoding='utf-8').write("\n".join(lines))
    print('Bench -> outputs/bench.md')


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
