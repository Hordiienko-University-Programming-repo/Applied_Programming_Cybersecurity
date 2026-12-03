import argparse
from getpass import getpass
import hashlib
import os
import socket
import ssl

from protocol import ROOT, MAX_MSG, TIMEOUT, audit, receive, send, tls_fields


def run(args):
    data = args.msg.encode("utf-8")
    if not args.check_tls and not 1 <= len(data) <= MAX_MSG:
        raise ValueError("Допустимо від 1 до 4096 байтів повідомлення")

    password = None if args.check_tls else getpass("Пароль: ")
    context = ssl.create_default_context(cafile=args.ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.hostname_checks_common_name = False
    name = args.server_name or args.host
    phase = "connect"

    try:
        with socket.create_connection((args.host, args.port), timeout=TIMEOUT) as raw:
            phase = "tls"
            with context.wrap_socket(raw, server_hostname=name) as conn:
                fields = tls_fields(conn)
                audit("client", "tls.ok", host=args.host, **fields)
                print(f"TLS: {fields['tls']} | cipher: {fields['cipher']}")

                cert = conn.getpeercert()
                for field in ("subject", "issuer", "subjectAltName", "notBefore", "notAfter"):
                    print(f"{field}: {cert.get(field)}")
                cert_der = conn.getpeercert(binary_form=True)
                print("Відбиток SHA-256:", hashlib.sha256(cert_der).hexdigest())

                if args.check_tls:
                    return 0

                phase = "auth"
                send(conn, {"op": "auth", "user": args.user, "password": password})
                reply = receive(conn)
                if reply.get("code") != 200:
                    audit("client", "auth.fail", host=args.host, code=reply.get("code"))
                    print("Доступ відхилено:", reply.get("code"))
                    return 1

                print("Автентифікація: 200")
                audit("client", "auth.ok", host=args.host, user=args.user, code=200)

                phase = "data"
                digest = hashlib.sha256(data).hexdigest()
                send(conn, {"op": "echo", "msg": args.msg, "sha256": digest})
                reply = receive(conn)
                if (
                    reply.get("code") != 200
                    or reply.get("echo") != args.msg
                    or reply.get("sha256") != digest
                ):
                    audit("client", "data.fail", host=args.host, code=reply.get("code"))
                    print("Відповідь не пройшла перевірку")
                    return 1

                print("Відповідь: 200", reply["echo"])
                print("SHA-256 збігається:", digest)
                audit("client", "data.ok", host=args.host, code=200, bytes=len(data))
                return 0
    except ssl.SSLCertVerificationError as error:
        audit("client", "tls.cert_rejected", host=args.host,
              verify_code=error.verify_code, reason=error.verify_message)
        print("Сертифікат відхилено:", error.verify_message)
    except (OSError, EOFError, ValueError) as error:
        audit("client", "conn.fail", host=args.host, phase=phase,
              reason=type(error).__name__)
        print(f"Помилка {phase}: {error}")
    return 1


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--ca", default=ROOT / "certs/ca.crt")
    parser.add_argument("--server-name")
    parser.add_argument("--user", default="alice")
    parser.add_argument("--msg", default="Привіт, TLS")
    parser.add_argument("--check-tls", action="store_true")
    try:
        return run(parser.parse_args())
    except (OSError, EOFError, ValueError) as error:
        parser.exit(1, f"Помилка: {error}\n")
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
