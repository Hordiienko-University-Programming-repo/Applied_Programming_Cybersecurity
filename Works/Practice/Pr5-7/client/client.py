import argparse
import json
import ssl
import http.client

from getpass import getpass


def request(conn, method, path, data=None, token=None):
    headers = {}

    if token:
        headers["Authorization"] = f"Bearer {token}"

    body = None

    if data is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(data)

    conn.request(method, path, body=body, headers=headers)

    response = conn.getresponse()
    result = json.loads(response.read().decode("utf-8"))

    return response.status, result


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["health", "whoami", "echo", "admin"]
    )

    parser.add_argument("--host", default="192.168.247.131")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--user")
    parser.add_argument("--msg", default="Hello SecureNetApp")
    parser.add_argument("--mfa", action="store_true")

    args = parser.parse_args()

    context = ssl.create_default_context(cafile=args.ca)

    conn = http.client.HTTPSConnection(
        args.host,
        args.port,
        context=context,
        timeout=5
    )

    try:
        conn.connect()

        print("TLS:", conn.sock.version())

        token = None

        if args.user:
            password = getpass("Password: ")

            credentials = {
                "username": args.user,
                "password": password
            }

            if args.mfa:
                credentials["otp"] = getpass("OTP: ")

            status, result = request(
                conn, "POST", "/auth/login", credentials
            )
            print("Login:", status)

            if status != 200:
                print(result)
                return 1

            token = result["access_token"]

            print("Token received")
            print("Token TTL:", result["expires_in"], "seconds")

        if args.action == "health":
            status, result = request(conn, "GET", "/health")

        elif args.action == "whoami":
            status, result = request(
                conn, "GET", "/whoami", token=token
            )

        elif args.action == "admin":
            status, result = request(
                conn, "GET", "/admin/status", token=token
            )

        else:
            status, result = request(
                conn,
                "POST",
                "/echo-https",
                {"msg": args.msg},
                token
            )

        print("HTTP:", status)
        print(json.dumps(result, ensure_ascii=False))

        return 0 if status == 200 else 1

    except (OSError, http.client.HTTPException) as error:
        print("Connection error:", error)
        return 1

    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
