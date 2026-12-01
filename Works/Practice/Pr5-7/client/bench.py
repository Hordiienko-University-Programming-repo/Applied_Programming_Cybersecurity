import argparse
import http.client
import ssl
import json
import time
import statistics


def measure(host, port, context, size):
    message = "x" * size
    body = json.dumps({"msg": message}).encode("utf-8")
    results = []

    for _ in range(10):
        if context:
            conn = http.client.HTTPSConnection(
                host, port, context=context, timeout=5
            )
        else:
            conn = http.client.HTTPConnection(
                host, port, timeout=5
            )

        try:
            start = time.perf_counter()

            conn.request(
                "POST",
                "/echo-http",
                body=body,
                headers={"Content-Type": "application/json"}
            )

            response = conn.getresponse()
            result = json.loads(response.read())

            elapsed = time.perf_counter() - start

            if response.status != 200 or result.get("echo") != message:
                raise RuntimeError("Response verification failed")

            results.append(elapsed * 1000)

        finally:
            conn.close()

    return statistics.mean(results), statistics.median(results)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="192.168.247.131")
    parser.add_argument("--ca", required=True)
    args = parser.parse_args()

    context = ssl.create_default_context(cafile=args.ca)

    print("| Bytes | HTTP avg ms | HTTPS avg ms | HTTP median | HTTPS median |")
    print("|---:|---:|---:|---:|---:|")

    for size in (128, 1024, 65536):
        http_avg, http_med = measure(
            args.host, 8080, None, size
        )

        https_avg, https_med = measure(
            args.host, 8443, context, size
        )

        print(
            f"| {size} | {http_avg:.3f} | {https_avg:.3f} | "
            f"{http_med:.3f} | {https_med:.3f} |"
        )


if __name__ == "__main__":
    main()
