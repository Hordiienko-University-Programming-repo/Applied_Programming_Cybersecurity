import argparse
import csv
import hashlib
import multiprocessing as mp
import resource
import secrets
import statistics
import tempfile
import time
from pathlib import Path

from crypto_aes import encrypt_file, decrypt_file

SIZES = (1024, 1024**2, 16 * 1024**2, 64 * 1024**2)
MODES = ("gcm", "cbc", "ctr")
REPEATS = 3


def digest(path):
    with path.open("rb") as fp:
        return hashlib.file_digest(fp, "sha256").digest()


def generate(path, size):
    with path.open("wb") as fp:
        while size:
            chunk = secrets.token_bytes(min(size, 1024**2))
            fp.write(chunk)
            size -= len(chunk)


def worker(conn, operation, source, output, key, key_id, mode):
    try:
        start = time.perf_counter()
        cpu_start = time.process_time()

        if operation == "enc":
            encrypt_file(source, output, key, key_id, mode)
        else:
            decrypt_file(source, output, key, key_id)

        cpu_ms = (time.process_time() - cpu_start) * 1000
        wall_ms = (time.perf_counter() - start) * 1000

        peak_mib = resource.getrusage(
            resource.RUSAGE_SELF
        ).ru_maxrss / 1024

        conn.send((wall_ms, cpu_ms, peak_mib))

    except Exception as exc:
        conn.send(str(exc))

    finally:
        conn.close()


def measure(operation, source, output, key, key_id, mode):
    ctx = mp.get_context("spawn")
    rx, tx = ctx.Pipe(duplex=False)

    process = ctx.Process(
        target=worker,
        args=(tx, operation, source, output, key, key_id, mode)
    )

    process.start()
    tx.close()

    try:
        if not rx.poll(120):
            raise RuntimeError("Перевищено час вимірювання")

        result = rx.recv()

    finally:
        rx.close()
        process.join(timeout=5)

        if process.is_alive():
            process.terminate()
            process.join()

    if process.exitcode != 0 or isinstance(result, str):
        raise RuntimeError(f"Помилка benchmark: {result}")

    return result


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("docs/benchmark.csv")
    )

    args = parser.parse_args()

    if args.output.exists():
        raise FileExistsError(
            "CSV вже існує. Вибери іншу назву через --output"
        )

    rows = []

    print(
        f"{'Mode':<5} {'Size MiB':>9} {'Op':>4} "
        f"{'Wall ms':>10} {'CPU ms':>10} "
        f"{'RSS MiB':>10} {'MiB/s':>10}"
    )

    with tempfile.TemporaryDirectory(
        prefix="aes-bench-", dir="."
    ) as folder:

        root = Path(folder)

        for size in SIZES:
            source = root / "input.bin"
            generate(source, size)
            expected = digest(source)

            for mode in MODES:
                timings = {"enc": [], "dec": []}

                for _ in range(REPEATS):
                    key = secrets.token_bytes(32)
                    key_id = secrets.token_hex(16)

                    encrypted = root / "test.alab"
                    restored = root / "restored.bin"

                    timings["enc"].append(
                        measure(
                            "enc", source, encrypted,
                            key, key_id, mode
                        )
                    )

                    timings["dec"].append(
                        measure(
                            "dec", encrypted, restored,
                            key, key_id, mode
                        )
                    )

                    if digest(restored) != expected:
                        raise RuntimeError(
                            "Відновлений файл не збігається"
                        )

                    encrypted.unlink()
                    restored.unlink()

                for op, values in timings.items():
                    wall = statistics.mean(v[0] for v in values)
                    cpu = statistics.mean(v[1] for v in values)
                    rss = max(v[2] for v in values)

                    mibps = size / 1024**2 / (wall / 1000)

                    row = {
                        "mode": mode,
                        "size_bytes": size,
                        "operation": op,
                        "repeats": REPEATS,
                        "wall_ms_mean": round(wall, 3),
                        "wall_ms_median": round(
                            statistics.median(v[0] for v in values), 3
                        ),
                        "cpu_ms_mean": round(cpu, 3),
                        "peak_rss_mib": round(rss, 3),
                        "throughput_mib_s": round(mibps, 3),
                    }

                    rows.append(row)

                    print(
                        f"{mode:<5} {size / 1024**2:9.3f} "
                        f"{op:>4} {wall:10.3f} "
                        f"{cpu:10.3f} {rss:10.3f} "
                        f"{mibps:10.3f}",
                        flush=True
                    )

            source.unlink()

    args.output.parent.mkdir(parents=True, exist_ok=True)

    with args.output.open(
        "x", newline="", encoding="utf-8"
    ) as fp:
        writer = csv.DictWriter(fp, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    print("Усі відновлені файли перевірено за SHA-256.")
    print("Результати:", args.output)


if __name__ == "__main__":
    main()
