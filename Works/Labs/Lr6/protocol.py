from datetime import datetime, timezone
import json
from pathlib import Path
import time

ROOT = Path(__file__).resolve().parent
MAX_FRAME = 32768
MAX_MSG = 4096
TIMEOUT = 5


def audit(side, event, **fields):
    directory = ROOT / "logs"
    directory.mkdir(mode=0o700, exist_ok=True)
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **fields,
    }
    with (directory / f"{side}.jsonl").open("a", encoding="utf-8") as output:
        output.write(json.dumps(record, ensure_ascii=False) + "\n")


def send(conn, message):
    data = json.dumps(message).encode("utf-8")
    if len(data) > MAX_FRAME:
        raise ValueError("Надто довгий кадр")
    conn.settimeout(TIMEOUT)
    conn.sendall(len(data).to_bytes(4, "big") + data)


def receive(conn):
    deadline = time.monotonic() + TIMEOUT

    def read(size):
        data = bytearray()
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Час очікування кадру вичерпано")
            conn.settimeout(remaining)
            chunk = conn.recv(size - len(data))
            if not chunk:
                raise EOFError("З’єднання закрито")
            data.extend(chunk)
        return data

    size = int.from_bytes(read(4), "big")
    if not 1 <= size <= MAX_FRAME:
        raise ValueError("Некоректний розмір кадру")
    message = json.loads(read(size).decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("Очікується JSON-об’єкт")
    return message


def tls_fields(conn):
    return {"tls": conn.version(), "cipher": conn.cipher()[0]}
