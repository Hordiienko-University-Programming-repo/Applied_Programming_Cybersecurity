import json
import os
from datetime import datetime, timezone
from pathlib import Path

LOG_PATH = Path(__file__).resolve().parent / "logs" / "aes.jsonl"

FIELDS = {
    "mode", "bits", "key_id", "bytes", "duration_ms",
    "phase", "error_code", "state", "chunk_kib"
}


class AuditLogger:
    def __init__(self, path=LOG_PATH):
        self.path = Path(path)

    def write(self, event, **fields):
        self.path.parent.mkdir(
            parents=True, mode=0o700, exist_ok=True
        )
        os.chmod(self.path.parent, 0o700)

        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": "WARNING" if event.endswith(".failed") else "INFO",
            "event": event,
            **{k: v for k, v in fields.items() if k in FIELDS},
        }

        fd = os.open(
            self.path,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600
        )

        with os.fdopen(fd, "a", encoding="utf-8") as fp:
            os.fchmod(fp.fileno(), 0o600)
            fp.write(json.dumps(entry, ensure_ascii=False) + "\n")
