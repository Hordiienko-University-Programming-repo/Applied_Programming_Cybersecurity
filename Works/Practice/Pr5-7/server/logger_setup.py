import json
import logging
import os

from datetime import datetime, timezone
from pathlib import Path

LOG_PATH = Path(__file__).resolve().parent / "logs" / "app.jsonl"


class JSONFormatter(logging.Formatter):
    def format(self, record):
        event = {
            "ts": datetime.fromtimestamp(
                record.created, timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "event": record.getMessage()
        }

        extra = getattr(record, "extra", {})

        for field in (
            "ip", "user", "method", "path", "status", "duration_ms"
        ):
            if field in extra:
                event[field] = extra[field]

        return json.dumps(event, ensure_ascii=False)


def get_logger():
    LOG_PATH.parent.mkdir(
        mode=0o700, parents=True, exist_ok=True
    )

    os.chmod(LOG_PATH.parent, 0o700)

    logger = logging.getLogger("secure_net")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if not logger.handlers:
        handler = logging.FileHandler(
            LOG_PATH, encoding="utf-8"
        )

        os.chmod(LOG_PATH, 0o600)

        handler.setFormatter(JSONFormatter())
        logger.addHandler(handler)

    return logger
