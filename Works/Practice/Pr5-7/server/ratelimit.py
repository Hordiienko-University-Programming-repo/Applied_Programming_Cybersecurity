import time
from threading import Lock


class RateLimiter:
    def __init__(self, window=60, user_limit=5, ip_limit=20):
        self.window = window
        self.user_limit = user_limit
        self.ip_limit = ip_limit
        self.entries = {}
        self.lock = Lock()

    def allow_login(self, ip, username):
        now = time.monotonic()

        limits = (
            (("ip", ip), self.ip_limit),
            (("user", username), self.user_limit)
        )

        with self.lock:
            self.entries = {
                key: value
                for key, value in self.entries.items()
                if value[1] > now
            }

            for key, limit in limits:
                count, _ = self.entries.get(
                    key, (0, now + self.window)
                )

                if count >= limit:
                    return False

            for key, _ in limits:
                count, expires = self.entries.get(
                    key, (0, now + self.window)
                )

                self.entries[key] = (count + 1, expires)

            return True
