import unittest

from unittest.mock import patch
from server.ratelimit import RateLimiter


class RateLimitTests(unittest.TestCase):

    def test_account_limit(self):
        limiter = RateLimiter()

        with patch("server.ratelimit.time.monotonic", return_value=100):
            results = [
                limiter.allow_login("test-client", "test-user")
                for _ in range(6)
            ]

        self.assertEqual(
            results,
            [True, True, True, True, True, False]
        )

    def test_ip_limit(self):
        limiter = RateLimiter(
            user_limit=5,
            ip_limit=2
        )

        self.assertTrue(limiter.allow_login("test-client", "user1"))
        self.assertTrue(limiter.allow_login("test-client", "user2"))
        self.assertFalse(limiter.allow_login("test-client", "user3"))

    def test_window_reset(self):
        limiter = RateLimiter(user_limit=1)

        with patch("server.ratelimit.time.monotonic", return_value=100):
            self.assertTrue(limiter.allow_login("test-client", "test-user"))
            self.assertFalse(limiter.allow_login("test-client", "test-user"))

        with patch("server.ratelimit.time.monotonic", return_value=161):
            self.assertTrue(limiter.allow_login("test-client", "test-user"))


if __name__ == "__main__":
    unittest.main()
