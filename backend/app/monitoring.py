"""Privacy-preserving request monitoring and bounded in-process abuse controls.

This is intentionally a first line of defence. Deployments must also enforce
rate limits at the CDN/WAF because serverless instances do not share memory.
No message, URL, account number, authorization token, or raw IP is logged.
"""

from __future__ import annotations

import hashlib
import logging
import time
from collections import defaultdict, deque
from fastapi.responses import Response


security_log = logging.getLogger("verisuri.security")


class RequestRateLimiter:
    def __init__(self, limit: int, window_seconds: int = 60, max_keys: int = 10_000) -> None:
        self.limit = max(1, limit)
        self.window_seconds = max(1, window_seconds)
        self.max_keys = max(1, max_keys)
        self._requests: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, now: float) -> None:
        expired = [key for key, attempts in self._requests.items() if not attempts or attempts[-1] <= now - self.window_seconds]
        for key in expired:
            self._requests.pop(key, None)

    def allow(self, client_fingerprint: str, path: str) -> tuple[bool, int]:
        now = time.monotonic()
        key = f"{client_fingerprint}:{path}"
        if key not in self._requests:
            self._prune(now)
            if len(self._requests) >= self.max_keys:
                # Preserve bounded memory under a high-cardinality abuse attempt.
                self._requests.pop(next(iter(self._requests)), None)
        attempts = self._requests[key]
        while attempts and attempts[0] <= now - self.window_seconds:
            attempts.popleft()
        if len(attempts) >= self.limit:
            retry_after = max(1, int(self.window_seconds - (now - attempts[0])) + 1)
            return False, retry_after
        attempts.append(now)
        return True, 0


def fingerprint_client(value: str, salt: str) -> str:
    """Return a short non-reversible value for aggregate abuse monitoring."""
    return hashlib.sha256(f"{salt}:{value}".encode()).hexdigest()[:16]


def apply_api_security_headers(response: Response) -> Response:
    """Apply browser-safe response defaults to JSON API responses only."""
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
    response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
    return response
