import unittest

from fastapi.responses import JSONResponse
from pydantic import ValidationError

from backend.app.config import Settings
from backend.app.monitoring import RequestRateLimiter, apply_api_security_headers, fingerprint_client


class SecurityControlTests(unittest.TestCase):
    def test_rate_limiter_blocks_and_bounds_client_keys(self):
        limiter = RequestRateLimiter(limit=2, window_seconds=60, max_keys=2)
        self.assertEqual(limiter.allow("member-a", "/api/v1/analyze/link"), (True, 0))
        self.assertEqual(limiter.allow("member-a", "/api/v1/analyze/link"), (True, 0))
        allowed, retry_after = limiter.allow("member-a", "/api/v1/analyze/link")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)
        limiter.allow("member-b", "/api/v1/analyze/link")
        limiter.allow("member-c", "/api/v1/analyze/link")
        self.assertLessEqual(len(limiter._requests), 2)

    def test_monitoring_fingerprint_does_not_expose_the_client_value(self):
        value = "203.0.113.7"
        fingerprint = fingerprint_client(value, "a-private-monitoring-salt-value")
        self.assertEqual(len(fingerprint), 16)
        self.assertNotIn(value, fingerprint)
        self.assertEqual(fingerprint, fingerprint_client(value, "a-private-monitoring-salt-value"))

    def test_api_responses_have_private_browser_security_headers(self):
        response = apply_api_security_headers(JSONResponse({"ok": True}))
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.headers["x-frame-options"], "DENY")
        self.assertIn("default-src 'none'", response.headers["content-security-policy"])

    def test_production_requires_exact_https_origin_and_secret_salt(self):
        with self.assertRaises(ValidationError):
            Settings(environment="production", allowed_origins="http://localhost:5173", security_monitoring_salt="short")
        configured = Settings(environment="production", allowed_origins="https://veri-suri.vercel.app", security_monitoring_salt="a-unique-production-salt-with-at-least-32-characters")
        self.assertEqual(configured.origins, ["https://veri-suri.vercel.app"])


if __name__ == "__main__":
    unittest.main()
