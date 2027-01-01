import unittest

from kral.recon.headers import analyze_headers, detect_tech, parse_set_cookies


class HeaderTests(unittest.TestCase):
    def test_missing_headers_on_https(self):
        result = analyze_headers({}, True, [])
        ids = [signal["id"] for signal in result["signals"]]
        for expected in (
            "hsts-missing",
            "csp-missing",
            "clickjacking-missing",
            "xcto-missing",
            "referrer-policy-missing",
            "permissions-policy-missing",
            "coop-missing",
        ):
            self.assertIn(expected, ids)
        hsts = next(header for header in result["securityHeaders"] if header["name"] == "Strict-Transport-Security")
        self.assertEqual(hsts["status"], "missing")
        self.assertEqual(hsts["severity"], "low")

    def test_hardened_headers(self):
        result = analyze_headers(
            {
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "camera=()",
                "cross-origin-opener-policy": "same-origin",
            },
            True,
            [],
        )
        ids = [signal["id"] for signal in result["signals"]]
        for absent in (
            "hsts-missing",
            "csp-missing",
            "clickjacking-missing",
            "xcto-missing",
            "referrer-policy-missing",
            "hsts-max-age",
        ):
            self.assertNotIn(absent, ids)

    def test_weak_csp_and_hsts(self):
        result = analyze_headers(
            {
                "strict-transport-security": "max-age=300",
                "content-security-policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval'",
            },
            True,
            [],
        )
        ids = [signal["id"] for signal in result["signals"]]
        self.assertIn("hsts-max-age", ids)
        self.assertIn("csp-weak", ids)

    def test_cookie_signals(self):
        result = analyze_headers({}, True, ["sid=abc; Path=/", "theme=dark; Path=/", "session=xyz; Path=/; SameSite=None"])
        ids = [signal["id"] for signal in result["signals"]]
        self.assertIn("cookie-insecure:sid", ids)
        self.assertIn("cookie-httponly:sid", ids)
        self.assertIn("cookie-samesite:sid", ids)
        self.assertIn("cookie-samesite-none:session", ids)
        self.assertNotIn("cookie-httponly:theme", ids)
        self.assertIn("cookie-insecure:theme", ids)

    def test_plain_http_suppresses_hsts_finding(self):
        result = analyze_headers({}, False, [])
        self.assertNotIn("hsts-missing", [signal["id"] for signal in result["signals"]])
        hsts = next(header for header in result["securityHeaders"] if header["name"] == "Strict-Transport-Security")
        self.assertEqual(hsts["severity"], "info")

    def test_parse_set_cookies(self):
        cookies = parse_set_cookies(["Session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"])
        self.assertEqual(
            cookies,
            [{"name": "Session", "secure": True, "httpOnly": True, "sameSite": "Lax", "issues": []}],
        )

    def test_detect_tech(self):
        tech = detect_tech(
            {"server": "nginx/1.24", "x-powered-by": "Express"},
            '<meta name="generator" content="WordPress 6.5"><link href="/wp-content/a.css">',
        )
        self.assertTrue(any("nginx/1.24" in entry for entry in tech))
        self.assertTrue(any("Express" in entry for entry in tech))
        self.assertTrue(any("WordPress 6.5" in entry for entry in tech))
        self.assertTrue(any("WordPress assets" in entry for entry in tech))


if __name__ == "__main__":
    unittest.main()
