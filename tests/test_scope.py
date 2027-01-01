import unittest

from kral.errors import KralError
from kral.scope import host_matches_scope, is_blocked_ip, parse_scope, parse_scope_entry, validate_scoped_url

SCOPE = {
    "domains": ["example.com", "*.example.com", "app.example.test:8443"],
    "allowPrivateAddresses": False,
    "notes": "",
}


class ScopeTests(unittest.TestCase):
    def test_parse_scope_entry_accepts(self):
        self.assertEqual(parse_scope_entry("example.com"), {"host": "example.com", "port": None, "wildcard": False})
        self.assertEqual(parse_scope_entry("*.Example.COM."), {"host": "example.com", "port": None, "wildcard": True})
        self.assertEqual(
            parse_scope_entry("app.example.test:8443"),
            {"host": "app.example.test", "port": 8443, "wildcard": False},
        )
        self.assertEqual(
            parse_scope_entry("*.example.com:443"),
            {"host": "example.com", "port": 443, "wildcard": True},
        )

    def test_parse_scope_entry_rejects(self):
        for raw in ("", "http://example.com", "user@example.com", "example.com:99999", "*.com", "bad host"):
            self.assertIsNone(parse_scope_entry(raw), raw)

    def test_host_matches_scope(self):
        entries = parse_scope(SCOPE["domains"])
        self.assertTrue(host_matches_scope("example.com", 443, entries))
        self.assertTrue(host_matches_scope("www.example.com", 443, entries))
        self.assertTrue(host_matches_scope("deep.www.example.com", 443, entries))
        self.assertFalse(host_matches_scope("notexample.com", 443, entries))
        self.assertTrue(host_matches_scope("app.example.test", 8443, entries))
        self.assertFalse(host_matches_scope("app.example.test", 443, entries))

    def test_validate_scoped_url(self):
        self.assertEqual(validate_scoped_url("https://example.com/", SCOPE), "https://example.com/")
        self.assertEqual(validate_scoped_url("https://api.example.com/login", SCOPE), "https://api.example.com/login")
        self.assertEqual(validate_scoped_url("https://app.example.test:8443/", SCOPE), "https://app.example.test:8443/")
        self.assertEqual(validate_scoped_url("https://example.com:443/", SCOPE), "https://example.com/")
        denied = [
            "https://app.example.test/",
            "https://evil.test/",
            "http://notexample.com/",
            "ftp://example.com/",
            "https://user:pass@example.com/",
            "not a url",
        ]
        for raw in denied:
            with self.assertRaises(KralError, msg=raw):
                validate_scoped_url(raw, SCOPE)

    def test_is_blocked_ip_always_blocked(self):
        for address in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "ff02::1", "2001:db8::1", "::ffff:127.0.0.1", "not-an-ip"):
            self.assertTrue(is_blocked_ip(address, False), address)
            self.assertTrue(is_blocked_ip(address, True), address)
        self.assertFalse(is_blocked_ip("8.8.8.8", False))
        self.assertFalse(is_blocked_ip("::ffff:8.8.8.8", False))
        self.assertFalse(is_blocked_ip("2606:4700:4700::1111", False))

    def test_is_blocked_ip_private_gated(self):
        for address in ("10.0.0.5", "192.168.1.20", "172.16.4.4", "fc00::10"):
            self.assertTrue(is_blocked_ip(address, False), address)
            self.assertFalse(is_blocked_ip(address, True), address)


if __name__ == "__main__":
    unittest.main()
