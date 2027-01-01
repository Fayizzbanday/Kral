import unittest

from kral.recon.robots import analyze_cors_response, parse_robots, parse_security_txt, security_txt_expired


class RobotsTests(unittest.TestCase):
    def test_parse_robots(self):
        parsed = parse_robots(
            "# comment\n"
            "User-agent: *\n"
            "Disallow: /admin/\n"
            "Disallow: /public/\n"
            "Allow: /public/docs\n"
            "Sitemap: https://example.com/sitemap.xml\n"
            "Crawl-delay: 10\n"
        )
        self.assertEqual(parsed["disallow"], ["/admin/", "/public/"])
        self.assertEqual(parsed["allow"], ["/public/docs"])
        self.assertEqual(parsed["sitemaps"], ["https://example.com/sitemap.xml"])
        self.assertEqual(parsed["interesting"], ["/admin/"])

    def test_parse_robots_empty_and_malformed(self):
        self.assertEqual(parse_robots(""), {"disallow": [], "allow": [], "sitemaps": [], "interesting": []})
        self.assertEqual(
            parse_robots("garbage line\nDisallow"),
            {"disallow": [], "allow": [], "sitemaps": [], "interesting": []},
        )

    def test_security_txt(self):
        fields = parse_security_txt(
            "\nContact: mailto:security@example.com\n"
            "Contact: https://example.com/security\n"
            "Expires: 2030-01-01T00:00:00Z\n"
            "Preferred-Languages: en\n"
        )
        self.assertEqual(fields["contact"], ["mailto:security@example.com", "https://example.com/security"])
        self.assertEqual(fields["expires"][0], "2030-01-01T00:00:00Z")
        self.assertFalse(security_txt_expired(fields))
        expired = parse_security_txt("Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z")
        self.assertTrue(security_txt_expired(expired))
        self.assertFalse(security_txt_expired({}))

    def test_analyze_cors_response(self):
        probe = "https://audit-probe.invalid"
        wildcard = analyze_cors_response(200, {"access-control-allow-origin": "*"}, probe)
        self.assertTrue(wildcard["wildcard"])
        self.assertFalse(wildcard["reflected"])
        reflected = analyze_cors_response(
            200,
            {"access-control-allow-origin": probe, "access-control-allow-credentials": "true"},
            probe,
        )
        self.assertTrue(reflected["reflected"])
        self.assertTrue(reflected["allowCredentials"])
        absent = analyze_cors_response(200, {}, probe)
        self.assertIsNone(absent["allowOrigin"])
        self.assertFalse(absent["reflected"])
        self.assertFalse(absent["wildcard"])


if __name__ == "__main__":
    unittest.main()
