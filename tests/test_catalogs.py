import unittest

from kral.catalogs import cwe_name, is_active_finding_status, is_stride_category, risk_level, risk_score


class CatalogTests(unittest.TestCase):
    def test_risk_score(self):
        self.assertEqual(risk_score(3, 4), 12)
        self.assertEqual(risk_score(5, 5), 25)
        self.assertEqual(risk_score(0, 9), 5)
        self.assertEqual(risk_score(2.4, 3), 6)

    def test_risk_level(self):
        self.assertEqual(risk_level(25), "critical")
        self.assertEqual(risk_level(20), "critical")
        self.assertEqual(risk_level(19), "high")
        self.assertEqual(risk_level(12), "high")
        self.assertEqual(risk_level(11), "medium")
        self.assertEqual(risk_level(6), "medium")
        self.assertEqual(risk_level(5), "low")
        self.assertEqual(risk_level(1), "low")

    def test_stride_and_cwe(self):
        self.assertTrue(is_stride_category("Spoofing"))
        self.assertTrue(is_stride_category("Information Disclosure"))
        self.assertTrue(is_stride_category("Elevation of Privilege"))
        self.assertFalse(is_stride_category("Something else"))
        self.assertFalse(is_stride_category(None))
        self.assertEqual(cwe_name("cwe-79"), "Cross-site Scripting (XSS)")
        self.assertEqual(cwe_name("CWE-000"), "")

    def test_active_finding_statuses(self):
        for status in ("draft", "open", "confirmed", "submitted", "triaged"):
            self.assertTrue(is_active_finding_status(status), status)
        for status in ("resolved", "fixed", "duplicate", "informative", "false-positive", "accepted"):
            self.assertFalse(is_active_finding_status(status), status)


if __name__ == "__main__":
    unittest.main()
