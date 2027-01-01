import unittest

from kral.cvss import calculate_cvss, cvss_severity


class CvssTests(unittest.TestCase):
    def test_known_scores(self):
        critical = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertTrue(critical["valid"])
        self.assertEqual(critical["score"], 9.8)
        self.assertEqual(critical["severity"], "critical")

        high = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(high["score"], 8.8)
        self.assertEqual(high["severity"], "high")

        xss = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
        self.assertEqual(xss["score"], 6.1)
        self.assertEqual(xss["severity"], "medium")

        changed = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N")
        self.assertEqual(changed["score"], 6.4)

        medium = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N")
        self.assertEqual(medium["score"], 4.3)

        zero = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
        self.assertEqual(zero["score"], 0)
        self.assertEqual(zero["severity"], "none")

    def test_accepts_cvss_30_and_optional_metrics(self):
        result = calculate_cvss("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/E:F/RL:O/RC:C")
        self.assertTrue(result["valid"])
        self.assertEqual(result["score"], 6.1)

    def test_rejects_malformed_vectors(self):
        vectors = [
            "",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/XX:Y",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:Z",
            "CVSS:3.1/garbage",
        ]
        for vector in vectors:
            result = calculate_cvss(vector)
            self.assertFalse(result["valid"], vector)
            self.assertIsNone(result["score"], vector)
            self.assertTrue(result.get("error"), vector)

    def test_severity_bands(self):
        self.assertEqual(cvss_severity(0), "none")
        self.assertEqual(cvss_severity(0.1), "low")
        self.assertEqual(cvss_severity(3.9), "low")
        self.assertEqual(cvss_severity(4.0), "medium")
        self.assertEqual(cvss_severity(6.9), "medium")
        self.assertEqual(cvss_severity(7.0), "high")
        self.assertEqual(cvss_severity(8.9), "high")
        self.assertEqual(cvss_severity(9.0), "critical")
        self.assertEqual(cvss_severity(10), "critical")


if __name__ == "__main__":
    unittest.main()
