import unittest

from kral.recon.merge import merge_recon_findings
from kral.store import normalize_finding
from kral.validation import create_finding
from tests.helpers import sample_engagement


def recon_result(target, signals):
    return {
        "target": target,
        "finalUrl": target,
        "scannedAt": "2026-01-01T00:00:00.000Z",
        "durationMs": 10,
        "statusCode": 200,
        "https": True,
        "redirects": [],
        "headers": {},
        "securityHeaders": [],
        "cookies": [],
        "tls": None,
        "dns": None,
        "robots": None,
        "securityTxt": None,
        "cors": None,
        "plainHttp": None,
        "tech": [],
        "signals": [
            {
                "id": signal["id"],
                "title": "Signal " + signal["id"],
                "severity": signal["severity"],
                "owasp": "A05",
                "evidence": "Evidence for " + signal["id"],
                "recommendation": "Fix " + signal["id"],
                "check": "test",
                **({"cwe": signal["cwe"]} if "cwe" in signal else {}),
            }
            for signal in signals
        ],
        "requestsMade": 1,
    }


class ReconMergeTests(unittest.TestCase):
    def test_merge_lifecycle(self):
        target = "https://example.com/"
        engagement = sample_engagement()

        first = merge_recon_findings(
            engagement,
            target,
            recon_result(target, [{"id": "csp-missing", "severity": "medium"}, {"id": "hsts-missing", "severity": "low", "cwe": "CWE-319"}]),
        )
        self.assertEqual(first, {"created": 2, "updated": 0, "removed": 0, "reopened": 0})
        self.assertEqual(len(engagement["findings"]), 2)
        hsts = next(finding for finding in engagement["findings"] if finding["title"] == "Signal hsts-missing")
        self.assertEqual(hsts["source"], "recon")
        self.assertEqual(hsts["cwe"], "CWE-319")
        self.assertEqual(hsts["status"], "open")
        self.assertEqual(hsts["bugClass"], "")
        self.assertIsNone(hsts["cvssScore"])

        hsts["status"] = "fixed"
        second = merge_recon_findings(
            engagement,
            target,
            recon_result(target, [{"id": "csp-missing", "severity": "high"}, {"id": "hsts-missing", "severity": "low", "cwe": "CWE-319"}]),
        )
        self.assertEqual(second, {"created": 0, "updated": 2, "removed": 0, "reopened": 1})
        csp = next(finding for finding in engagement["findings"] if finding["title"] == "Signal csp-missing")
        self.assertEqual(csp["severity"], "high")
        self.assertEqual(hsts["status"], "open")

        manual = create_finding({"title": "Manual bug", "severity": "high", "owasp": "A01"})
        manual["target"] = target
        engagement["findings"].append(manual)

        third = merge_recon_findings(engagement, target, recon_result(target, [{"id": "csp-missing", "severity": "medium"}]))
        self.assertEqual(third, {"created": 0, "updated": 1, "removed": 1, "reopened": 0})
        self.assertFalse(any(finding["title"] == "Signal hsts-missing" for finding in engagement["findings"]))
        self.assertTrue(any(finding["id"] == manual["id"] for finding in engagement["findings"]))

    def test_normalize_finding_defaults(self):
        finding = normalize_finding({"id": "x", "status": "open"})
        self.assertEqual(finding["description"], "")
        self.assertIsNone(finding["rewardAmount"])
        self.assertEqual(finding["rewardCurrency"], "USD")


if __name__ == "__main__":
    unittest.main()
