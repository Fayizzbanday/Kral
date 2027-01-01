import json
import os
import shutil
import tempfile
import unittest

from kral.report import generate_finding_report, generate_report
from kral.store import WorkspaceStore
from tests.helpers import sample_engagement


class StoreReportTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="kral-store-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def test_store_persists_and_tracks_active(self):
        store = WorkspaceStore(self.dir)
        engagement = sample_engagement()
        store.create(engagement)
        self.assertEqual(len(store.list()), 1)
        self.assertEqual(store.summaries()[0]["targetCount"], 0)
        store.set_active("eng-1")
        reloaded = WorkspaceStore(self.dir)
        self.assertEqual(reloaded.get("eng-1")["name"], "Sample Audit")
        self.assertEqual(reloaded.get_active_id(), "eng-1")
        self.assertTrue(reloaded.delete("eng-1"))
        self.assertFalse(reloaded.delete("eng-1"))
        self.assertIsNone(WorkspaceStore(self.dir).get_active_id())
        self.assertEqual(len(WorkspaceStore(self.dir).list()), 0)

    def test_summaries_count_active_statuses(self):
        engagement = sample_engagement({
            "findings": [
                {"id": "f1", "title": "A", "severity": "high", "status": "submitted"},
                {"id": "f2", "title": "B", "severity": "low", "status": "triaged"},
                {"id": "f3", "title": "C", "severity": "critical", "status": "resolved"},
                {"id": "f4", "title": "D", "severity": "medium", "status": "open"},
            ],
        })
        WorkspaceStore(self.dir).create(engagement)
        summary = WorkspaceStore(self.dir).summaries()[0]
        self.assertEqual(summary["openFindings"], 3)
        self.assertEqual(summary["highFindings"], 1)

    def test_legacy_findings_are_normalized(self):
        legacy = sample_engagement()
        legacy["findings"] = [{
            "id": "legacy-1",
            "title": "Old finding",
            "severity": "low",
            "owasp": "A05",
            "source": "manual",
            "target": None,
            "evidence": "legacy evidence",
            "recommendation": "legacy recommendation",
            "status": "open",
            "createdAt": "2026-01-01T00:00:00.000Z",
            "updatedAt": "2026-01-01T00:00:00.000Z",
        }]
        with open(os.path.join(self.dir, "workspace.json"), "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "engagements": [legacy]}, handle)
        finding = WorkspaceStore(self.dir).get("eng-1")["findings"][0]
        self.assertEqual(finding["title"], "Old finding")
        self.assertEqual(finding["bugClass"], "")
        self.assertEqual(finding["cwe"], "")
        self.assertEqual(finding["description"], "")
        self.assertEqual(finding["cvssVector"], "")
        self.assertIsNone(finding["cvssScore"])
        self.assertIsNone(finding["rewardAmount"])
        self.assertEqual(finding["rewardCurrency"], "USD")

    def _engagement(self):
        return sample_engagement({
            "findings": [{
                "id": "f1",
                "title": "Reflected XSS on /search",
                "severity": "medium",
                "owasp": "A03",
                "source": "manual",
                "target": "https://example.com",
                "evidence": "Payload executed in the response page.",
                "recommendation": "Encode output and deploy a strict CSP.",
                "status": "open",
                "bugClass": "XSS",
                "cwe": "CWE-79",
                "endpoint": "/search?q=",
                "description": "Search query reflects unencoded input into HTML.",
                "steps": "1. Open /search?q=<script>alert(1)</script>\n2. Observe execution",
                "impact": "Attacker can execute script in a victim session.",
                "request": "GET /search?q=<script>alert(1)</script> HTTP/1.1",
                "response": "HTTP/1.1 200 OK\n\n<h1><script>alert(1)</script></h1>",
                "references": "https://owasp.org/www-community/attacks/xss/",
                "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "cvssScore": 6.1,
                "reportUrl": "https://hackerone.com/reports/123",
                "reportedAt": "2026-01-05",
                "rewardAmount": 500,
                "rewardCurrency": "USD",
                "createdAt": "2026-01-02T00:00:00.000Z",
                "updatedAt": "2026-01-02T00:00:00.000Z",
            }],
            "checklist": {"A05-01": {"status": "fail", "note": "Confirmed missing CSP"}},
            "threats": [{
                "id": "t1",
                "title": "Session replay",
                "component": "Auth service",
                "category": "Spoofing",
                "description": "Stolen session tokens remain valid.",
                "likelihood": 4,
                "impact": 4,
                "mitigation": "Bind sessions to device and rotate on login.",
                "status": "open",
                "createdAt": "2026-01-02T00:00:00.000Z",
                "updatedAt": "2026-01-02T00:00:00.000Z",
            }],
        })

    def test_generate_report(self):
        engagement = self._engagement()
        report = generate_report(engagement, "2026-01-03T00:00:00.000Z")
        for marker in (
            "# Security Audit Report — Sample Audit",
            "example.com",
            "Reflected XSS on /search",
            "A03 Injection",
            "CWE-79 Cross-site Scripting (XSS)",
            "**CVSS:** 6.1 (Medium)",
            "Steps to reproduce",
            "HTTP request",
            "Reward 500 USD",
            "Confirmed missing CSP",
            "Session replay",
            "| 16 | high |",
            "Methodology & Limitations",
        ):
            self.assertIn(marker, report, marker)

    def test_generate_finding_report(self):
        engagement = self._engagement()
        report = generate_finding_report(engagement, engagement["findings"][0], "2026-01-03T00:00:00.000Z")
        for marker in (
            "# Bug Report — Reflected XSS on /search",
            "## Steps to Reproduce",
            "## HTTP Request",
            "## HTTP Response",
            "CWE-79 Cross-site Scripting (XSS)",
            "**CVSS 3.1:** 6.1 (Medium)",
            "**Report URL:** https://hackerone.com/reports/123",
            "**Reward:** 500 USD",
            "1. Open /search?q=<script>alert(1)</script>",
            "## Recommendation",
        ):
            self.assertIn(marker, report, marker)


if __name__ == "__main__":
    unittest.main()
