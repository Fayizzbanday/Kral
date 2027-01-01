import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="kral-cli-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def run_cli(self, *args):
        env = dict(os.environ)
        env["NO_COLOR"] = "1"
        return subprocess.run(
            [sys.executable, "-m", "kral.cli", "--data-dir", self.dir, *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )

    def ok(self, *args):
        result = self.run_cli(*args)
        self.assertEqual(
            result.returncode,
            0,
            f"expected exit 0 for {' '.join(args)}\nstderr={result.stderr}\nstdout={result.stdout}",
        )
        return result

    def fail(self, *args):
        result = self.run_cli(*args)
        self.assertNotEqual(result.returncode, 0, f"expected failure for {' '.join(args)}\nstdout={result.stdout}")
        return result

    def test_version_help_catalogs_and_cvss(self):
        self.assertEqual(self.ok("--version").stdout.strip(), "2.0.0")
        help_output = self.ok("--help").stdout
        for command in ("engagements", "targets", "recon", "findings", "checklist", "threats", "report", "cvss", "catalog"):
            self.assertIn(command, help_output)
        self.assertIn("RECON", self.ok("help", "recon").stdout)

        self.assertEqual(len(json.loads(self.ok("catalog", "owasp", "--json").stdout)), 10)
        self.assertEqual(len(json.loads(self.ok("catalog", "checklist", "--json").stdout)), 65)
        cwe = json.loads(self.ok("catalog", "cwe", "--json").stdout)
        self.assertTrue(any(entry["id"] == "CWE-79" for entry in cwe))
        self.assertEqual(len(json.loads(self.ok("catalog", "stride", "--json").stdout)), 6)

        cvss = json.loads(self.ok("cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "--json").stdout)
        self.assertTrue(cvss["valid"])
        self.assertEqual(cvss["score"], 9.8)
        self.assertEqual(cvss["severity"], "critical")
        self.assertIn("Invalid CVSS vector", self.fail("cvss", "not-a-vector").stderr)
        self.assertIn("Unknown command", self.fail("unknown-command").stderr)
        self.assertIn("Unknown catalog", self.fail("catalog", "nope").stderr)

    def test_authorization_scope_and_targets(self):
        unconfirmed = self.fail(
            "engagements", "create", "--name", "Audit", "--scope", "example.com", "--authorized-by", "CISO", "--auth-ref", "SOW-1"
        )
        self.assertRegex(unconfirmed.stderr, r"authorization must be confirmed")

        bad_scope = self.fail(
            "engagements", "create", "--name", "Audit", "--scope", "http://example.com", "--authorized-by", "CISO",
            "--auth-ref", "SOW-1", "--confirm-authorized",
        )
        self.assertIn("Invalid scope entry", bad_scope.stderr)

        created = json.loads(self.ok(
            "engagements", "create", "--name", "Acme Audit", "--organization", "Acme",
            "--scope", "example.com,*.example.com", "--scope", "app.example.test:8443",
            "--authorized-by", "CISO", "--auth-ref", "SOW-2026-01", "--contact", "security@acme.test",
            "--start", "2026-01-01", "--end", "2026-01-31", "--confirm-authorized", "--json",
        ).stdout)
        self.assertTrue(created["authorizationAccepted"])
        self.assertEqual(created["scope"]["domains"], ["example.com", "*.example.com", "app.example.test:8443"])
        self.assertEqual(created["startDate"], "2026-01-01")
        self.assertEqual(created["endDate"], "2026-01-31")

        summaries = json.loads(self.ok("engagements", "list", "--json").stdout)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["id"], created["id"])

        self.assertIn("not in the authorized scope", self.fail("targets", "add", "https://evil.test/").stderr)
        self.assertIn("credentials", self.fail("targets", "add", "https://user:pass@example.com/").stderr)

        target = json.loads(self.ok("targets", "add", "https://example.com/", "--label", "Homepage", "--json").stdout)
        self.assertEqual(target["url"], "https://example.com/")
        self.assertEqual(target["label"], "Homepage")
        self.assertIn("already", self.fail("targets", "add", "https://example.com/").stderr)

        targets = json.loads(self.ok("targets", "list", "--json").stdout)
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["id"], target["id"])
        self.assertIn("not in the authorized scope", self.fail("recon", "https://evil.test/").stderr)

        updated = json.loads(
            self.ok("engagements", "update", "--name", "Acme Audit 2026", "--disallow-private", "--json").stdout
        )
        self.assertEqual(updated["name"], "Acme Audit 2026")
        self.assertFalse(updated["scope"]["allowPrivateAddresses"])

        self.assertIn("--force", self.fail("engagements", "delete").stderr)
        self.ok("engagements", "delete", "--force")
        self.assertEqual(len(json.loads(self.ok("engagements", "list", "--json").stdout)), 0)

    def test_bug_findings_checklist_threats_and_reports(self):
        created = json.loads(self.ok(
            "engagements", "create", "--name", "Bug Audit", "--scope", "example.com",
            "--authorized-by", "CISO", "--auth-ref", "SOW-BUG", "--confirm-authorized", "--json",
        ).stdout)

        description_file = os.path.join(self.dir, "description.md")
        steps_file = os.path.join(self.dir, "steps.md")
        request_file = os.path.join(self.dir, "request.txt")
        response_file = os.path.join(self.dir, "response.txt")
        with open(description_file, "w", encoding="utf-8") as handle:
            handle.write("Search query reflects unencoded input into HTML.")
        with open(steps_file, "w", encoding="utf-8") as handle:
            handle.write("1. Open /search?q=<script>alert(1)</script>\n2. Observe execution")
        with open(request_file, "w", encoding="utf-8") as handle:
            handle.write("GET /search?q=<script>alert(1)</script> HTTP/1.1\nHost: example.com")
        with open(response_file, "w", encoding="utf-8") as handle:
            handle.write("HTTP/1.1 200 OK\n\n<h1><script>alert(1)</script></h1>")

        self.assertIn(
            "severity must be",
            self.fail("findings", "add", "--title", "Bad", "--severity", "nope", "--owasp", "A03").stderr,
        )
        self.assertIn(
            "CWE-NNN",
            self.fail("findings", "add", "--title", "Bad CWE", "--severity", "low", "--owasp", "A03", "--cwe", "79").stderr,
        )
        self.assertIn(
            "Invalid CVSS vector",
            self.fail("findings", "add", "--title", "Bad CVSS", "--severity", "low", "--owasp", "A03", "--cvss", "CVSS:3.1/AV:N").stderr,
        )

        finding = json.loads(self.ok(
            "findings", "add",
            "--title", "Reflected XSS on /search",
            "--severity", "medium", "--owasp", "A03", "--bug-class", "XSS", "--cwe", "cwe-79",
            "--endpoint", "/search?q=", "--target", "https://example.com/", "--status", "submitted",
            "--cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "--description", "@" + description_file,
            "--steps", "@" + steps_file,
            "--request", "@" + request_file,
            "--response", "@" + response_file,
            "--impact", "Attacker can execute script in a victim session.",
            "--recommendation", "Encode output and deploy a strict CSP.",
            "--references", "https://owasp.org/www-community/attacks/xss/",
            "--reward", "500", "--currency", "usd", "--reported-at", "2026-01-05",
            "--report-url", "https://hackerone.com/reports/123", "--json",
        ).stdout)
        self.assertEqual(finding["cwe"], "CWE-79")
        self.assertEqual(finding["cvssScore"], 6.1)
        self.assertEqual(finding["rewardAmount"], 500)
        self.assertEqual(finding["rewardCurrency"], "USD")
        self.assertEqual(finding["status"], "submitted")
        self.assertIn("Search query reflects unencoded input", finding["description"])
        self.assertIn("1. Open /search", finding["steps"])

        submitted = json.loads(self.ok("findings", "list", "--status", "submitted", "--json").stdout)
        self.assertEqual(len(submitted), 1)
        self.assertEqual(submitted[0]["id"], finding["id"])
        self.assertEqual(len(json.loads(self.ok("findings", "list", "--severity", "high", "--json").stdout)), 0)

        edited = json.loads(self.ok(
            "findings", "edit", finding["id"][:8], "--status", "triaged", "--reward", "1000",
            "--cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "--json",
        ).stdout)
        self.assertEqual(edited["status"], "triaged")
        self.assertEqual(edited["cvssScore"], 9.8)
        self.assertEqual(edited["rewardAmount"], 1000)
        self.assertIn("Invalid CVSS vector", self.fail("findings", "edit", finding["id"], "--cvss", "CVSS:3.1/AV:N").stderr)

        status = json.loads(self.ok("findings", "status", finding["id"], "resolved", "--json").stdout)
        self.assertEqual(status["status"], "resolved")

        bug_report = self.ok("findings", "report", finding["id"][:8]).stdout
        for marker in (
            "# Bug Report — Reflected XSS on /search",
            "## Steps to Reproduce",
            "## HTTP Request",
            "## HTTP Response",
            "CWE-79 Cross-site Scripting (XSS)",
            "CVSS 3.1:** 9.8 (Critical)",
            "Reward:** 1000 USD",
            "Report URL:** https://hackerone.com/reports/123",
        ):
            self.assertIn(marker, bug_report, marker)
        bug_json_path = os.path.join(self.dir, "bug.json")
        self.ok("findings", "report", finding["id"], "--format", "json", "--output", bug_json_path)
        with open(bug_json_path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["finding"]["id"], finding["id"])

        checklist_json = json.loads(self.ok("checklist", "list", "--json").stdout)
        self.assertEqual(checklist_json["stats"]["total"], 65)
        self.assertEqual(len(checklist_json["items"]), 65)
        self.ok("checklist", "set", "A05-01", "fail", "--note", "CSP missing")
        checklist_filtered = json.loads(self.ok("checklist", "list", "--owasp", "A05", "--status", "fail", "--json").stdout)
        self.assertEqual(len(checklist_filtered["items"]), 1)
        self.assertEqual(checklist_filtered["items"][0]["note"], "CSP missing")
        self.assertIn("status must be", self.fail("checklist", "set", "A05-01", "bogus").stderr)
        self.assertIn("Unknown checklist item", self.fail("checklist", "set", "NOPE-01", "pass").stderr)

        self.assertIn(
            "STRIDE",
            self.fail("threats", "add", "--title", "Bad", "--category", "Nope", "--likelihood", "4", "--impact", "4").stderr,
        )
        threat = json.loads(self.ok(
            "threats", "add", "--title", "Session token replay", "--component", "Auth service",
            "--category", "Spoofing", "--likelihood", "4", "--impact", "4",
            "--description", "Captured tokens remain valid",
            "--mitigation", "Bind sessions to device and rotate on login", "--json",
        ).stdout)
        self.assertEqual(threat["likelihood"], 4)
        self.assertEqual(len(json.loads(self.ok("threats", "list", "--json").stdout)), 1)
        threat_edited = json.loads(
            self.ok("threats", "edit", threat["id"][:8], "--status", "mitigated", "--impact", "5", "--json").stdout
        )
        self.assertEqual(threat_edited["status"], "mitigated")
        self.assertEqual(threat_edited["impact"], 5)
        self.assertIn("--force", self.fail("threats", "remove", threat["id"]).stderr)

        report_md = self.ok("report", "--format", "md").stdout
        for marker in (
            "# Security Audit Report — Bug Audit",
            "Reflected XSS on /search",
            "CWE-79 Cross-site Scripting",
            "Session token replay",
        ):
            self.assertIn(marker, report_md, marker)
        report_path = os.path.join(self.dir, "report.json")
        self.ok("report", "--format", "json", "--output", report_path)
        with open(report_path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["engagement"]["id"], created["id"])
        self.ok("threats", "remove", threat["id"], "--force")
        self.assertEqual(len(json.loads(self.ok("threats", "list", "--json").stdout)), 0)

        self.assertIn("--force", self.fail("findings", "remove", finding["id"]).stderr)
        self.ok("findings", "remove", finding["id"], "--force")
        self.assertEqual(len(json.loads(self.ok("findings", "list", "--json").stdout)), 0)

    def test_active_engagement_and_engagement_flag(self):
        first = json.loads(self.ok(
            "engagements", "create", "--name", "Alpha", "--scope", "alpha.test",
            "--authorized-by", "A", "--auth-ref", "R1", "--confirm-authorized", "--json",
        ).stdout)
        second = json.loads(self.ok(
            "engagements", "create", "--name", "Beta", "--scope", "beta.test",
            "--authorized-by", "B", "--auth-ref", "R2", "--confirm-authorized", "--json",
        ).stdout)

        self.assertEqual(json.loads(self.ok("engagements", "show", "--json").stdout)["id"], second["id"])
        self.assertEqual(
            json.loads(self.ok("--engagement", "Alpha", "engagements", "show", "--json").stdout)["id"],
            first["id"],
        )

        self.ok("engagements", "use", first["id"][:8])
        self.assertEqual(json.loads(self.ok("engagements", "show", "--json").stdout)["id"], first["id"])
        self.assertIn("not in the authorized scope", self.fail("targets", "add", "https://beta.test/").stderr)
        self.assertIn("not found", self.fail("engagements", "show", "Missing").stderr)


if __name__ == "__main__":
    unittest.main()
