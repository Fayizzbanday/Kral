import uuid

from ..util import now_iso


def merge_recon_findings(engagement, target_url, recon):
    timestamp = now_iso()
    signal_keys = {f"{target_url}::{signal['id']}" for signal in recon.get("signals", [])}
    created = 0
    updated = 0
    reopened = 0

    for signal in recon.get("signals", []):
        dedupe_key = f"{target_url}::{signal['id']}"
        existing = next(
            (finding for finding in engagement["findings"] if finding.get("dedupeKey") == dedupe_key),
            None,
        )
        if existing is not None:
            existing["title"] = signal["title"]
            existing["severity"] = signal["severity"]
            existing["owasp"] = signal["owasp"]
            existing["evidence"] = signal["evidence"]
            existing["recommendation"] = signal["recommendation"]
            existing["target"] = target_url
            if signal.get("cwe"):
                existing["cwe"] = signal["cwe"]
            if existing.get("status") == "fixed":
                existing["status"] = "open"
                reopened += 1
            existing["updatedAt"] = timestamp
            updated += 1
        else:
            engagement["findings"].append({
                "id": str(uuid.uuid4()),
                "title": signal["title"],
                "severity": signal["severity"],
                "owasp": signal["owasp"],
                "source": "recon",
                "target": target_url,
                "evidence": signal["evidence"],
                "recommendation": signal["recommendation"],
                "status": "open",
                "dedupeKey": dedupe_key,
                "bugClass": "",
                "cwe": signal.get("cwe", ""),
                "endpoint": "",
                "description": "",
                "steps": "",
                "impact": "",
                "request": "",
                "response": "",
                "references": "",
                "cvssVector": "",
                "cvssScore": None,
                "reportUrl": "",
                "reportedAt": "",
                "rewardAmount": None,
                "rewardCurrency": "USD",
                "createdAt": timestamp,
                "updatedAt": timestamp,
            })
            created += 1

    before = len(engagement["findings"])
    engagement["findings"] = [
        finding
        for finding in engagement["findings"]
        if not (
            finding.get("source") == "recon"
            and finding.get("target") == target_url
            and finding.get("dedupeKey")
            and finding["dedupeKey"] not in signal_keys
            and finding.get("status") == "open"
        )
    ]
    removed = before - len(engagement["findings"])
    return {"created": created, "updated": updated, "removed": removed, "reopened": reopened}
