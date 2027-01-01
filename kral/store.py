import json
import os
import uuid

from .catalogs import CHECKLIST, is_active_finding_status
from .errors import KralError

STRING_FINDING_FIELDS = (
    "bugClass",
    "cwe",
    "endpoint",
    "description",
    "steps",
    "impact",
    "request",
    "response",
    "references",
    "cvssVector",
    "reportUrl",
    "reportedAt",
)


def normalize_finding(finding):
    result = dict(finding)
    for key in STRING_FINDING_FIELDS:
        if result.get(key) is None:
            result[key] = ""
    result.setdefault("cvssScore", None)
    result.setdefault("rewardAmount", None)
    if not result.get("rewardCurrency"):
        result["rewardCurrency"] = "USD"
    return result


def normalize_engagement(engagement):
    result = dict(engagement)
    result["findings"] = [normalize_finding(entry) for entry in engagement.get("findings", [])]
    return result


def is_high_or_critical(severity):
    return severity in ("critical", "high")


class WorkspaceStore:
    def __init__(self, data_dir):
        os.makedirs(data_dir, exist_ok=True)
        self.file_path = os.path.join(data_dir, "workspace.json")
        self.engagements = []
        self.active_id = None
        if os.path.exists(self.file_path):
            with open(self.file_path, encoding="utf-8") as handle:
                parsed = json.load(handle)
            raw_engagements = parsed.get("engagements", [])
            if isinstance(raw_engagements, list):
                self.engagements = [normalize_engagement(entry) for entry in raw_engagements if isinstance(entry, dict)]
            active = parsed.get("activeId")
            self.active_id = active if isinstance(active, str) else None
            if self.active_id and not any(entry.get("id") == self.active_id for entry in self.engagements):
                self.active_id = None

    def _persist(self):
        payload = {
            "version": 1,
            "activeId": self.active_id,
            "engagements": self.engagements,
        }
        temporary = f"{self.file_path}.{uuid.uuid4().hex}.tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        os.replace(temporary, self.file_path)

    def get_active_id(self):
        return self.active_id

    def set_active(self, engagement_id):
        engagement = self.get(engagement_id)
        if not engagement:
            raise KralError("Engagement not found")
        self.active_id = engagement_id
        self._persist()
        return engagement

    def list(self):
        return sorted(self.engagements, key=lambda entry: entry.get("updatedAt") or "", reverse=True)

    def summaries(self):
        summaries = []
        for engagement in self.list():
            active = [
                finding
                for finding in engagement.get("findings", [])
                if is_active_finding_status(finding.get("status"))
            ]
            summaries.append({
                "id": engagement.get("id"),
                "name": engagement.get("name"),
                "organization": engagement.get("organization"),
                "scopeDomains": engagement.get("scope", {}).get("domains", []),
                "authorizationAccepted": engagement.get("authorizationAccepted"),
                "startDate": engagement.get("startDate"),
                "endDate": engagement.get("endDate"),
                "targetCount": len(engagement.get("targets", [])),
                "scannedCount": len(engagement.get("recon", [])),
                "openFindings": len(active),
                "highFindings": len([finding for finding in active if is_high_or_critical(finding.get("severity"))]),
                "threatCount": len(engagement.get("threats", [])),
                "checklistTested": len([
                    state for state in engagement.get("checklist", {}).values() if state.get("status") != "untested"
                ]),
                "createdAt": engagement.get("createdAt"),
                "updatedAt": engagement.get("updatedAt"),
            })
        return summaries

    def get(self, engagement_id):
        for engagement in self.engagements:
            if engagement.get("id") == engagement_id:
                return engagement
        return None

    def create(self, engagement):
        self.engagements.append(engagement)
        self._persist()
        return engagement

    def replace(self, engagement_id, engagement):
        for index, entry in enumerate(self.engagements):
            if entry.get("id") == engagement_id:
                self.engagements[index] = engagement
                self._persist()
                return engagement
        raise KralError("Engagement not found")

    def delete(self, engagement_id):
        for index, entry in enumerate(self.engagements):
            if entry.get("id") == engagement_id:
                self.engagements.pop(index)
                if self.active_id == engagement_id:
                    self.active_id = None
                self._persist()
                return True
        return False
