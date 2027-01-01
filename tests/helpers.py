import copy
import datetime


def sample_engagement(overrides=None):
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    engagement = {
        "id": "eng-1",
        "name": "Sample Audit",
        "organization": "Acme",
        "authorizedBy": "CISO",
        "authorizationRef": "SOW-1",
        "contact": "security@acme.test",
        "startDate": "2026-01-01",
        "endDate": "2026-01-31",
        "authorizationAccepted": True,
        "scope": {"domains": ["example.com", "*.example.com"], "allowPrivateAddresses": False, "notes": ""},
        "targets": [],
        "recon": [],
        "findings": [],
        "checklist": {},
        "threats": [],
        "createdAt": timestamp,
        "updatedAt": timestamp,
    }
    if overrides:
        engagement.update(copy.deepcopy(overrides))
    return engagement
