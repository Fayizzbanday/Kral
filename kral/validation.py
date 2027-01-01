import copy
import re
import uuid

from .catalogs import (
    CHECKLIST_STATUSES,
    CWE_ENTRIES,
    FINDING_STATUSES,
    OWASP_CATEGORIES,
    SEVERITIES,
    THREAT_STATUSES,
    is_stride_category,
)
from .cvss import calculate_cvss
from .errors import KralError
from .scope import parse_scope_entry
from .util import now_iso

OWASP_IDS = tuple(category["id"] for category in OWASP_CATEGORIES)


def optional_string(value, field, maximum=500):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise KralError(f"{field} must be a string")
    if len(value) > maximum:
        raise KralError(f"{field} exceeds {maximum} characters")
    return value.strip()


def required_string(value, field, maximum=500):
    trimmed = optional_string(value, field, maximum)
    if not trimmed:
        raise KralError(f"{field} is required")
    return trimmed


def is_one_of(value, options):
    return isinstance(value, str) and value in options


def validate_date(value, field):
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", value or ""):
        raise KralError(f"{field} must use YYYY-MM-DD format")
    try:
        year, month, day = (int(part) for part in value.split("-"))
        import datetime
        datetime.date(year, month, day)
    except ValueError:
        raise KralError(f"{field} is not a valid date")
    return value


def validate_date_order(start_date, end_date):
    if start_date and end_date and end_date < start_date:
        raise KralError("endDate must be on or after startDate")


def parse_scope_input(value):
    if not isinstance(value, dict):
        raise KralError("scope is required")
    domains_input = value.get("domains")
    if not isinstance(domains_input, list):
        raise KralError("scope.domains must be an array of hosts")
    allow_private = value.get("allowPrivateAddresses")
    if allow_private is not None and not isinstance(allow_private, bool):
        raise KralError("scope.allowPrivateAddresses must be a boolean")

    domains = []
    for entry in domains_input:
        if not isinstance(entry, str):
            raise KralError("scope.domains entries must be strings")
        trimmed = entry.strip().lower()
        if not trimmed:
            continue
        if not parse_scope_entry(trimmed):
            raise KralError(f'Invalid scope entry "{entry}". Use host, *.host, or host:port.')
        if trimmed not in domains:
            domains.append(trimmed)
        if len(domains) > 50:
            raise KralError("A maximum of 50 scope entries is supported")
    if not domains:
        raise KralError("At least one authorized host is required in scope")

    notes = ""
    if "notes" in value:
        if not isinstance(value["notes"], str):
            raise KralError("scope.notes must be a string")
        if len(value["notes"]) > 2000:
            raise KralError("scope.notes exceeds 2000 characters")
        notes = value["notes"].strip()

    return {"domains": domains, "allowPrivateAddresses": allow_private is True, "notes": notes}


def create_engagement(data):
    if data.get("authorizationAccepted") is not True:
        raise KralError("Written authorization must be confirmed before creating an engagement (pass --confirm-authorized)")
    name = required_string(data.get("name"), "name", 120)
    organization = optional_string(data.get("organization"), "organization", 200)
    authorized_by = required_string(data.get("authorizedBy"), "authorizedBy", 200)
    authorization_ref = required_string(data.get("authorizationRef"), "authorizationRef", 200)
    contact = optional_string(data.get("contact"), "contact", 200)
    start_date = validate_date(required_string(data.get("startDate"), "startDate", 10), "startDate")
    end_date = validate_date(required_string(data.get("endDate"), "endDate", 10), "endDate")
    validate_date_order(start_date, end_date)
    scope = parse_scope_input(data.get("scope"))
    timestamp = now_iso()
    return {
        "id": str(uuid.uuid4()),
        "name": name,
        "organization": organization,
        "authorizedBy": authorized_by,
        "authorizationRef": authorization_ref,
        "contact": contact,
        "startDate": start_date,
        "endDate": end_date,
        "authorizationAccepted": True,
        "scope": scope,
        "targets": [],
        "recon": [],
        "findings": [],
        "checklist": {},
        "threats": [],
        "createdAt": timestamp,
        "updatedAt": timestamp,
    }


def apply_engagement_patch(engagement, data):
    updated = copy.deepcopy(engagement)
    if "name" in data:
        updated["name"] = required_string(data.get("name"), "name", 120)
    if "organization" in data:
        updated["organization"] = optional_string(data.get("organization"), "organization", 200)
    if "authorizedBy" in data:
        updated["authorizedBy"] = optional_string(data.get("authorizedBy"), "authorizedBy", 200)
    if "authorizationRef" in data:
        updated["authorizationRef"] = optional_string(data.get("authorizationRef"), "authorizationRef", 200)
    if "contact" in data:
        updated["contact"] = optional_string(data.get("contact"), "contact", 200)
    if "startDate" in data:
        updated["startDate"] = validate_date(required_string(data.get("startDate"), "startDate", 10), "startDate")
    if "endDate" in data:
        updated["endDate"] = validate_date(required_string(data.get("endDate"), "endDate", 10), "endDate")
    validate_date_order(updated["startDate"], updated["endDate"])
    if "authorizationAccepted" in data:
        if not isinstance(data.get("authorizationAccepted"), bool):
            raise KralError("authorizationAccepted must be a boolean")
        updated["authorizationAccepted"] = data["authorizationAccepted"]
    if "scope" in data:
        updated["scope"] = parse_scope_input(data.get("scope"))
    updated["updatedAt"] = now_iso()
    return updated


def parse_severity(value):
    if not is_one_of(value, SEVERITIES):
        raise KralError("severity must be critical, high, medium, low, or info")
    return value


def parse_owasp(value):
    if not is_one_of(value, OWASP_IDS):
        raise KralError("owasp must be an A01–A10 identifier")
    return value


def parse_score(value, field):
    if isinstance(value, bool):
        numeric = float("nan")
    elif isinstance(value, (int, float)):
        numeric = value
    elif isinstance(value, str) and value.strip() != "":
        try:
            numeric = float(value)
        except ValueError:
            numeric = float("nan")
    else:
        numeric = float("nan")
    if isinstance(numeric, float) and not numeric.is_integer():
        raise KralError(f"{field} must be an integer from 1 to 5")
    if numeric != numeric or numeric < 1 or numeric > 5:
        raise KralError(f"{field} must be an integer from 1 to 5")
    return int(numeric)


def parse_cvss_vector_input(value):
    raw = optional_string(value, "cvssVector", 200)
    if not raw:
        return {"cvssVector": "", "cvssScore": None}
    result = calculate_cvss(raw)
    if not result.get("valid") or result.get("score") is None:
        raise KralError(f"Invalid CVSS vector: {result.get('error', 'unknown error')}")
    return {"cvssVector": raw, "cvssScore": result["score"]}


def parse_cwe(value):
    raw = optional_string(value, "cwe", 20).upper()
    if not raw:
        return ""
    if not re.match(r"^CWE-\d{1,4}$", raw):
        raise KralError("cwe must use the CWE-NNN format")
    return raw


def parse_optional_date(value, field):
    raw = optional_string(value, field, 12)
    if not raw:
        return ""
    return validate_date(raw, field)


def parse_reward_amount(value):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        numeric = float("nan")
    elif isinstance(value, (int, float)):
        numeric = value
    elif isinstance(value, str):
        try:
            numeric = float(value)
        except ValueError:
            numeric = float("nan")
    else:
        numeric = float("nan")
    if numeric != numeric or numeric < 0 or numeric > 1000000000:
        raise KralError("rewardAmount must be a non-negative number")
    return round(numeric, 2)


def parse_reward_currency(value):
    raw = optional_string(value, "rewardCurrency", 8)
    return raw.upper() if raw else "USD"


def parse_finding_status(value):
    if not is_one_of(value, FINDING_STATUSES):
        raise KralError(f"status must be one of: {', '.join(FINDING_STATUSES)}")
    return value


def parse_checklist_status(value):
    if not is_one_of(value, CHECKLIST_STATUSES):
        raise KralError("status must be untested, pass, fail, or na")
    return value


def parse_threat_status(value):
    if not is_one_of(value, THREAT_STATUSES):
        raise KralError("status must be open, mitigated, or accepted")
    return value


def create_finding(data):
    title = required_string(data.get("title"), "title", 240)
    severity = parse_severity(data.get("severity"))
    owasp = parse_owasp(data.get("owasp"))
    source = "checklist" if data.get("source") == "checklist" else "manual"
    evidence = data.get("evidence")
    if evidence is None:
        evidence = "Checklist item marked fail during manual review." if source == "checklist" else ""
    evidence = optional_string(evidence, "evidence", 4000)
    recommendation = optional_string(data.get("recommendation"), "recommendation", 4000)
    target = optional_string(data.get("target"), "target", 500) or None
    status = "open" if data.get("status") is None else parse_finding_status(data.get("status"))
    cvss = parse_cvss_vector_input(data.get("cvssVector"))
    timestamp = now_iso()
    return {
        "id": str(uuid.uuid4()),
        "title": title,
        "severity": severity,
        "owasp": owasp,
        "source": source,
        "target": target,
        "evidence": evidence,
        "recommendation": recommendation,
        "status": status,
        "bugClass": optional_string(data.get("bugClass"), "bugClass", 80),
        "cwe": parse_cwe(data.get("cwe")),
        "endpoint": optional_string(data.get("endpoint"), "endpoint", 500),
        "description": optional_string(data.get("description"), "description", 8000),
        "steps": optional_string(data.get("steps"), "steps", 8000),
        "impact": optional_string(data.get("impact"), "impact", 4000),
        "request": optional_string(data.get("request"), "request", 8000),
        "response": optional_string(data.get("response"), "response", 8000),
        "references": optional_string(data.get("references"), "references", 2000),
        "cvssVector": cvss["cvssVector"],
        "cvssScore": cvss["cvssScore"],
        "reportUrl": optional_string(data.get("reportUrl"), "reportUrl", 1000),
        "reportedAt": parse_optional_date(data.get("reportedAt"), "reportedAt"),
        "rewardAmount": parse_reward_amount(data.get("rewardAmount")),
        "rewardCurrency": parse_reward_currency(data.get("rewardCurrency")),
        "createdAt": timestamp,
        "updatedAt": timestamp,
    }


def apply_finding_patch(finding, data):
    updated = dict(finding)
    if "title" in data:
        updated["title"] = required_string(data.get("title"), "title", 240)
    if "severity" in data:
        updated["severity"] = parse_severity(data.get("severity"))
    if "owasp" in data:
        updated["owasp"] = parse_owasp(data.get("owasp"))
    if "evidence" in data:
        updated["evidence"] = optional_string(data.get("evidence"), "evidence", 4000)
    if "recommendation" in data:
        updated["recommendation"] = optional_string(data.get("recommendation"), "recommendation", 4000)
    if "target" in data:
        target = data.get("target")
        updated["target"] = None if target is None else (optional_string(target, "target", 500) or None)
    if "status" in data:
        updated["status"] = parse_finding_status(data.get("status"))
    if "bugClass" in data:
        updated["bugClass"] = optional_string(data.get("bugClass"), "bugClass", 80)
    if "cwe" in data:
        updated["cwe"] = parse_cwe(data.get("cwe"))
    if "endpoint" in data:
        updated["endpoint"] = optional_string(data.get("endpoint"), "endpoint", 500)
    if "description" in data:
        updated["description"] = optional_string(data.get("description"), "description", 8000)
    if "steps" in data:
        updated["steps"] = optional_string(data.get("steps"), "steps", 8000)
    if "impact" in data:
        updated["impact"] = optional_string(data.get("impact"), "impact", 4000)
    if "request" in data:
        updated["request"] = optional_string(data.get("request"), "request", 8000)
    if "response" in data:
        updated["response"] = optional_string(data.get("response"), "response", 8000)
    if "references" in data:
        updated["references"] = optional_string(data.get("references"), "references", 2000)
    if "cvssVector" in data:
        cvss = parse_cvss_vector_input(data.get("cvssVector"))
        updated["cvssVector"] = cvss["cvssVector"]
        updated["cvssScore"] = cvss["cvssScore"]
    if "reportUrl" in data:
        updated["reportUrl"] = optional_string(data.get("reportUrl"), "reportUrl", 1000)
    if "reportedAt" in data:
        updated["reportedAt"] = parse_optional_date(data.get("reportedAt"), "reportedAt")
    if "rewardAmount" in data:
        updated["rewardAmount"] = parse_reward_amount(data.get("rewardAmount"))
    if "rewardCurrency" in data:
        updated["rewardCurrency"] = parse_reward_currency(data.get("rewardCurrency"))
    updated["updatedAt"] = now_iso()
    return updated


def create_threat(data):
    title = required_string(data.get("title"), "title", 200)
    category = data.get("category")
    if not is_stride_category(category):
        raise KralError("category must be one of the STRIDE categories: Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege")
    status = "open" if data.get("status") is None else parse_threat_status(data.get("status"))
    timestamp = now_iso()
    return {
        "id": str(uuid.uuid4()),
        "title": title,
        "component": optional_string(data.get("component"), "component", 200),
        "category": category,
        "description": optional_string(data.get("description"), "description", 2000),
        "likelihood": parse_score(data.get("likelihood"), "likelihood"),
        "impact": parse_score(data.get("impact"), "impact"),
        "mitigation": optional_string(data.get("mitigation"), "mitigation", 2000),
        "status": status,
        "createdAt": timestamp,
        "updatedAt": timestamp,
    }


def apply_threat_patch(threat, data):
    updated = dict(threat)
    if "title" in data:
        updated["title"] = required_string(data.get("title"), "title", 200)
    if "component" in data:
        updated["component"] = optional_string(data.get("component"), "component", 200)
    if "category" in data:
        if not is_stride_category(data.get("category")):
            raise KralError("category must be one of the STRIDE categories: Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege")
        updated["category"] = data["category"]
    if "description" in data:
        updated["description"] = optional_string(data.get("description"), "description", 2000)
    if "mitigation" in data:
        updated["mitigation"] = optional_string(data.get("mitigation"), "mitigation", 2000)
    if "likelihood" in data:
        updated["likelihood"] = parse_score(data.get("likelihood"), "likelihood")
    if "impact" in data:
        updated["impact"] = parse_score(data.get("impact"), "impact")
    if "status" in data:
        updated["status"] = parse_threat_status(data.get("status"))
    updated["updatedAt"] = now_iso()
    return updated
