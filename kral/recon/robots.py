import re
from datetime import datetime, timezone

INTERESTING_PATH = re.compile(
    r"admin|login|dashboard|internal|private|api|config|backup|secret|debug|test|staging|portal|account|user|graphql|cgi-bin|console|manage",
    re.I,
)


def _unique_push(target, value, limit=100):
    if not value or len(target) >= limit or value in target:
        return
    target.append(value)


def parse_robots(text):
    parsed = {"disallow": [], "allow": [], "sitemaps": [], "interesting": []}
    for raw_line in text.splitlines()[:5000]:
        line = re.sub(r"#.*$", "", raw_line).strip()
        if not line or ":" not in line:
            continue
        field, value = line.split(":", 1)
        field = field.strip().lower()
        value = value.strip()
        if not value:
            continue
        if field == "disallow":
            _unique_push(parsed["disallow"], value)
            if len(value) > 1 and INTERESTING_PATH.search(value):
                _unique_push(parsed["interesting"], value, 40)
        elif field == "allow":
            _unique_push(parsed["allow"], value)
        elif field == "sitemap":
            _unique_push(parsed["sitemaps"], value)
    return parsed


def parse_security_txt(text):
    fields = {}
    for raw_line in text.splitlines()[:500]:
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if not key or not value:
            continue
        values = fields.setdefault(key, [])
        if value not in values:
            values.append(value)
    return fields


def security_txt_expired(fields):
    expires = fields.get("expires", [None])[0]
    if not expires:
        return False
    try:
        date = datetime.fromisoformat(expires.replace("Z", "+00:00"))
    except ValueError:
        return False
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)
    return date < datetime.now(timezone.utc)


def analyze_cors_response(status, headers, probe_origin):
    allow_origin = headers.get("access-control-allow-origin")
    allow_origin = allow_origin.strip() if allow_origin else None
    allow_credentials = headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    return {
        "status": status,
        "allowOrigin": allow_origin,
        "allowCredentials": allow_credentials,
        "reflected": allow_origin == probe_origin and probe_origin != "*",
        "wildcard": allow_origin == "*",
    }
