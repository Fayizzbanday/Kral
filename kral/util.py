import datetime
import re


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def slugify(value):
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:60]
    return slug or "engagement"


def today_date():
    return datetime.date.today().isoformat()


def add_days(date_string, days):
    try:
        parsed = datetime.date.fromisoformat(date_string)
    except ValueError:
        return date_string
    return (parsed + datetime.timedelta(days=days)).isoformat()


def iso_to_datetime(value):
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed
