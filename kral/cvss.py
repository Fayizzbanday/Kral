import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0}

BASE_METRICS = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "R"),
    "S": ("U", "C"),
    "C": ("H", "L", "N"),
    "I": ("H", "L", "N"),
    "A": ("H", "L", "N"),
}

REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

OPTIONAL_METRICS = {
    "E": ("X", "U", "P", "F", "H"),
    "RL": ("X", "O", "T", "W", "U"),
    "RC": ("X", "U", "R", "C"),
    "CR": ("X", "L", "M", "H"),
    "IR": ("X", "L", "M", "H"),
    "AR": ("X", "L", "M", "H"),
    "MAV": ("X", "N", "A", "L", "P"),
    "MAC": ("X", "L", "H"),
    "MPR": ("X", "N", "L", "H"),
    "MUI": ("X", "N", "R"),
    "MS": ("X", "U", "C"),
    "MC": ("X", "N", "L", "H"),
    "MI": ("X", "N", "L", "H"),
    "MA": ("X", "N", "L", "H"),
}


def _invalid(error):
    return {"valid": False, "score": None, "severity": None, "error": error}


def _round_half_up(value):
    return math.floor(value + 0.5)


def _round_up(value):
    rounded = _round_half_up(value * 100000) / 100000
    scaled = _round_half_up(rounded * 10 * 1000000) / 1000000
    return math.ceil(scaled) / 10


def cvss_severity(score):
    if score <= 0:
        return "none"
    if score < 4:
        return "low"
    if score < 7:
        return "medium"
    if score < 9:
        return "high"
    return "critical"


def cvss_band_label(score):
    if score <= 0:
        return "None"
    if score < 4:
        return "Low"
    if score < 7:
        return "Medium"
    if score < 9:
        return "High"
    return "Critical"


def calculate_cvss(vector):
    trimmed = vector.strip()
    if not trimmed:
        return _invalid("CVSS vector is empty")
    parts = trimmed.split("/")
    prefix = parts.pop(0)
    if prefix not in ("CVSS:3.1", "CVSS:3.0"):
        return _invalid("Vector must start with CVSS:3.1 (or CVSS:3.0)")
    if not parts:
        return _invalid("Vector has no metrics")

    metrics = {}
    for part in parts:
        separator = part.find(":")
        if separator <= 0 or separator == len(part) - 1:
            return _invalid(f'Malformed metric "{part}"')
        key = part[:separator]
        value = part[separator + 1:]
        if key in metrics:
            return _invalid(f'Duplicate metric "{key}"')
        if key in BASE_METRICS:
            if value not in BASE_METRICS[key]:
                return _invalid(f'Invalid value "{value}" for {key}')
            metrics[key] = value
        elif key in OPTIONAL_METRICS:
            if value not in OPTIONAL_METRICS[key]:
                return _invalid(f'Invalid value "{value}" for {key}')
        else:
            return _invalid(f'Unknown metric "{key}"')

    for key in REQUIRED_METRICS:
        if key not in metrics:
            return _invalid(f"Missing base metric {key}")

    scope = metrics["S"]
    av = AV[metrics["AV"]]
    ac = AC[metrics["AC"]]
    ui = UI[metrics["UI"]]
    pr = PR_UNCHANGED[metrics["PR"]] if scope == "U" else PR_CHANGED[metrics["PR"]]
    confidentiality = CIA[metrics["C"]]
    integrity = CIA[metrics["I"]]
    availability = CIA[metrics["A"]]

    iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)

    if impact <= 0:
        return {"valid": True, "score": 0.0, "severity": "none"}

    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        raw = min(impact + exploitability, 10)
    else:
        raw = min(1.08 * (impact + exploitability), 10)
    score = _round_up(raw)
    return {"valid": True, "score": score, "severity": cvss_severity(score)}
