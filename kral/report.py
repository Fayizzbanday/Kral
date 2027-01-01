import datetime

from .catalogs import (
    CHECKLIST,
    OWASP_CATEGORIES,
    is_active_finding_status,
    cwe_name,
    owasp_category_name,
    risk_level,
    risk_score,
)
from .cvss import cvss_severity

SEVERITY_RANK = ("critical", "high", "medium", "low", "info")


def _generated_at(value):
    if value is None:
        return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=datetime.timezone.utc)
        return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(value)


def _cell(value, maximum=180):
    normalized = str(value or "").replace("\r\n", " ").replace("\n", " ").replace("|", "\\|").strip()
    if len(normalized) > maximum:
        return normalized[:maximum - 1] + "…"
    return normalized or "—"


def _cvss_band(score):
    labels = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "none": "None"}
    return labels.get(cvss_severity(score), "Unrated")


def _cwe_label(cwe):
    if not cwe:
        return ""
    name = cwe_name(cwe)
    return f"{cwe} {name}" if name else cwe


def _fenced(content):
    runs = []
    index = 0
    while index < len(content):
        if content[index] == "`":
            end = index
            while end < len(content) and content[end] == "`":
                end += 1
            runs.append(end - index)
            index = end
        else:
            index += 1
    longest = max(runs, default=0)
    fence = "`" * max(3, longest + 1)
    return [fence, content.replace("\r\n", "\n"), fence]


def _classification_lines(finding):
    lines = []
    labels = []
    if finding.get("bugClass"):
        labels.append(finding["bugClass"])
    cwe = _cwe_label(finding.get("cwe") or "")
    if cwe:
        labels.append(cwe)
    if finding.get("endpoint"):
        labels.append(f"endpoint `{finding['endpoint']}`")
    if labels:
        lines.append("- **Classification:** " + " · ".join(labels))

    if finding.get("cvssVector"):
        score = finding.get("cvssScore")
        scored = f"{score:.1f} ({_cvss_band(score)})" if score is not None else "unscored"
        lines.append(f"- **CVSS:** {scored} · `{finding['cvssVector']}`")

    tracker = []
    if finding.get("reportedAt"):
        tracker.append(f"Reported {finding['reportedAt']}")
    if finding.get("reportUrl"):
        tracker.append(f"Report {finding['reportUrl']}")
    if finding.get("rewardAmount") is not None:
        tracker.append(f"Reward {finding['rewardAmount']} {finding.get('rewardCurrency') or 'USD'}")
    if tracker:
        lines.append("- **Bug tracker:** " + " · ".join(tracker))
    return lines


def _narrative_lines(finding):
    lines = []
    description = finding.get("description") or ""
    steps = finding.get("steps") or ""
    impact = finding.get("impact") or ""
    request = finding.get("request") or ""
    response = finding.get("response") or ""
    references = finding.get("references") or ""

    if description:
        lines.append("- **Description:** " + description.replace("\r\n", "\n").replace("\n", " "))
    if steps:
        lines.append("- **Steps to reproduce:**")
        lines.append("")
        lines.extend(_fenced(steps))
        lines.append("")
    if impact:
        lines.append("- **Impact:** " + impact.replace("\r\n", "\n").replace("\n", " "))
    if request:
        lines.append("- **HTTP request:**")
        lines.append("")
        lines.extend(_fenced(request))
        lines.append("")
    if response:
        lines.append("- **HTTP response:**")
        lines.append("")
        lines.extend(_fenced(response))
        lines.append("")
    if references:
        lines.append("- **References:** " + references.replace("\r\n", "\n").replace("\n", " "))
    return lines


def _recon_signals_table(recon):
    signals = recon.get("signals", [])
    if not signals:
        return ["- Signals: none observed"]
    lines = ["| Severity | OWASP | Signal | Evidence |", "| --- | --- | --- | --- |"]
    ordered = sorted(signals, key=lambda signal: SEVERITY_RANK.index(signal["severity"]) if signal["severity"] in SEVERITY_RANK else 99)
    for signal in ordered:
        lines.append(
            f"| {_cell(signal['severity'])} | {signal['owasp']} | {_cell(signal['title'])} | {_cell(signal['evidence'], 220)} |"
        )
    return lines


def _recon_section(recon):
    lines = [f"### {recon['target']}", ""]
    lines.append(f"- Final URL: {recon['finalUrl']}")
    lines.append(
        f"- HTTP status: {recon.get('statusCode') if recon.get('statusCode') is not None else '—'} · HTTPS: {'yes' if recon.get('https') else 'no'} · Requests made: {recon.get('requestsMade')} · Duration: {recon.get('durationMs')} ms"
    )
    lines.append(f"- Scanned at: {recon.get('scannedAt')}")
    if recon.get("error"):
        lines.append(f"- Scan error: {recon['error']}")
    if recon.get("tech"):
        lines.append(f"- Technology markers: {'; '.join(recon['tech'])}")

    tls = recon.get("tls")
    if tls:
        if tls.get("error"):
            lines.append(f"- TLS: handshake failed — {tls['error']}")
        else:
            authorized = tls.get("authorized")
            trusted = "unknown" if authorized is None else ("yes" if authorized else "no")
            detail = f" ({tls['authorizationError']})" if tls.get("authorizationError") else ""
            lines.append(
                f"- TLS: {tls.get('protocol') or '—'} · {tls.get('cipher') or '—'} · Certificate subject: {tls.get('subject') or '—'} · Issuer: {tls.get('issuer') or '—'} · Expires: {tls.get('validTo') or '—'} ({tls.get('daysRemaining') if tls.get('daysRemaining') is not None else '—'} days) · Trusted: {trusted}{detail}"
            )

    dns = recon.get("dns")
    if dns:
        lines.append(
            f"- DNS: A [{', '.join(dns.get('a', [])) or '—'}] · AAAA [{', '.join(dns.get('aaaa', [])) or '—'}] · MX [{', '.join(dns.get('mx', [])) or '—'}] · NS [{', '.join(dns.get('ns', [])) or '—'}] · SPF: {'present' if dns.get('spf') else 'missing'} · DMARC: {'present' if dns.get('dmarcPresent') else 'missing'}"
            + (f" · {dns['error']}" if dns.get("error") else "")
        )

    plain = recon.get("plainHttp")
    if plain:
        extra = f" · {plain['error']}" if plain.get("error") else ""
        lines.append(
            f"- Plain HTTP probe: {plain['url']} → HTTP {plain.get('status') if plain.get('status') is not None else '—'} · final {plain.get('finalUrl') or '—'} · redirects to HTTPS: {'yes' if plain.get('redirectsToHttps') else 'no'}{extra}"
        )

    redirects = recon.get("redirects", [])
    if redirects:
        lines.append("- Redirects: " + " · ".join(f"{hop['from']} → {hop['to']} ({hop['status']})" for hop in redirects))

    robots = recon.get("robots")
    if robots:
        if robots.get("found"):
            robots_text = f"found (HTTP {robots.get('status')}) · {len(robots.get('disallow', []))} disallow rules"
        else:
            robots_text = f"not found / non-200 (HTTP {robots.get('status') if robots.get('status') is not None else '—'})"
        if robots.get("interesting"):
            robots_text += " · paths of interest: " + ", ".join(robots["interesting"])
        lines.append(f"- robots.txt: {robots_text}")

    security_txt = recon.get("securityTxt")
    if security_txt:
        if security_txt.get("found"):
            fields = "; ".join(f"{key}: {' / '.join(values)}" for key, values in security_txt.get("fields", {}).items())
            text = f"found (HTTP {security_txt.get('status')})"
            if security_txt.get("expired"):
                text += " · EXPIRED"
            if fields:
                text += f" · {fields}"
        else:
            text = f"not found (HTTP {security_txt.get('status') if security_txt.get('status') is not None else '—'})"
        lines.append(f"- security.txt: {text}")

    cors = recon.get("cors")
    if cors:
        lines.append(
            f"- CORS probe: allow-origin {cors.get('allowOrigin') or '—'} · credentials {'yes' if cors.get('allowCredentials') else 'no'} · reflected {'yes' if cors.get('reflected') else 'no'} · wildcard {'yes' if cors.get('wildcard') else 'no'}"
            + (f" · {cors['error']}" if cors.get("error") else "")
        )

    if recon.get("securityHeaders"):
        lines.append("")
        lines.append("| Security header | Status | Detail |")
        lines.append("| --- | --- | --- |")
        for header in recon["securityHeaders"]:
            detail = header.get("value") or header.get("note") if header.get("present") else header.get("note")
            lines.append(f"| {_cell(header['name'])} | {_cell(header['status'])} | {_cell(detail, 200)} |")

    if recon.get("cookies"):
        lines.append("")
        lines.append("| Cookie | Secure | HttpOnly | SameSite | Issues |")
        lines.append("| --- | --- | --- | --- | --- |")
        for cookie in recon["cookies"]:
            lines.append(
                f"| {_cell(cookie['name'])} | {'yes' if cookie.get('secure') else 'no'} | {'yes' if cookie.get('httpOnly') else 'no'} | {_cell(cookie.get('sameSite') or '—')} | {_cell('; '.join(cookie.get('issues', [])) or '—')} |"
            )

    lines.append("")
    lines.extend(_recon_signals_table(recon))
    return lines


def generate_report(engagement, generated_at=None):
    lines = []
    open_findings = [
        finding for finding in engagement.get("findings", []) if is_active_finding_status(finding.get("status"))
    ]

    lines.append(f"# Security Audit Report — {engagement['name']}")
    lines.append("")
    lines.append(f"- **Generated:** {_generated_at(generated_at)}")
    lines.append(f"- **Organization:** {engagement.get('organization') or '—'}")
    lines.append(f"- **Authorized by:** {engagement.get('authorizedBy') or '—'}")
    lines.append(f"- **Authorization reference:** {engagement.get('authorizationRef') or '—'}")
    lines.append(f"- **Contact:** {engagement.get('contact') or '—'}")
    lines.append(f"- **Assessment window:** {engagement.get('startDate') or '—'} → {engagement.get('endDate') or '—'}")
    lines.append(f"- **Authorization recorded:** {'Yes' if engagement.get('authorizationAccepted') else 'No'}")
    lines.append("")

    lines.append("## Scope")
    lines.append("")
    lines.append("Authorized hosts:")
    domains = engagement.get("scope", {}).get("domains", [])
    if not domains:
        lines.append("- —")
    for domain in domains:
        lines.append(f"- `{domain}`")
    lines.append("")
    lines.append(
        f"- Internal/private addresses permitted: {'Yes' if engagement.get('scope', {}).get('allowPrivateAddresses') else 'No'}"
    )
    notes = engagement.get("scope", {}).get("notes")
    if notes:
        lines.append(f"- Scope notes: {notes.replace(chr(13), '').replace(chr(10), ' ')}")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Count |")
    lines.append("| --- | --- |")
    lines.append(f"| Targets defined | {len(engagement.get('targets', []))} |")
    lines.append(f"| Recon scans completed | {len(engagement.get('recon', []))} |")
    lines.append(f"| Findings recorded | {len(engagement.get('findings', []))} |")
    lines.append(f"| Active findings | {len(open_findings)} |")
    for severity in SEVERITY_RANK:
        count = len([finding for finding in open_findings if finding.get("severity") == severity])
        lines.append(f"| Active — {severity} | {count} |")
    tested = len([state for state in engagement.get("checklist", {}).values() if state.get("status") != "untested"])
    lines.append(f"| Checklist items tested | {tested} / {len(CHECKLIST)} |")
    lines.append(f"| Threats modeled | {len(engagement.get('threats', []))} |")
    high_threats = len([
        threat for threat in engagement.get("threats", []) if risk_score(threat["likelihood"], threat["impact"]) >= 12
    ])
    lines.append(f"| High or critical threats | {high_threats} |")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not engagement.get("findings"):
        lines.append("No findings have been recorded.")
    else:
        sorted_findings = sorted(
            engagement["findings"],
            key=lambda finding: (
                SEVERITY_RANK.index(finding["severity"]) if finding.get("severity") in SEVERITY_RANK else 99,
                finding.get("createdAt") or "",
            ),
        )
        for finding in sorted_findings:
            lines.append(f"### {finding['title']}")
            lines.append("")
            lines.append(
                f"- **Severity:** {finding['severity']} · **OWASP:** {finding['owasp']} {owasp_category_name(finding['owasp'])} · **Status:** {finding['status']}"
            )
            target_suffix = f" · **Target:** {finding['target']}" if finding.get("target") else ""
            lines.append(f"- **Source:** {finding['source']}{target_suffix}")
            lines.extend(_classification_lines(finding))
            if finding.get("evidence"):
                lines.append("- **Evidence:** " + finding["evidence"].replace("\r\n", "\n").replace("\n", " "))
            lines.extend(_narrative_lines(finding))
            if finding.get("recommendation"):
                lines.append(
                    "- **Recommendation:** " + finding["recommendation"].replace("\r\n", "\n").replace("\n", " ")
                )
            lines.append("")

    lines.append("## Reconnaissance")
    lines.append("")
    if not engagement.get("recon"):
        lines.append("No reconnaissance scans have been run.")
    else:
        for recon in engagement["recon"]:
            lines.extend(_recon_section(recon))
            lines.append("")

    lines.append("## OWASP Top 10 Checklist")
    lines.append("")
    lines.append("| Category | Tested | Pass | Fail | N/A | Coverage |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    checklist = engagement.get("checklist", {})
    for category in OWASP_CATEGORIES:
        items = [item for item in CHECKLIST if item["owasp"] == category["id"]]
        states = [checklist.get(item["id"], {"status": "untested", "note": ""}) for item in items]
        count = lambda status: len([state for state in states if state.get("status") == status])
        is_tested = len(items) - count("untested")
        coverage = round((is_tested / len(items)) * 100) if items else 0
        lines.append(
            f"| {category['id']} {category['name']} | {is_tested}/{len(items)} | {count('pass')} | {count('fail')} | {count('na')} | {coverage}% |"
        )
    lines.append("")
    for category in OWASP_CATEGORIES:
        items = [item for item in CHECKLIST if item["owasp"] == category["id"]]
        tested_items = [item for item in items if (checklist.get(item["id"], {}).get("status") or "untested") != "untested"]
        lines.append(f"### {category['id']} {category['name']} — {len(tested_items)}/{len(items)} tested")
        lines.append("")
        lines.append(f"_{category['summary']}_")
        lines.append("")
        for item in items:
            state = checklist.get(item["id"], {"status": "untested", "note": ""})
            note = f" — {state.get('note').replace(chr(13), '').replace(chr(10), ' ')}" if state.get("note") else ""
            lines.append(f"- **{item['id']}** {item['title']} — `{state.get('status', 'untested')}`{note}")
        lines.append("")

    lines.append("## Threat Model")
    lines.append("")
    if not engagement.get("threats"):
        lines.append("No threats have been recorded.")
    else:
        threats = sorted(
            engagement["threats"],
            key=lambda threat: risk_score(threat["likelihood"], threat["impact"]),
            reverse=True,
        )
        lines.append("| Threat | STRIDE | Component | Likelihood | Impact | Risk | Level | Status |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for threat in threats:
            score = risk_score(threat["likelihood"], threat["impact"])
            lines.append(
                f"| {_cell(threat['title'])} | {_cell(threat['category'])} | {_cell(threat.get('component') or '—')} | {threat['likelihood']} | {threat['impact']} | {score} | {risk_level(score)} | {threat['status']} |"
            )
        lines.append("")
        for threat in threats:
            score = risk_score(threat["likelihood"], threat["impact"])
            lines.append(f"### {threat['title']}")
            lines.append("")
            lines.append(
                f"- **STRIDE:** {threat['category']} · **Component:** {threat.get('component') or '—'} · **Risk:** {score} ({risk_level(score)}) · **Status:** {threat['status']}"
            )
            if threat.get("description"):
                lines.append("- **Description:** " + threat["description"].replace("\r\n", "\n").replace("\n", " "))
            if threat.get("mitigation"):
                lines.append("- **Mitigation:** " + threat["mitigation"].replace("\r\n", "\n").replace("\n", " "))
            lines.append("")

    lines.append("## Methodology & Limitations")
    lines.append("")
    lines.append(
        "Reconnaissance is non-invasive and restricted to authorized hosts: GET requests to the target origin, a plain-HTTP redirect check, /robots.txt, /.well-known/security.txt, and a single CORS probe with a fixed Origin header. DNS, TLS, and response headers are inspected without authentication or exploitation. Signals produced by recon are indicators that require manual validation; checklist results and threat model entries reflect assessor input recorded in this workspace."
    )
    lines.append("")
    return "\n".join(lines)


def generate_finding_report(engagement, finding, generated_at=None):
    lines = []
    lines.append(f"# Bug Report — {finding['title']}")
    lines.append("")
    organization = f" ({engagement['organization']})" if engagement.get("organization") else ""
    lines.append(f"- **Engagement:** {engagement['name']}{organization}")
    lines.append(f"- **Authorization reference:** {engagement.get('authorizationRef') or '—'}")
    lines.append(f"- **Assessment window:** {engagement.get('startDate') or '—'} → {engagement.get('endDate') or '—'}")
    lines.append(f"- **Generated:** {_generated_at(generated_at)}")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append(f"- **Severity:** {finding['severity']}")
    lines.append(f"- **OWASP:** {finding['owasp']} {owasp_category_name(finding['owasp'])}")
    if finding.get("bugClass"):
        lines.append(f"- **Bug class:** {finding['bugClass']}")
    if finding.get("cwe"):
        lines.append(f"- **CWE:** {_cwe_label(finding['cwe'])}")
    score = finding.get("cvssScore")
    if score is not None:
        lines.append(f"- **CVSS 3.1:** {score:.1f} ({_cvss_band(score)})")
        if finding.get("cvssVector"):
            lines.append(f"- **CVSS vector:** `{finding['cvssVector']}`")
    elif finding.get("cvssVector"):
        lines.append(f"- **CVSS vector:** `{finding['cvssVector']}`")
    lines.append(f"- **Status:** {finding['status']}")
    lines.append(f"- **Source:** {finding['source']}")
    if finding.get("target"):
        lines.append(f"- **Target:** {finding['target']}")
    if finding.get("endpoint"):
        lines.append(f"- **Endpoint:** {finding['endpoint']}")
    if finding.get("reportedAt"):
        lines.append(f"- **Reported:** {finding['reportedAt']}")
    if finding.get("reportUrl"):
        lines.append(f"- **Report URL:** {finding['reportUrl']}")
    if finding.get("rewardAmount") is not None:
        lines.append(f"- **Reward:** {finding['rewardAmount']} {finding.get('rewardCurrency') or 'USD'}")
    lines.append("")

    def section(title, body, fenced=False):
        lines.append(f"## {title}")
        lines.append("")
        if body:
            if fenced:
                lines.extend(_fenced(body))
            else:
                lines.append(body)
        else:
            lines.append("_Not provided._")
        lines.append("")

    section("Description", finding.get("description") or "")
    section("Steps to Reproduce", finding.get("steps") or "", fenced=True)
    section("Impact", finding.get("impact") or "")
    section("Evidence", finding.get("evidence") or "")
    section("HTTP Request", finding.get("request") or "", fenced=True)
    section("HTTP Response", finding.get("response") or "", fenced=True)
    section("Recommendation", finding.get("recommendation") or "")
    section("References", finding.get("references") or "")

    lines.append("## Assessment Context")
    lines.append("")
    lines.append(
        "Recorded during an authorized assessment in the Kral workspace. Automated recon signals and manual notes require validation in the context of the target application before submission."
    )
    lines.append("")
    return "\n".join(lines)


def finding_counts(findings):
    counts = {severity: 0 for severity in SEVERITY_RANK}
    for finding in findings:
        if finding.get("severity") in counts:
            counts[finding["severity"]] += 1
    return counts


def sort_threats(threats):
    return sorted(threats, key=lambda threat: risk_score(threat["likelihood"], threat["impact"]), reverse=True)
