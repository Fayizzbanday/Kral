import json
import os
import uuid
from urllib.parse import urlsplit

from .catalogs import (
    CHECKLIST,
    CHECKLIST_STATUSES,
    CWE_ENTRIES,
    FINDING_STATUSES,
    OWASP_CATEGORIES,
    SEVERITIES,
    STRIDE_CATEGORIES,
    THREAT_STATUSES,
    cwe_name,
    is_active_finding_status,
    owasp_category_name,
    risk_level,
    risk_score,
)
from .cli_args import assert_allowed, get_flag, get_flag_all, has_flag
from .cvss import calculate_cvss, cvss_band_label
from .errors import KralError
from .output import format_date, format_datetime, indent_block, render_table, severity_key, short_id, truncate
from .recon.engine import run_recon
from .recon.merge import merge_recon_findings
from .report import generate_finding_report, generate_report
from .scope import validate_scoped_url
from .util import add_days, now_iso, today_date
from .validation import (
    apply_engagement_patch,
    apply_finding_patch,
    apply_threat_patch,
    create_engagement,
    create_finding,
    create_threat,
    is_one_of,
    optional_string,
    parse_checklist_status,
    parse_finding_status,
    parse_owasp,
    parse_severity,
    validate_date,
)

FINDING_FIELD_SPECS = [
    ("title", "title"),
    ("severity", "severity"),
    ("owasp", "owasp"),
    ("target", "target"),
    ("endpoint", "endpoint"),
    ("bug-class", "bugClass"),
    ("cwe", "cwe"),
    ("status", "status"),
    ("cvss", "cvssVector"),
    ("reported-at", "reportedAt"),
    ("report-url", "reportUrl"),
    ("reward", "rewardAmount"),
    ("currency", "rewardCurrency"),
    ("description", "description", True),
    ("steps", "steps", True),
    ("impact", "impact", True),
    ("evidence", "evidence", True),
    ("request", "request", True),
    ("response", "response", True),
    ("recommendation", "recommendation", True),
    ("references", "references", True),
]
FINDING_FLAGS = [spec[0] for spec in FINDING_FIELD_SPECS]

THREAT_FIELD_SPECS = [
    ("title", "title"),
    ("component", "component"),
    ("category", "category"),
    ("likelihood", "likelihood"),
    ("impact", "impact"),
    ("description", "description", True),
    ("mitigation", "mitigation", True),
    ("status", "status"),
]
THREAT_FLAGS = [spec[0] for spec in THREAT_FIELD_SPECS]

ENGAGEMENT_FIELD_SPECS = [
    ("name", "name"),
    ("organization", "organization"),
    ("org", "organization"),
    ("authorized-by", "authorizedBy"),
    ("auth-ref", "authorizationRef"),
    ("contact", "contact"),
    ("start", "startDate"),
    ("end", "endDate"),
]
ENGAGEMENT_FLAGS = [spec[0] for spec in ENGAGEMENT_FIELD_SPECS]


def text_flag(parsed, flag):
    value = get_flag(parsed, flag)
    if value is None:
        return None
    if value.startswith("@") and len(value) > 1:
        file_path = os.path.abspath(value[1:])
        try:
            with open(file_path, encoding="utf-8") as handle:
                return handle.read()
        except OSError:
            raise KralError(f'Cannot read file "{file_path}" for --{flag}')
    return value


def collect_fields(parsed, specs):
    fields = {}
    for spec in specs:
        flag, field = spec[0], spec[1]
        is_text = len(spec) > 2 and spec[2]
        value = text_flag(parsed, flag) if is_text else get_flag(parsed, flag)
        if value is not None:
            fields[field] = value
    return fields


def collect_scope_entries(parsed):
    entries = []
    for raw in get_flag_all(parsed, "scope"):
        for piece in raw.replace("\n", ",").split(","):
            trimmed = piece.strip()
            if trimmed:
                entries.append(trimmed)
    scope_file = get_flag(parsed, "scope-file")
    if scope_file is not None:
        resolved = os.path.abspath(scope_file)
        try:
            with open(resolved, encoding="utf-8") as handle:
                content = handle.read()
        except OSError:
            raise KralError(f'Cannot read scope file "{resolved}"')
        for piece in content.replace("\n", ",").split(","):
            trimmed = piece.strip()
            if trimmed:
                entries.append(trimmed)
    return entries


def resolve_engagement(ctx, explicit_ref=None):
    ref = explicit_ref if explicit_ref is not None else ctx["engagement_ref"]
    if ref:
        by_id = ctx["store"].get(ref)
        if by_id:
            return by_id
        lower = ref.lower()
        matches = [
            engagement
            for engagement in ctx["store"].list()
            if engagement["id"].startswith(ref) or engagement["name"].lower() == lower
        ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            listed = ", ".join(f"{entry['name']} ({short_id(entry['id'])})" for entry in matches)
            raise KralError(f'Ambiguous engagement "{ref}" — matches: {listed}')
        raise KralError(f'Engagement "{ref}" not found. List engagements: kral engagements list')
    active_id = ctx["store"].get_active_id()
    if active_id:
        active = ctx["store"].get(active_id)
        if active:
            return active
    all_engagements = ctx["store"].list()
    if len(all_engagements) == 1:
        return all_engagements[0]
    if not all_engagements:
        raise KralError("No engagements yet. Create one with: kral engagements create --name ... --scope ... --authorized-by ... --auth-ref ... --confirm-authorized")
    raise KralError('Multiple engagements exist. Select one with "kral engagements use <ref>" or pass --engagement <ref>.')


def persist_engagement(ctx, engagement, touch=True):
    if touch:
        engagement["updatedAt"] = now_iso()
    ctx["store"].replace(engagement["id"], engagement)


def resolve_target(engagement, ref):
    if not ref:
        raise KralError("Target id or URL is required.")
    for target in engagement["targets"]:
        if target["id"] == ref:
            return target
    lower = ref.lower()
    for target in engagement["targets"]:
        if target["url"].lower() == lower or target["url"].rstrip("/").lower() == lower.rstrip("/"):
            return target
    if len(ref) >= 4:
        matches = [target for target in engagement["targets"] if target["id"].startswith(ref)]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise KralError(f'Ambiguous target id "{ref}".')
    raise KralError(f'Target "{ref}" is not part of this engagement.')


def resolve_finding(engagement, ref):
    if not ref:
        raise KralError("Finding id is required.")
    for finding in engagement["findings"]:
        if finding["id"] == ref:
            return finding
    if len(ref) >= 2:
        matches = [finding for finding in engagement["findings"] if finding["id"].startswith(ref)]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            listed = ", ".join(short_id(finding["id"]) for finding in matches)
            raise KralError(f'Ambiguous finding id "{ref}" — matches: {listed}')
    raise KralError(f'Finding "{ref}" not found. List findings: kral findings list')


def resolve_threat(engagement, ref):
    if not ref:
        raise KralError("Threat id is required.")
    for threat in engagement["threats"]:
        if threat["id"] == ref:
            return threat
    if len(ref) >= 2:
        matches = [threat for threat in engagement["threats"] if threat["id"].startswith(ref)]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            listed = ", ".join(short_id(threat["id"]) for threat in matches)
            raise KralError(f'Ambiguous threat id "{ref}" — matches: {listed}')
    raise KralError(f'Threat "{ref}" not found. List threats: kral threats list')


def write_or_print(ctx, content, output_path):
    out = ctx["out"]
    if output_path:
        resolved = os.path.abspath(output_path)
        try:
            with open(resolved, "w", encoding="utf-8") as handle:
                handle.write(content if content.endswith("\n") else content + "\n")
        except OSError as error:
            raise KralError(f'Cannot write "{resolved}": {error}')
        out.print(f"Wrote {resolved}")
        return
    out.print(content.rstrip())


def print_engagement_details(ctx, engagement):
    out = ctx["out"]
    active = [finding for finding in engagement["findings"] if is_active_finding_status(finding.get("status"))]
    active_high = len([finding for finding in active if finding["severity"] in ("high", "critical")])
    tested = len([state for state in engagement["checklist"].values() if state.get("status") != "untested"])
    high_threats = len([threat for threat in engagement["threats"] if risk_score(threat["likelihood"], threat["impact"]) >= 12])
    is_active = ctx["store"].get_active_id() == engagement["id"]

    marker = out.cyan("  (active)") if is_active else ""
    out.print(f"{out.bold(engagement['name'])}{marker}")
    out.print(f"  ID: {engagement['id']}")
    out.print(f"  Organization: {engagement.get('organization') or '—'}")
    out.print(f"  Authorized by: {engagement.get('authorizedBy') or '—'}")
    out.print(f"  Authorization ref: {engagement.get('authorizationRef') or '—'}")
    out.print(f"  Contact: {engagement.get('contact') or '—'}")
    out.print(f"  Window: {engagement.get('startDate') or '—'} → {engagement.get('endDate') or '—'}")
    auth = out.green("confirmed") if engagement.get("authorizationAccepted") else out.red("NOT confirmed")
    out.print(f"  Authorization: {auth}")
    scope = engagement.get("scope", {})
    out.print(f"  Scope hosts: {', '.join(scope.get('domains', []))}")
    out.print(f"  Private addresses: {'permitted (RFC1918/ULA only)' if scope.get('allowPrivateAddresses') else 'blocked'}")
    if scope.get("notes"):
        out.print(f"  Scope notes: {scope['notes']}")

    out.print()
    out.print(f"  Targets ({len(engagement['targets'])})")
    if not engagement["targets"]:
        out.print(out.dim("    none — add one with: kral targets add <url>"))
    else:
        for target in engagement["targets"]:
            recon = next((result for result in engagement["recon"] if result["target"] == target["url"]), None)
            scan = (
                f"scanned {format_datetime(recon.get('scannedAt'))} · {len(recon.get('signals', []))} signals"
                if recon
                else "not scanned"
            )
            out.print(f"    {short_id(target['id'])}  {target['label']} — {target['url']}  {out.dim(scan)}")

    out.print()
    high_suffix = f" ({active_high} high+)" if active_high > 0 else ""
    out.print(f"  Findings: {len(engagement['findings'])} total · {len(active)} active{high_suffix}")
    out.print(f"  Checklist: {tested}/{len(CHECKLIST)} tested")
    out.print(f"  Threats: {len(engagement['threats'])}{f' ({high_threats} high+)' if high_threats > 0 else ''}")


def finding_line(finding):
    cvss = f"{finding['cvssScore']:.1f}" if finding.get("cvssScore") is not None else "—"
    cwe = f" · {finding['cwe']}" if finding.get("cwe") else ""
    return f"{truncate(finding['title'], 64)} · {finding['severity']} · {finding['owasp']}{cwe} · CVSS {cvss} · {finding['status']}"


def print_finding_details(ctx, finding):
    out = ctx["out"]
    out.print(out.bold(finding["title"]))
    out.print(f"  ID: {finding['id']}")
    out.print(f"  Severity: {out.severity(finding['severity'])} · Status: {finding['status']} · Source: {finding['source']}")
    out.print(f"  OWASP: {finding['owasp']} {owasp_category_name(finding['owasp'])}")
    if finding.get("bugClass"):
        out.print(f"  Bug class: {finding['bugClass']}")
    if finding.get("cwe"):
        name = cwe_name(finding["cwe"])
        out.print(f"  CWE: {finding['cwe']}{' ' + name if name else ''}")
    if finding.get("target"):
        out.print(f"  Target: {finding['target']}")
    if finding.get("endpoint"):
        out.print(f"  Endpoint: {finding['endpoint']}")
    if finding.get("cvssVector"):
        score = finding.get("cvssScore")
        band = f"{score:.1f} ({cvss_band_label(score)})" if score is not None else "unscored"
        out.print(f"  CVSS: {band} · {finding['cvssVector']}")
    if finding.get("reportedAt"):
        out.print(f"  Reported: {finding['reportedAt']}")
    if finding.get("reportUrl"):
        out.print(f"  Report URL: {finding['reportUrl']}")
    if finding.get("rewardAmount") is not None:
        out.print(f"  Reward: {finding['rewardAmount']} {finding.get('rewardCurrency') or 'USD'}")
    out.print(f"  Created: {format_datetime(finding.get('createdAt'))} · Updated: {format_datetime(finding.get('updatedAt'))}")

    def section(label, value):
        if not value or not str(value).strip():
            return
        out.print()
        out.print(out.bold(label))
        for line in indent_block(value):
            out.print(line)

    section("Description", finding.get("description"))
    section("Steps to reproduce", finding.get("steps"))
    section("Impact", finding.get("impact"))
    section("Evidence", finding.get("evidence"))
    section("HTTP request", finding.get("request"))
    section("HTTP response", finding.get("response"))
    section("Recommendation", finding.get("recommendation"))
    section("References", finding.get("references"))


def print_recon_summary(ctx, recon, merge=None):
    out = ctx["out"]
    out.print(f"{out.bold('Recon')} {recon['target']}")
    status = recon.get("statusCode")
    out.print(
        f"  HTTP {status if status is not None else '—'} · {'HTTPS' if recon.get('https') else 'HTTP'} · {recon.get('requestsMade')} requests · {recon.get('durationMs')} ms"
    )
    if recon.get("finalUrl") != recon.get("target"):
        out.print(f"  Final URL: {recon['finalUrl']}")
    if recon.get("error"):
        out.print(f"  {out.red('Error:')} {recon['error']}")

    tls = recon.get("tls")
    if tls:
        if tls.get("error"):
            out.print(f"  TLS: {out.red('handshake failed — ' + str(tls['error']))}")
        else:
            trust = (
                out.green("trusted")
                if tls.get("authorized")
                else out.red(f"untrusted — {tls.get('authorizationError') or 'verification failed'}")
            )
            days = tls.get("daysRemaining")
            days_text = f" ({days} days)" if days is not None else ""
            out.print(
                f"  TLS: {tls.get('protocol') or '—'} · {tls.get('cipher') or '—'} · {trust} · expires {format_date(tls.get('validTo'))}{days_text} · {tls.get('issuer') or 'unknown issuer'}"
            )

    dns = recon.get("dns")
    if dns:
        out.print(
            f"  DNS: A [{', '.join(dns.get('a', [])) or '—'}] · SPF {'present' if dns.get('spf') else 'missing'} · DMARC {'present' if dns.get('dmarcPresent') else 'missing'}"
        )

    discovery = []
    robots = recon.get("robots")
    if robots:
        if robots.get("found"):
            discovery.append(f"robots.txt found ({len(robots.get('disallow', []))} disallow)")
        else:
            discovery.append("robots.txt not found")
    security_txt = recon.get("securityTxt")
    if security_txt:
        if security_txt.get("found"):
            discovery.append(f"security.txt {'expired' if security_txt.get('expired') else 'published'}")
        else:
            discovery.append("security.txt not found")
    cors = recon.get("cors")
    if cors:
        discovery.append(f"CORS allow-origin {cors['allowOrigin']}" if cors.get("allowOrigin") else "CORS no ACAO header")
    plain = recon.get("plainHttp")
    if plain:
        discovery.append(f"HTTP→HTTPS redirect {'yes' if plain.get('redirectsToHttps') else 'no'}")
    if discovery:
        out.print(f"  Discovery: {' · '.join(discovery)}")
    if recon.get("tech"):
        out.print(f"  Tech: {' · '.join(recon['tech'])}")

    counts = {severity: 0 for severity in SEVERITIES}
    for signal in recon.get("signals", []):
        if signal.get("severity") in counts:
            counts[signal["severity"]] += 1
    summary = " · ".join(f"{severity} {counts[severity]}" for severity in SEVERITIES)
    out.print(f"  Signals ({len(recon.get('signals', []))}): {summary}")
    ordered = sorted(
        recon.get("signals", []),
        key=lambda signal: SEVERITIES.index(signal["severity"]) if signal.get("severity") in SEVERITIES else 99,
    )
    for signal in ordered:
        cwe = out.dim(f"  {signal['cwe']}") if signal.get("cwe") else ""
        out.print(f"    {out.severity(signal['severity'])} {out.dim(signal['owasp'])} {signal['title']}{cwe}")
    if merge:
        out.print(
            f"  Findings: {out.green('+' + str(merge['created']) + ' new')} · {merge['updated']} updated · {merge['removed']} removed · {merge['reopened']} reopened"
        )


def cmd_engagements(ctx, args):
    out = ctx["out"]
    parsed = ctx["parsed"]
    sub = (args[0] if args else "list").lower()
    params = args[1:]

    if sub in ("list", "ls"):
        assert_allowed(parsed, ["json"])
        summaries = ctx["store"].summaries()
        if ctx["json"]:
            out.print(json.dumps(summaries, indent=2, ensure_ascii=False))
            return
        if not summaries:
            out.print("No engagements yet.")
            out.print('Create one: kral engagements create --name "Acme Audit" --scope example.com --authorized-by "CISO" --auth-ref "SOW-1" --confirm-authorized')
            return
        active_id = ctx["store"].get_active_id()
        for summary in summaries:
            is_active = summary["id"] == active_id
            marker = out.cyan("*") if is_active else " "
            suffix = out.dim(" active") if is_active else ""
            out.print(f"{marker} {out.bold(summary['name'])} {out.dim('(' + short_id(summary['id']) + ')')}{suffix}")
            out.print(
                f"    {summary.get('organization') or '—'} · {summary.get('startDate')} → {summary.get('endDate')} · authorized {'yes' if summary.get('authorizationAccepted') else 'NO'}"
            )
            out.print(f"    Scope: {', '.join(summary.get('scopeDomains', []))}")
            high = f" ({summary['highFindings']} high+)" if summary.get("highFindings", 0) > 0 else ""
            out.print(
                f"    Targets {summary.get('targetCount')} ({summary.get('scannedCount')} scanned) · Active findings {summary.get('openFindings')}{high} · Threats {summary.get('threatCount')} · Checklist {summary.get('checklistTested')}/{len(CHECKLIST)}"
            )
        return

    if sub in ("create", "new"):
        assert_allowed(parsed, ENGAGEMENT_FLAGS + ["scope", "scope-file", "allow-private", "notes", "confirm-authorized", "json"])
        fields = collect_fields(parsed, ENGAGEMENT_FIELD_SPECS)
        start_date = fields.get("startDate") or today_date()
        end_date = fields.get("endDate") or add_days(start_date, 30)
        data = dict(fields)
        data.update({
            "startDate": start_date,
            "endDate": end_date,
            "authorizationAccepted": has_flag(parsed, "confirm-authorized"),
            "scope": {
                "domains": collect_scope_entries(parsed),
                "allowPrivateAddresses": has_flag(parsed, "allow-private"),
                "notes": text_flag(parsed, "notes") or "",
            },
        })
        engagement = create_engagement(data)
        ctx["store"].create(engagement)
        ctx["store"].set_active(engagement["id"])
        if ctx["json"]:
            out.print(json.dumps(engagement, indent=2, ensure_ascii=False))
            return
        out.print(out.green("Created engagement"))
        print_engagement_details(ctx, engagement)
        return

    if sub == "show":
        assert_allowed(parsed, ["json"])
        engagement = resolve_engagement(ctx, params[0] if params else ctx["engagement_ref"])
        if ctx["json"]:
            out.print(json.dumps(engagement, indent=2, ensure_ascii=False))
            return
        print_engagement_details(ctx, engagement)
        return

    if sub == "use":
        assert_allowed(parsed, [])
        ref = params[0] if params else ctx["engagement_ref"]
        if not ref:
            raise KralError("Usage: kral engagements use <id|name>")
        engagement = resolve_engagement(ctx, ref)
        ctx["store"].set_active(engagement["id"])
        out.print(f"{out.green('Active engagement:')} {engagement['name']} {out.dim('(' + short_id(engagement['id']) + ')')}")
        return

    if sub in ("update", "edit"):
        assert_allowed(
            parsed,
            ENGAGEMENT_FLAGS + ["scope", "scope-file", "allow-private", "disallow-private", "notes", "confirm-authorized", "json"],
        )
        engagement = resolve_engagement(ctx, params[0] if params else ctx["engagement_ref"])
        patch = collect_fields(parsed, ENGAGEMENT_FIELD_SPECS)

        domains_provided = len(get_flag_all(parsed, "scope")) > 0 or get_flag(parsed, "scope-file") is not None
        allow_provided = has_flag(parsed, "allow-private") or has_flag(parsed, "disallow-private")
        notes_provided = get_flag(parsed, "notes") is not None
        if domains_provided or allow_provided or notes_provided:
            scope = engagement["scope"]
            domains = collect_scope_entries(parsed) if domains_provided else scope.get("domains", [])
            if has_flag(parsed, "allow-private"):
                allow_private = True
            elif has_flag(parsed, "disallow-private"):
                allow_private = False
            else:
                allow_private = bool(scope.get("allowPrivateAddresses"))
            notes = (text_flag(parsed, "notes") or "") if notes_provided else scope.get("notes", "")
            patch["scope"] = {
                "domains": domains,
                "allowPrivateAddresses": allow_private,
                "notes": notes,
            }
        if has_flag(parsed, "confirm-authorized"):
            patch["authorizationAccepted"] = True
        if not patch:
            raise KralError("No changes provided. Pass --help for engagement options.")
        if "startDate" in patch:
            validate_date(patch["startDate"], "startDate")
        if "endDate" in patch:
            validate_date(patch["endDate"], "endDate")
        updated = apply_engagement_patch(engagement, patch)
        persist_engagement(ctx, updated, False)
        if ctx["json"]:
            out.print(json.dumps(updated, indent=2, ensure_ascii=False))
            return
        out.print(out.green("Engagement updated"))
        print_engagement_details(ctx, updated)
        return

    if sub in ("delete", "rm", "remove"):
        assert_allowed(parsed, ["force"])
        engagement = resolve_engagement(ctx, params[0] if params else ctx["engagement_ref"])
        if not has_flag(parsed, "force"):
            raise KralError(
                f'Refusing to delete "{engagement["name"]}" without --force. This removes targets, scans, findings, checklist state, and the threat model.'
            )
        ctx["store"].delete(engagement["id"])
        out.print(f"{out.green('Deleted engagement')} {engagement['name']} {out.dim('(' + short_id(engagement['id']) + ')')}")
        return

    raise KralError(f'Unknown engagements subcommand "{sub}". Use: list, create, show, use, update, delete.')


def cmd_targets(ctx, args):
    out = ctx["out"]
    parsed = ctx["parsed"]
    sub = (args[0] if args else "list").lower()
    params = args[1:]
    engagement = resolve_engagement(ctx, ctx["engagement_ref"])

    if sub in ("list", "ls"):
        assert_allowed(parsed, ["json"])
        if ctx["json"]:
            out.print(json.dumps(engagement["targets"], indent=2, ensure_ascii=False))
            return
        if not engagement["targets"]:
            out.print("No targets in this engagement. Add one: kral targets add https://example.com --label homepage")
            return
        rows = []
        for target in engagement["targets"]:
            recon = next((result for result in engagement["recon"] if result["target"] == target["url"]), None)
            rows.append([
                short_id(target["id"]),
                target["url"],
                target["label"],
                format_datetime(recon.get("scannedAt")) if recon else "—",
                str(len(recon.get("signals", []))) if recon else "—",
            ])
        for line in render_table(["ID", "URL", "LABEL", "LAST SCAN", "SIGNALS"], rows):
            out.print(line)
        return

    if sub in ("add", "new"):
        assert_allowed(parsed, ["label", "json"])
        if not engagement["authorizationAccepted"]:
            raise KralError("Authorization is not confirmed for this engagement. Run: kral engagements update --confirm-authorized")
        raw_url = params[0] if params else None
        if not raw_url:
            raise KralError("Usage: kral targets add <url> [--label <label>]")
        normalized = validate_scoped_url(raw_url, engagement["scope"]).split("#", 1)[0]
        if any(target["url"] == normalized for target in engagement["targets"]):
            raise KralError(f"Target {normalized} is already part of this engagement.")
        label = optional_string(get_flag(parsed, "label"), "label", 120) or (urlsplit(normalized).hostname or "")
        target = {
            "id": str(uuid.uuid4()),
            "url": normalized,
            "label": label,
            "addedAt": now_iso(),
        }
        engagement["targets"].append(target)
        persist_engagement(ctx, engagement)
        if ctx["json"]:
            out.print(json.dumps(target, indent=2, ensure_ascii=False))
            return
        out.print(f"{out.green('Added target')} {target['label']} — {target['url']} {out.dim('(' + short_id(target['id']) + ')')}")
        return

    if sub in ("remove", "rm", "delete"):
        assert_allowed(parsed, ["force"])
        ref = params[0] if params else None
        if not ref:
            raise KralError("Usage: kral targets remove <id|url> --force")
        target = resolve_target(engagement, ref)
        if not has_flag(parsed, "force"):
            raise KralError(f'Refusing to remove target "{target["url"]}" without --force. Its recon results and recon-derived findings will be removed.')
        engagement["targets"] = [entry for entry in engagement["targets"] if entry["id"] != target["id"]]
        engagement["recon"] = [result for result in engagement["recon"] if result["target"] != target["url"]]
        engagement["findings"] = [
            finding
            for finding in engagement["findings"]
            if not (finding.get("source") == "recon" and finding.get("target") == target["url"])
        ]
        persist_engagement(ctx, engagement)
        out.print(f"{out.green('Removed target')} {target['label']} — {target['url']}")
        return

    raise KralError(f'Unknown targets subcommand "{sub}". Use: list, add, remove.')


def cmd_recon(ctx, args):
    out = ctx["out"]
    parsed = ctx["parsed"]
    assert_allowed(parsed, ["label", "all", "json"])
    engagement = resolve_engagement(ctx, ctx["engagement_ref"])
    if not engagement["authorizationAccepted"]:
        raise KralError("Authorization is not confirmed for this engagement. Run: kral engagements update --confirm-authorized")

    targets = []
    run_all = has_flag(parsed, "all")
    input_value = args[0] if args else None

    if run_all:
        if input_value:
            raise KralError("Pass either a target URL/id or --all, not both.")
        if not engagement["targets"]:
            raise KralError("No targets defined. Add one: kral targets add <url>")
        targets.extend(engagement["targets"])
    else:
        if not input_value:
            raise KralError("Usage: kral recon <url|target-id> [--label <label>]  |  kral recon --all")
        lowered = input_value.lower()
        existing = None
        for target in engagement["targets"]:
            if (
                target["id"] == input_value
                or (len(input_value) >= 4 and target["id"].startswith(input_value))
                or target["url"].lower() == lowered
                or target["url"].rstrip("/").lower() == input_value.rstrip("/").lower()
            ):
                existing = target
                break
        if existing:
            targets.append(existing)
        else:
            normalized = validate_scoped_url(input_value, engagement["scope"]).split("#", 1)[0]
            duplicate = next((target for target in engagement["targets"] if target["url"] == normalized), None)
            if duplicate:
                targets.append(duplicate)
            else:
                label = optional_string(get_flag(parsed, "label"), "label", 120) or (urlsplit(normalized).hostname or "")
                target = {
                    "id": str(uuid.uuid4()),
                    "url": normalized,
                    "label": label,
                    "addedAt": now_iso(),
                }
                engagement["targets"].append(target)
                persist_engagement(ctx, engagement)
                targets.append(target)

    results = []
    failures = 0
    for target in targets:
        if not ctx["json"]:
            out.print()
            out.print(f"{out.dim('Scanning')} {target['url']} ...")
        try:
            recon = run_recon(target["url"], engagement)
            existing_index = next((index for index, result in enumerate(engagement["recon"]) if result["target"] == target["url"]), None)
            if existing_index is not None:
                engagement["recon"][existing_index] = recon
            else:
                engagement["recon"].append(recon)
            merge = None if recon.get("error") else merge_recon_findings(engagement, target["url"], recon)
            persist_engagement(ctx, engagement)
            entry = {"target": target["url"], "recon": recon}
            if merge is not None:
                entry["merge"] = merge
            results.append(entry)
            if not ctx["json"]:
                print_recon_summary(ctx, recon, merge)
        except Exception as error:
            failures += 1
            message = str(error) or error.__class__.__name__
            results.append({"target": target["url"], "error": message})
            if not ctx["json"]:
                out.error(f"{out.red('Recon failed')} {target['url']}: {message}")

    if ctx["json"]:
        out.print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        out.print()
        active_count = len([finding for finding in engagement["findings"] if is_active_finding_status(finding.get("status"))])
        out.print(f"{out.bold('Recon complete')}: {len(targets) - failures}/{len(targets)} scanned · {active_count} active findings")
    if failures:
        raise KralError(f"{failures} reconnaissance scan{'s' if failures == 1 else ''} failed.")


def cmd_findings(ctx, args):
    out = ctx["out"]
    parsed = ctx["parsed"]
    sub = (args[0] if args else "list").lower()
    params = args[1:]
    engagement = resolve_engagement(ctx, ctx["engagement_ref"])

    if sub in ("list", "ls"):
        assert_allowed(parsed, ["json", "severity", "status", "source"])
        severity_filter_raw = get_flag(parsed, "severity")
        status_filter_raw = get_flag(parsed, "status")
        source_filter = get_flag(parsed, "source")
        severity_filter = parse_severity(severity_filter_raw) if severity_filter_raw is not None else None
        status_filter = parse_finding_status(status_filter_raw) if status_filter_raw is not None else None
        if source_filter is not None and not is_one_of(source_filter, ("recon", "manual", "checklist")):
            raise KralError("source filter must be recon, manual, or checklist")
        ordered = sorted(engagement["findings"], key=lambda finding: finding.get("updatedAt") or "", reverse=True)
        ordered = sorted(
            ordered,
            key=lambda finding: SEVERITIES.index(finding["severity"]) if finding.get("severity") in SEVERITIES else 99,
        )
        filtered = [
            finding
            for finding in ordered
            if (severity_filter is None or finding.get("severity") == severity_filter)
            and (status_filter is None or finding.get("status") == status_filter)
            and (source_filter is None or finding.get("source") == source_filter)
        ]
        if ctx["json"]:
            out.print(json.dumps(filtered, indent=2, ensure_ascii=False))
            return
        if not filtered:
            out.print(
                'No findings yet. Add one with "kral findings add ..." or run recon.'
                if not engagement["findings"]
                else "No findings match the filter."
            )
            return
        rows = [
            [
                short_id(finding["id"]),
                finding["severity"].upper(),
                finding["status"],
                finding["owasp"],
                finding.get("cwe") or "—",
                f"{finding['cvssScore']:.1f}" if finding.get("cvssScore") is not None else "—",
                truncate(finding["title"], 60),
            ]
            for finding in filtered
        ]
        for line in render_table(["ID", "SEVERITY", "STATUS", "OWASP", "CWE", "CVSS", "TITLE"], rows):
            out.print(line)
        out.print()
        out.print(out.dim(f"{len(filtered)} of {len(engagement['findings'])} findings"))
        return

    if sub == "show":
        assert_allowed(parsed, ["json"])
        finding = resolve_finding(engagement, params[0] if params else "")
        if ctx["json"]:
            out.print(json.dumps(finding, indent=2, ensure_ascii=False))
            return
        print_finding_details(ctx, finding)
        return

    if sub in ("add", "new"):
        assert_allowed(parsed, FINDING_FLAGS + ["json"])
        fields = collect_fields(parsed, FINDING_FIELD_SPECS)
        data = dict(fields)
        data["source"] = "manual"
        finding = create_finding(data)
        engagement["findings"].append(finding)
        persist_engagement(ctx, engagement)
        if ctx["json"]:
            out.print(json.dumps(finding, indent=2, ensure_ascii=False))
            return
        out.print(f"{out.green('Added finding')} {short_id(finding['id'])} — {finding_line(finding)}")
        out.print(out.dim(f"Full id: {finding['id']}"))
        return

    if sub in ("edit", "update"):
        assert_allowed(parsed, FINDING_FLAGS + ["json"])
        finding = resolve_finding(engagement, params[0] if params else "")
        patch = collect_fields(parsed, FINDING_FIELD_SPECS)
        if not patch:
            raise KralError("No fields provided to update. Pass --help for finding options.")
        updated = apply_finding_patch(finding, patch)
        index = next(index for index, entry in enumerate(engagement["findings"]) if entry["id"] == finding["id"])
        engagement["findings"][index] = updated
        persist_engagement(ctx, engagement)
        if ctx["json"]:
            out.print(json.dumps(updated, indent=2, ensure_ascii=False))
            return
        out.print(f"{out.green('Updated finding')} {short_id(updated['id'])} — {finding_line(updated)}")
        return

    if sub == "status":
        assert_allowed(parsed, ["json"])
        finding = resolve_finding(engagement, params[0] if params else "")
        status = parse_finding_status(params[1] if len(params) > 1 else None)
        finding["status"] = status
        finding["updatedAt"] = now_iso()
        persist_engagement(ctx, engagement, False)
        if ctx["json"]:
            out.print(json.dumps(finding, indent=2, ensure_ascii=False))
            return
        out.print(f"{out.green('Updated status')} {short_id(finding['id'])} → {status}  {out.dim(finding['title'])}")
        return

    if sub in ("remove", "rm", "delete"):
        assert_allowed(parsed, ["force"])
        finding = resolve_finding(engagement, params[0] if params else "")
        if not has_flag(parsed, "force"):
            raise KralError(f'Refusing to delete finding "{finding["title"]}" without --force.')
        engagement["findings"] = [entry for entry in engagement["findings"] if entry["id"] != finding["id"]]
        persist_engagement(ctx, engagement)
        out.print(f"{out.green('Deleted finding')} {short_id(finding['id'])} — {finding['title']}")
        return

    if sub in ("report", "bug-report"):
        assert_allowed(parsed, ["format", "output"])
        finding = resolve_finding(engagement, params[0] if params else "")
        output_format = (get_flag(parsed, "format") or "md").lower()
        if output_format not in ("md", "json"):
            raise KralError("format must be md or json")
        output_path = get_flag(parsed, "output")
        if output_format == "json":
            payload = json.dumps(
                {
                    "generatedAt": now_iso(),
                    "engagement": {
                        "id": engagement["id"],
                        "name": engagement["name"],
                        "organization": engagement.get("organization"),
                        "authorizedBy": engagement.get("authorizedBy"),
                        "authorizationRef": engagement.get("authorizationRef"),
                        "startDate": engagement.get("startDate"),
                        "endDate": engagement.get("endDate"),
                        "scope": engagement.get("scope"),
                    },
                    "finding": finding,
                },
                indent=2,
                ensure_ascii=False,
            )
            write_or_print(ctx, payload, output_path)
            return
        write_or_print(ctx, generate_finding_report(engagement, finding), output_path)
        return

    raise KralError(f'Unknown findings subcommand "{sub}". Use: list, show, add, edit, status, remove, report.')


def checklist_stats(engagement):
    counts = {"pass": 0, "fail": 0, "na": 0, "untested": 0}
    for item in CHECKLIST:
        status = engagement.get("checklist", {}).get(item["id"], {}).get("status", "untested")
        if status in counts:
            counts[status] += 1
        else:
            counts["untested"] += 1
    total = len(CHECKLIST)
    tested = total - counts["untested"]
    return {
        "total": total,
        "tested": tested,
        "pass": counts["pass"],
        "fail": counts["fail"],
        "na": counts["na"],
        "untested": counts["untested"],
        "coverage": round((tested / total) * 100) if total else 0,
    }


def checklist_tag(ctx, status):
    out = ctx["out"]
    if status == "pass":
        return out.paint("green", "PASS   ")
    if status == "fail":
        return out.paint("red", "FAIL   ")
    if status == "na":
        return out.gray("N/A    ")
    return out.dim("UNTEST ")


def checklist_label(status):
    return {"pass": "PASS", "fail": "FAIL", "na": "N/A", "untested": "UNTESTED"}.get(status, status.upper())


def cmd_checklist(ctx, args):
    out = ctx["out"]
    parsed = ctx["parsed"]
    sub = (args[0] if args else "list").lower()
    params = args[1:]
    engagement = resolve_engagement(ctx, ctx["engagement_ref"])

    if sub in ("list", "ls", "show"):
        assert_allowed(parsed, ["owasp", "status", "json"])
        owasp_raw = get_flag(parsed, "owasp")
        status_raw = get_flag(parsed, "status")
        owasp_filter = parse_owasp(owasp_raw) if owasp_raw is not None else None
        status_filter = parse_checklist_status(status_raw) if status_raw is not None else None
        stats = checklist_stats(engagement)
        items = []
        for item in CHECKLIST:
            if owasp_filter is not None and item["owasp"] != owasp_filter:
                continue
            state = engagement.get("checklist", {}).get(item["id"], {"status": "untested", "note": ""})
            entry = dict(item)
            entry["status"] = state.get("status", "untested")
            entry["note"] = state.get("note", "")
            if status_filter is not None and entry["status"] != status_filter:
                continue
            items.append(entry)

        if ctx["json"]:
            out.print(json.dumps({"stats": stats, "items": items}, indent=2, ensure_ascii=False))
            return
        if not items:
            out.print("No checklist items match the filter.")
            return
        out.print(
            f"{out.bold('OWASP Top 10 checklist')}  coverage {stats['coverage']}% · tested {stats['tested']}/{stats['total']} · pass {stats['pass']} · fail {stats['fail']} · n/a {stats['na']}"
        )
        for category in OWASP_CATEGORIES:
            if owasp_filter is not None and category["id"] != owasp_filter:
                continue
            category_items = [item for item in items if item["owasp"] == category["id"]]
            if not category_items:
                continue
            all_category = [item for item in CHECKLIST if item["owasp"] == category["id"]]
            tested_count = len([
                item for item in all_category if engagement.get("checklist", {}).get(item["id"], {}).get("status", "untested") != "untested"
            ])
            fail_count = len([
                item for item in all_category if engagement.get("checklist", {}).get(item["id"], {}).get("status") == "fail"
            ])
            detail = f"({tested_count}/{len(all_category)} tested" + (f", {fail_count} fail" if fail_count else "") + ")"
            out.print()
            out.print(f"{out.cyan(category['id'])} {out.bold(category['name'])}  {out.dim(detail)}")
            for item in category_items:
                out.print(f"  {checklist_tag(ctx, item['status'])} {item['id']}  {item['title']}")
                if item["note"]:
                    out.print(out.dim(f"          note: {item['note']}"))
        return

    if sub == "set":
        assert_allowed(parsed, ["note", "json"])
        item_id = params[0] if params else None
        status_raw = params[1] if len(params) > 1 else None
        if not item_id or not status_raw:
            raise KralError("Usage: kral checklist set <item-id> <untested|pass|fail|na> [--note <text>]")
        item = next((entry for entry in CHECKLIST if entry["id"].lower() == item_id.lower()), None)
        if not item:
            raise KralError(f'Unknown checklist item "{item_id}". List items: kral checklist list')
        status = parse_checklist_status(status_raw)
        current = engagement.get("checklist", {}).get(item["id"], {"status": "untested", "note": ""})
        note = (text_flag(parsed, "note") or "") if get_flag(parsed, "note") is not None else current.get("note", "")
        engagement.setdefault("checklist", {})[item["id"]] = {"status": status, "note": note}
        persist_engagement(ctx, engagement)
        if ctx["json"]:
            out.print(json.dumps({"itemId": item["id"], "status": status, "note": note}, indent=2, ensure_ascii=False))
            return
        color_key = {"pass": "green", "fail": "red", "na": "gray", "untested": "dim"}.get(status, "bold")
        label = out.paint(color_key, checklist_label(status))
        suffix = out.dim(f" · {note}") if note else ""
        out.print(f"{out.green('Updated checklist')} {item['id']} {item['title']} → {label}{suffix}")
        return

    raise KralError(f'Unknown checklist subcommand "{sub}". Use: list, set.')


def print_threat(ctx, threat):
    out = ctx["out"]
    score = risk_score(threat["likelihood"], threat["impact"])
    level = risk_level(score)
    component = f" · {threat['component']}" if threat.get("component") else ""
    out.print(f"{out.paint(severity_key(level), f'[{score} {level.upper()}]')} {out.cyan(threat['category'])}{component}")
    out.print(f"  {out.bold(threat['title'])} {out.dim('(' + threat['status'] + ')')}")
    if threat.get("description"):
        out.print(f"  Description: {threat['description']}")
    if threat.get("mitigation"):
        out.print(f"  Mitigation: {threat['mitigation']}")


def cmd_threats(ctx, args):
    out = ctx["out"]
    parsed = ctx["parsed"]
    sub = (args[0] if args else "list").lower()
    params = args[1:]
    engagement = resolve_engagement(ctx, ctx["engagement_ref"])

    if sub in ("list", "ls"):
        assert_allowed(parsed, ["json"])
        ordered = sorted(engagement["threats"], key=lambda threat: risk_score(threat["likelihood"], threat["impact"]), reverse=True)
        if ctx["json"]:
            out.print(json.dumps(ordered, indent=2, ensure_ascii=False))
            return
        if not ordered:
            out.print('No threats modeled yet. Add one: kral threats add --title "..." --category Spoofing --likelihood 3 --impact 4')
            return
        for index, threat in enumerate(ordered):
            if index > 0:
                out.print()
            print_threat(ctx, threat)
            out.print(out.dim(f"  id {short_id(threat['id'])} · L{threat['likelihood']} × I{threat['impact']}"))
        return

    if sub in ("add", "new"):
        assert_allowed(parsed, THREAT_FLAGS + ["json"])
        fields = collect_fields(parsed, THREAT_FIELD_SPECS)
        threat = create_threat(fields)
        engagement["threats"].append(threat)
        persist_engagement(ctx, engagement)
        if ctx["json"]:
            out.print(json.dumps(threat, indent=2, ensure_ascii=False))
            return
        score = risk_score(threat["likelihood"], threat["impact"])
        out.print(f"{out.green('Added threat')} {short_id(threat['id'])} — {threat['title']} · {threat['category']} · risk {score} ({risk_level(score)})")
        return

    if sub in ("edit", "update"):
        assert_allowed(parsed, THREAT_FLAGS + ["json"])
        threat = resolve_threat(engagement, params[0] if params else "")
        patch = collect_fields(parsed, THREAT_FIELD_SPECS)
        if not patch:
            raise KralError("No fields provided to update. Pass --help for threat options.")
        updated = apply_threat_patch(threat, patch)
        index = next(index for index, entry in enumerate(engagement["threats"]) if entry["id"] == threat["id"])
        engagement["threats"][index] = updated
        persist_engagement(ctx, engagement)
        if ctx["json"]:
            out.print(json.dumps(updated, indent=2, ensure_ascii=False))
            return
        out.print(f"{out.green('Updated threat')} {short_id(updated['id'])}")
        print_threat(ctx, updated)
        return

    if sub in ("remove", "rm", "delete"):
        assert_allowed(parsed, ["force"])
        threat = resolve_threat(engagement, params[0] if params else "")
        if not has_flag(parsed, "force"):
            raise KralError(f'Refusing to delete threat "{threat["title"]}" without --force.')
        engagement["threats"] = [entry for entry in engagement["threats"] if entry["id"] != threat["id"]]
        persist_engagement(ctx, engagement)
        out.print(f"{out.green('Deleted threat')} {short_id(threat['id'])} — {threat['title']}")
        return

    raise KralError(f'Unknown threats subcommand "{sub}". Use: list, add, edit, remove.')


def cmd_report(ctx):
    out = ctx["out"]
    parsed = ctx["parsed"]
    assert_allowed(parsed, ["format", "output"])
    engagement = resolve_engagement(ctx, ctx["engagement_ref"])
    output_format = (get_flag(parsed, "format") or "md").lower()
    if output_format not in ("md", "json"):
        raise KralError("format must be md or json")
    output_path = get_flag(parsed, "output")
    if output_format == "json":
        payload = json.dumps({"generatedAt": now_iso(), "engagement": engagement}, indent=2, ensure_ascii=False)
        write_or_print(ctx, payload, output_path)
        return
    write_or_print(ctx, generate_report(engagement), output_path)


def cmd_cvss(ctx, args):
    out = ctx["out"]
    parsed = ctx["parsed"]
    assert_allowed(parsed, ["json"])
    vector = args[0] if args else None
    if not vector:
        raise KralError('Usage: kral cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"')
    result = calculate_cvss(vector)
    if ctx["json"]:
        out.print(json.dumps({"vector": vector.strip(), **result}, indent=2, ensure_ascii=False))
        return
    if not result.get("valid") or result.get("score") is None:
        raise KralError(f"Invalid CVSS vector: {result.get('error', 'unknown error')}")
    band = result.get("severity") or "none"
    out.print(out.bold("CVSS 3.1 base score"))
    out.print(f"  Vector:   {vector.strip()}")
    out.print(f"  Score:    {result['score']:.1f}")
    out.print(f"  Severity: {out.paint(severity_key('info' if band == 'none' else band), band.upper())}")


def cmd_catalog(ctx, args):
    out = ctx["out"]
    parsed = ctx["parsed"]
    assert_allowed(parsed, ["json"])
    sub = (args[0] if args else "").lower()

    if not sub:
        if ctx["json"]:
            out.print(json.dumps({
                "owasp": OWASP_CATEGORIES,
                "checklist": CHECKLIST,
                "cwe": CWE_ENTRIES,
                "stride": STRIDE_CATEGORIES,
                "severities": list(SEVERITIES),
                "findingStatuses": list(FINDING_STATUSES),
                "checklistStatuses": list(CHECKLIST_STATUSES),
                "threatStatuses": list(THREAT_STATUSES),
            }, indent=2, ensure_ascii=False))
            return
        out.print(out.bold("Catalogs"))
        out.print(f"  owasp        OWASP Top 10 2021 categories ({len(OWASP_CATEGORIES)})")
        out.print(f"  checklist    Guided manual test items ({len(CHECKLIST)})")
        out.print(f"  cwe          Common CWE catalog ({len(CWE_ENTRIES)})")
        out.print(f"  stride       STRIDE threat categories ({len(STRIDE_CATEGORIES)})")
        out.print("  statuses     Severities and finding/checklist/threat statuses")
        return

    if sub == "owasp":
        if ctx["json"]:
            out.print(json.dumps(OWASP_CATEGORIES, indent=2, ensure_ascii=False))
            return
        for category in OWASP_CATEGORIES:
            out.print(f"{out.cyan(category['id'])} {out.bold(category['name'])}")
            out.print(out.dim(f"    {category['summary']}"))
        return

    if sub == "checklist":
        if ctx["json"]:
            out.print(json.dumps(CHECKLIST, indent=2, ensure_ascii=False))
            return
        for category in OWASP_CATEGORIES:
            out.print(f"{out.cyan(category['id'])} {out.bold(category['name'])}")
            for item in CHECKLIST:
                if item["owasp"] != category["id"]:
                    continue
                out.print(f"  {item['id']}  {item['title']}")
                out.print(out.dim(f"         {item['guidance']}"))
        return

    if sub == "cwe":
        if ctx["json"]:
            out.print(json.dumps(CWE_ENTRIES, indent=2, ensure_ascii=False))
            return
        for entry in CWE_ENTRIES:
            out.print(f"{entry['id']:<10} {entry['name']}")
        return

    if sub == "stride":
        if ctx["json"]:
            out.print(json.dumps(STRIDE_CATEGORIES, indent=2, ensure_ascii=False))
            return
        for category in STRIDE_CATEGORIES:
            out.print(f"{out.cyan(category['code'])} {out.bold(category['id'])} {out.dim('(' + category['property'] + ')')}")
            out.print(f"    {category['question']}")
        return

    if sub == "statuses":
        payload = {
            "severities": list(SEVERITIES),
            "findingStatuses": list(FINDING_STATUSES),
            "checklistStatuses": list(CHECKLIST_STATUSES),
            "threatStatuses": list(THREAT_STATUSES),
        }
        if ctx["json"]:
            out.print(json.dumps(payload, indent=2, ensure_ascii=False))
            return
        out.print(f"Severities: {', '.join(SEVERITIES)}")
        out.print(f"Finding statuses: {', '.join(FINDING_STATUSES)}")
        out.print(f"Checklist statuses: {', '.join(CHECKLIST_STATUSES)}")
        out.print(f"Threat statuses: {', '.join(THREAT_STATUSES)}")
        return

    raise KralError(f'Unknown catalog "{sub}". Use: owasp, checklist, cwe, stride, statuses.')
