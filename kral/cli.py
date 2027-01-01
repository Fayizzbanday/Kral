import os
import sys
import traceback

from . import __version__
from .cli_args import get_flag, has_flag, parse_argv
from .commands import (
    cmd_catalog,
    cmd_checklist,
    cmd_cvss,
    cmd_engagements,
    cmd_findings,
    cmd_recon,
    cmd_report,
    cmd_targets,
    cmd_threats,
)
from .errors import KralError
from .output import Output
from .store import WorkspaceStore

MAIN_HELP = """kral — scoped security audit, recon, OWASP Top 10, threat modeling & bug reports

USAGE
  kral <command> [subcommand] [options]

GLOBAL OPTIONS
  --data-dir <dir>      Workspace directory (default: ~/.kral, or $KRAL_DATA_DIR)
  --engagement <ref>    Engagement id, id prefix, or name (default: active engagement)
  --json                Print machine-readable JSON where supported
  --no-color            Disable ANSI colors
  -h, --help            Show help (also: kral help <command>)
  -v, --version         Show version

COMMANDS
  engagements list | create | show | use | update | delete
  targets     list | add | remove
  recon       <url|target-id> | --all          Scoped passive reconnaissance
  findings    list | show | add | edit | status | remove | report
  checklist   list | set
  threats     list | add | edit | remove
  report                                        Export engagement audit report (md/json)
  cvss        <vector>                          Calculate CVSS 3.1 base score
  catalog     [owasp|checklist|cwe|stride|statuses]

EXAMPLES
  kral engagements create --name "Acme Audit" --scope example.com --scope "*.example.com" \\
    --authorized-by "CISO" --auth-ref "SOW-2026-01" --start 2026-01-01 --end 2026-01-31 --confirm-authorized
  kral targets add https://example.com --label homepage
  kral recon https://example.com
  kral findings list --severity high
  kral findings add --title "Reflected XSS on /search" --severity medium --owasp A03 \\
    --bug-class XSS --cwe CWE-79 --endpoint "/search?q=" \\
    --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" \\
    --description @description.md --steps @steps.md --request @request.txt --response @response.txt
  kral findings report <finding-id> --format md
  kral checklist set A05-01 fail --note "CSP missing"
  kral threats add --title "Session replay" --component "Auth service" --category Spoofing --likelihood 4 --impact 4
  kral report --format md --output audit-report.md

Run "kral help <command>" for command-specific options and examples."""

TOPIC_HELP = {
    "engagements": """ENGAGEMENTS
  kral engagements list [--json]
  kral engagements create --name <name> --scope <host>... --authorized-by <who> --auth-ref <ref>
      [--organization <org>] [--contact <contact>] [--start YYYY-MM-DD] [--end YYYY-MM-DD]
      [--scope-file <file>] [--allow-private] [--notes <text>] --confirm-authorized
      (start defaults to today, end to start + 30 days)
  kral engagements show [ref] [--json]
  kral engagements use <ref>
  kral engagements update [ref] [--name <name>] [--organization <org>] [--authorized-by <who>]
      [--auth-ref <ref>] [--contact <contact>] [--start YYYY-MM-DD] [--end YYYY-MM-DD]
      [--scope <host>...] [--scope-file <file>] [--allow-private] [--disallow-private]
      [--notes <text>] [--confirm-authorized]
  kral engagements delete [ref] --force

  Scope entries: host, *.host (subdomains), host:port, *.host:port.""",
    "targets": """TARGETS
  kral targets list [--json]
  kral targets add <url> [--label <label>] [--json]
  kral targets remove <id|url> --force

  Only http/https URLs matching the engagement scope are accepted. No embedded credentials.""",
    "recon": """RECON
  kral recon <url|target-id> [--label <label>] [--json]
  kral recon --all [--json]

  If a URL is passed it is validated against scope and added as a target when needed.
  Passive, bounded GET checks only: response headers, cookies, TLS, DNS/SPF/DMARC,
  robots.txt, /.well-known/security.txt, HTTP→HTTPS redirect, CORS probe, tech markers.
  Signals are merged into deduplicated findings (source: recon).""",
    "findings": """FINDINGS / BUG REPORTS
  kral findings list [--severity <s>] [--status <s>] [--source <recon|manual|checklist>] [--json]
  kral findings show <id> [--json]
  kral findings add --title <title> --severity <critical|high|medium|low|info> --owasp <A01..A10>
      [--target <url>] [--endpoint <path>] [--bug-class <class>] [--cwe CWE-NNN] [--status <status>]
      [--cvss "CVSS:3.1/..."] [--reported-at YYYY-MM-DD] [--report-url <url>]
      [--reward <amount>] [--currency <USD>]
      [--description <text|@file>] [--steps <text|@file>] [--impact <text|@file>]
      [--evidence <text|@file>] [--request <text|@file>] [--response <text|@file>]
      [--recommendation <text|@file>] [--references <text|@file>]
  kral findings edit <id> [same field flags; only provided flags are updated]
  kral findings status <id> <status>
  kral findings remove <id> --force
  kral findings report <id> [--format md|json] [--output <file>] (-o)

  Text flags accept @path to read content from a file.
  Finding statuses: draft, open, confirmed, submitted, triaged, resolved, fixed, duplicate,
  informative, false-positive, accepted (active: draft, open, confirmed, submitted, triaged).
  CVSS vectors are validated and scored (CVSS 3.1 base metrics; 3.0 prefix accepted).""",
    "checklist": """CHECKLIST (OWASP TOP 10 2021)
  kral checklist list [--owasp A01..A10] [--status untested|pass|fail|na] [--json]
  kral checklist set <item-id> <untested|pass|fail|na> [--note <text>]

  List item ids with: kral catalog checklist""",
    "threats": """THREAT MODEL (STRIDE)
  kral threats list [--json]
  kral threats add --title <title> --category <Spoofing|Tampering|Repudiation|Information Disclosure|Denial of Service|Elevation of Privilege>
      --likelihood <1-5> --impact <1-5> [--component <name>] [--description <text|@file>]
      [--mitigation <text|@file>] [--status open|mitigated|accepted]
  kral threats edit <id> [same field flags; only provided flags are updated]
  kral threats remove <id> --force

  Risk score = likelihood × impact (1–25): 20+ critical, 12–19 high, 6–11 medium, 1–5 low.""",
    "report": """REPORTS
  kral report [--format md|json] [--output <file>] (-o)
  kral findings report <id> [--format md|json] [--output <file>] (-o)

  Without --output the report is printed to stdout. JSON output is machine-readable.""",
    "cvss": """CVSS
  kral cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" [--json]

  Computes the CVSS 3.1 base score and severity band. Base metrics required:
  AV (N/A/L/P), AC (L/H), PR (N/L/H), UI (N/R), S (U/C), C/I/A (H/L/N).""",
    "catalog": """CATALOGS
  kral catalog [owasp|checklist|cwe|stride|statuses] [--json]""",
}


def help_text(topic=None):
    if not topic:
        return MAIN_HELP
    return TOPIC_HELP.get(topic.lower(), f'No help available for "{topic}".\n\n{MAIN_HELP}')


def run_cli(argv):
    parsed = parse_argv(argv)
    data_dir = (
        get_flag(parsed, "data-dir")
        or os.environ.get("KRAL_DATA_DIR")
        or os.path.join(os.path.expanduser("~"), ".kral")
    )
    color = bool(getattr(sys.stdout, "isatty", lambda: False)()) and not os.environ.get("NO_COLOR") and not has_flag(parsed, "no-color")
    out = Output(color)
    json_output = has_flag(parsed, "json")
    engagement_ref = get_flag(parsed, "engagement")

    positionals = parsed["positionals"]
    raw_command = positionals[0] if positionals else None
    args = positionals[1:]

    if has_flag(parsed, "version") or raw_command == "version":
        out.print(__version__)
        return
    if has_flag(parsed, "help") or not raw_command or raw_command == "help":
        if raw_command == "help":
            topic = args[0] if args else None
        elif raw_command and has_flag(parsed, "help"):
            topic = raw_command
        else:
            topic = None
        out.print(help_text(topic))
        return

    aliases = {
        "engagement": "engagements",
        "eng": "engagements",
        "target": "targets",
        "scan": "recon",
        "finding": "findings",
        "bug": "findings",
        "bugs": "findings",
        "check": "checklist",
        "checks": "checklist",
        "threat": "threats",
        "catalogs": "catalog",
    }
    command = aliases.get(raw_command, raw_command)
    store = WorkspaceStore(data_dir)
    ctx = {
        "store": store,
        "out": out,
        "parsed": parsed,
        "json": json_output,
        "engagement_ref": engagement_ref,
        "data_dir": data_dir,
    }

    if command == "engagements":
        cmd_engagements(ctx, args)
    elif command == "targets":
        cmd_targets(ctx, args)
    elif command == "recon":
        cmd_recon(ctx, args)
    elif command == "findings":
        cmd_findings(ctx, args)
    elif command == "checklist":
        cmd_checklist(ctx, args)
    elif command == "threats":
        cmd_threats(ctx, args)
    elif command == "report":
        cmd_report(ctx)
    elif command == "cvss":
        cmd_cvss(ctx, args)
    elif command == "catalog":
        cmd_catalog(ctx, args)
    else:
        raise KralError(f'Unknown command "{raw_command}". Run "kral --help".')


def main():
    try:
        run_cli(sys.argv[1:])
    except Exception as error:
        message = str(error) or error.__class__.__name__
        sys.stderr.write(f"error: {message}\n")
        if os.environ.get("DEBUG"):
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
