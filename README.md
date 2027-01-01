# Kral

**Scoped security audits, recon automation, OWASP Top 10 review, threat modeling, and bug-bounty-style findings from the command line.**

By [Fayizzbanday](https://github.com/Fayizzbanday) · Repository: [github.com/Fayizzbanday/kral](https://github.com/Fayizzbanday/kral)

Kral is a local CLI workspace for **authorized** security assessments of web applications. It keeps authorization and scope in one place, runs passive reconnaissance against in-scope targets, merges observations into deduplicated findings, tracks manual OWASP/STRIDE work, and exports audit reports and standalone bug reports.

- Pure Python 3.9+ — standard library only, no runtime dependencies
- Zero build step, local JSON workspace (`~/.kral/workspace.json`)
- Scope and address guards enforced before every request
- Bug findings with CWE, CVSS 3.1, steps, HTTP request/response, report URL and reward
- JSON output and `@file` inputs for scripting

## Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Bug finding fields](#bug-finding-fields)
- [Finding statuses](#finding-statuses)
- [Scope syntax](#scope-syntax)
- [Output, automation, and exit codes](#output-automation-and-exit-codes)
- [Workspace and configuration](#workspace-and-configuration)
- [Safety model](#safety-model)
- [Architecture](#architecture)
- [Testing and CI](#testing-and-ci)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Author](#author)
- [Authorized use](#authorized-use)

## Requirements

- Python **3.9 or newer** (`python3 --version`)
- pip (`python3 -m pip --version`)
- macOS, Linux, or Windows
- No third-party Python packages are required at runtime

## Installation

### From a cloned repository (recommended)

```bash
git clone https://github.com/Fayizzbanday/kral.git
cd kral

# Install in user site-packages (editable, changes take effect immediately)
python3 -m pip install --user -e .

kral --version
kral --help
```

Use a regular install if you do not plan to edit the source:

```bash
python3 -m pip install --user .
```

### In a virtual environment (recommended on Homebrew / PEP 668 Python)

```bash
git clone https://github.com/Fayizzbanday/kral.git
cd kral

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -e .

kral --version
```

### Install directly from GitHub (after the repo is pushed)

```bash
python3 -m pip install --user "git+https://github.com/Fayizzbanday/kral.git"
```

### Windows

```powershell
py -3 -m pip install --user -e .
kral --version
```

If `kral` is not recognized, either add `%APPDATA%\Python\Python3X\Scripts` to `PATH` or run:

```powershell
py -3 -m kral --help
```

### Without installing

Kral can run straight from the source checkout:

```bash
python3 -m kral --help
python3 -m kral --version
```

### Verify the installation

```bash
kral --version                    # 2.0.0
kral catalog owasp                # list the OWASP Top 10 categories
kral cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
```

Expected CVSS output:

```
CVSS 3.1 base score
  Vector:   CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
  Score:    9.8
  Severity: CRITICAL
```

### PATH note (macOS / Linux user installs)

`pip install --user` places the `kral` launcher in your user script directory, e.g.:

```bash
python3 -m site --user-base       # e.g. /Users/you/Library/Python/3.9
ls "$(python3 -m site --user-base)/bin/kral"
```

If that directory is not on `PATH`, either add it to your shell profile or symlink the launcher:

```bash
ln -sf "$(python3 -m site --user-base)/bin/kral" /usr/local/bin/kral
# or, if /usr/local/bin is not writable:
ln -sf "$(python3 -m site --user-base)/bin/kral" /opt/homebrew/bin/kral
```

Alternatively always invoke it as `python3 -m kral`.

### Uninstall

```bash
python3 -m pip uninstall kral
```

Editable installs leave no tracked files in the repository; your workspace data in `~/.kral` is never touched by uninstalling.

## Quick start

A complete authorized assessment flow:

```bash
# 1. Create an authorization-gated engagement
kral engagements create \
  --name "Acme Web Audit" \
  --organization "Acme" \
  --scope example.com --scope "*.example.com" \
  --authorized-by "CISO" --auth-ref "SOW-2026-01" \
  --start 2026-01-01 --end 2026-01-31 \
  --confirm-authorized

# 2. Add a target (must match scope)
kral targets add https://example.com/ --label homepage

# 3. Run passive, scoped recon (auto-adds the URL as a target if needed)
kral recon https://example.com/
# or scan every target in the engagement:
kral recon --all

# 4. Review generated findings
kral findings list
kral findings list --severity medium --status open
kral findings show <finding-id>

# 5. Work the OWASP Top 10 checklist
kral checklist list --status fail
kral checklist set A05-01 fail --note "CSP missing on production origin"

# 6. Model threats (STRIDE, likelihood x impact 1-5)
kral threats add \
  --title "Session token replay" \
  --component "Auth service" \
  --category Spoofing \
  --likelihood 4 --impact 4 \
  --mitigation "Bind sessions to device and rotate on login"

# 7. Record a manual bug / bug-bounty finding
kral findings add \
  --title "Reflected XSS on /search" \
  --severity medium --owasp A03 \
  --bug-class XSS --cwe CWE-79 \
  --endpoint "/search?q=" --target https://example.com/ \
  --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" \
  --status submitted --reward 500 --currency USD --reported-at 2026-01-05 \
  --description @description.md --steps @steps.md \
  --request @request.txt --response @response.txt \
  --impact "Attacker can execute script in a victim session." \
  --recommendation "Encode output and deploy a strict CSP." \
  --references "https://owasp.org/www-community/attacks/xss/" \
  --report-url "https://hackerone.com/reports/123"

# 8. Export reports
kral findings report <finding-id> --format md
kral findings report <finding-id> --format md --output bug.md
kral report --format md --output audit-report.md
kral report --format json --output audit-report.json
```

`@path` values for free-text flags read content from a file:

```bash
kral findings add --title "IDOR on /api/invoices/:id" --severity high --owasp A01 \
  --description @notes/description.md --steps @notes/steps.md \
  --request @notes/request.txt --response @notes/response.txt
```

Text flags supporting `@file`: `--description`, `--steps`, `--impact`, `--evidence`, `--request`, `--response`, `--recommendation`, `--references`, `--note`.

## Command reference

### Global options

| Option | Description |
| --- | --- |
| `--data-dir <dir>` | Workspace directory (default `~/.kral`, or `$KRAL_DATA_DIR`) |
| `--engagement <ref>` | Engagement id, unique id prefix, or name (default: active engagement) |
| `--json` | Print machine-readable JSON where supported |
| `--no-color` | Disable ANSI colors (also honors `NO_COLOR`) |
| `-h, --help` | Show global help; `kral help <command>` or `<command> --help` |
| `-v, --version` | Print version |
| `-f` | Short for `--force` |
| `-j` | Short for `--json` |
| `-o <file>` | Short for `--output` |

Option names use kebab-case (`--bug-class`, `--report-url`). Flags may appear before or after the command.

### Command map

| Command | Purpose |
| --- | --- |
| `engagements` | Create, inspect, switch, update, and delete authorization-gated engagements |
| `targets` | Manage in-scope target URLs |
| `recon` | Run passive, scoped reconnaissance and merge signals into findings |
| `findings` | List, add, edit, triage, delete, or export bug findings |
| `checklist` | Work the 65-item OWASP Top 10 (2021) manual checklist |
| `threats` | Model STRIDE threats with likelihood/impact scoring |
| `report` | Export the engagement audit report as Markdown or JSON |
| `cvss` | Validate a CVSS 3.1 vector and calculate its base score |
| `catalog` | Print OWASP, checklist, CWE, STRIDE, and status reference data |

Short aliases: `engagement`/`eng`, `target`, `scan`, `finding`/`bug`/`bugs`, `check`/`checks`, `threat`, `catalogs`.

### Engagements

```bash
kral engagements list [--json]
kral engagements create --name <name> --scope <host>... --authorized-by <who> --auth-ref <ref>
    [--organization <org>] [--contact <contact>] [--start YYYY-MM-DD] [--end YYYY-MM-DD]
    [--scope-file <file>] [--allow-private] [--notes <text>] --confirm-authorized [--json]
kral engagements show [ref] [--json]
kral engagements use <ref>
kral engagements update [ref] [--name <name>] [--organization <org>] [--authorized-by <who>]
    [--auth-ref <ref>] [--contact <contact>] [--start YYYY-MM-DD] [--end YYYY-MM-DD]
    [--scope <host>...] [--scope-file <file>] [--allow-private] [--disallow-private]
    [--notes <text>] [--confirm-authorized] [--json]
kral engagements delete [ref] --force
```

- Creating an engagement requires `--confirm-authorized` and at least one valid scope host.
- `--start` defaults to today; `--end` defaults to start + 30 days.
- `--scope` may be repeated and/or comma-separated; `--scope-file` reads one entry per line.
- `engagements update --scope ...` replaces the scope list; omit it to keep existing hosts.
- Newly created engagements become the active engagement.
- `engagements delete --force` removes targets, recon results, findings, checklist state, and the threat model.

### Targets

```bash
kral targets list [--json]
kral targets add <url> [--label <label>] [--json]
kral targets remove <id|url> --force
```

- Only `http` / `https` URLs matching the engagement scope are accepted.
- URLs containing credentials (`user:pass@`) are rejected.
- Adding a duplicate target is rejected.
- Removing a target also removes its recon results and recon-derived findings.

### Recon

```bash
kral recon <url|target-id> [--label <label>] [--json]
kral recon --all [--json]
```

If a URL is given, it is validated against scope and added as a target when needed. `recon --all` scans every target in the engagement.

Checks performed (all passive, scoped GET requests only):

- HTTP status, final URL, redirect chain, and response headers
- Security headers: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options` / CSP `frame-ancestors`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`
- Cookie flags: `Secure`, `HttpOnly`, `SameSite`
- TLS protocol, cipher, certificate subject/issuer/SANs, trust status, expiry (certificate fields parsed from DER)
- DNS: `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, SPF presence, DMARC policy (`_dmarc`)
- `robots.txt` rules and restricted-looking paths
- `/.well-known/security.txt` presence and `Expires` validity
- Plain HTTP -> HTTPS redirect check (one probe on port 80)
- CORS probe with a fixed `Origin: https://audit-probe.invalid`
- Technology markers from headers and HTML (`meta generator`, common asset paths)

Signals are mapped to OWASP categories and merged into findings (`source: recon`):

- New signals create findings with a stable dedupe key (`<target>::<signal-id>`).
- Existing findings are refreshed; a finding marked `fixed` reopens if the signal is still present.
- Open recon-only findings that disappear from a re-scan are pruned.
- Manual and checklist findings are never pruned or overwritten.
- If the scan itself errors, the error is reported and findings are left untouched.

Use `--json` for the raw recon result plus merge counts.

### Findings / bug reports

```bash
kral findings list [--severity <sev>] [--status <status>] [--source recon|manual|checklist] [--json]
kral findings show <id> [--json]

kral findings add --title <title> --severity <critical|high|medium|low|info> --owasp <A01..A10>
    [--target <url>] [--endpoint <path>] [--bug-class <class>] [--cwe CWE-NNN] [--status <status>]
    [--cvss "CVSS:3.1/..."] [--reported-at YYYY-MM-DD] [--report-url <url>]
    [--reward <amount>] [--currency <USD>]
    [--description <text|@file>] [--steps <text|@file>] [--impact <text|@file>]
    [--evidence <text|@file>] [--request <text|@file>] [--response <text|@file>]
    [--recommendation <text|@file>] [--references <text|@file>] [--json]

kral findings edit <id> [same field flags; only provided flags are updated] [--json]
kral findings status <id> <status> [--json]
kral findings remove <id> --force
kral findings report <id> [--format md|json] [--output <file>]
```

- IDs accept unique prefixes (`kral findings show 8feb66de`).
- `--cwe` accepts `CWE-NNN`; common CWEs are suggested by `kral catalog cwe`.
- `--cvss` is validated and scored (`CVSS:3.1` or `CVSS:3.0` prefix; base metrics required). The score is stored with the finding; severity remains assessor-chosen.
- `--reward` is a non-negative amount; `--currency` defaults to `USD`.
- `--reported-at` expects `YYYY-MM-DD`.
- Passing an empty string clears a text field (`--description ""`), `--cvss ""` clears scoring, and `--reward ""` clears the reward.
- `findings report <id>` writes a standalone bug report: `# Bug Report — <title>` with summary (severity, OWASP, bug class, CWE, CVSS, status, target, endpoint, reported date, report URL, reward), description, steps to reproduce, impact, evidence, HTTP request/response code blocks, recommendation, references, and assessment context.

### Checklist (OWASP Top 10 2021)

```bash
kral checklist list [--owasp A01..A10] [--status untested|pass|fail|na] [--json]
kral checklist set <item-id> <untested|pass|fail|na> [--note <text|@file>]
```

65 guided manual test items across all ten categories with state, evidence notes, and coverage tracking. List item ids with `kral catalog checklist` or `kral checklist list`.

### Threat model (STRIDE)

```bash
kral threats list [--json]

kral threats add --title <title> --category <STRIDE category> --likelihood <1-5> --impact <1-5>
    [--component <name>] [--description <text|@file>] [--mitigation <text|@file>]
    [--status open|mitigated|accepted] [--json]

kral threats edit <id> [same field flags; only provided flags are updated] [--json]
kral threats remove <id> --force
```

STRIDE categories: `Spoofing`, `Tampering`, `Repudiation`, `Information Disclosure`, `Denial of Service`, `Elevation of Privilege`.

Risk score = likelihood x impact (1-25). Bands: 20+ critical, 12-19 high, 6-11 medium, 1-5 low.

### Report, CVSS, catalogs

```bash
kral report [--format md|json] [--output <file>]
kral cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" [--json]
kral catalog [owasp|checklist|cwe|stride|statuses] [--json]
```

- `report` prints Markdown (default) or JSON to stdout, or writes to `--output`. The audit report includes scope, summary, findings with bug fields and evidence blocks, reconnaissance details, checklist coverage, threat model, and methodology.
- `cvss` validates a vector and prints score + severity band. Invalid vectors exit non-zero with the specific reason.
- `catalog` reference data: OWASP categories (10), checklist items (65), CWE catalog (45), STRIDE categories (6), and allowed status/severity values.

## Bug finding fields

| Flag | Stored field | Purpose |
| --- | --- | --- |
| `--title` | `title` | Finding title (required) |
| `--severity` | `severity` | `critical`, `high`, `medium`, `low`, `info` (required) |
| `--owasp` | `owasp` | `A01`-`A10` category (required) |
| `--status` | `status` | Triage status (default `open`) |
| `--target` | `target` | Affected target URL |
| `--endpoint` | `endpoint` | Affected endpoint or parameter |
| `--bug-class` | `bugClass` | Free-text class, e.g. XSS, IDOR, SSRF |
| `--cwe` | `cwe` | `CWE-NNN` identifier |
| `--cvss` | `cvssVector`, `cvssScore` | CVSS 3.1 base vector; score is calculated |
| `--description` | `description` | What the bug is and where it lives |
| `--steps` | `steps` | Reproduction steps (multiline) |
| `--impact` | `impact` | Security and business impact |
| `--evidence` | `evidence` | Verification notes or summary observation |
| `--request` | `request` | Raw HTTP request / proof of concept |
| `--response` | `response` | Raw HTTP response |
| `--recommendation` | `recommendation` | Remediation guidance |
| `--references` | `references` | Links to docs, advisories, OWASP pages |
| `--reported-at` | `reportedAt` | Submission date (`YYYY-MM-DD`) |
| `--report-url` | `reportUrl` | Link to the filed bug-bounty report |
| `--reward` | `rewardAmount` | Bounty amount (number) |
| `--currency` | `rewardCurrency` | Currency code, default `USD` |

## Finding statuses

| Status | Active? | Meaning |
| --- | --- | --- |
| `draft` | yes | Draft bug write-up not yet submitted |
| `open` | yes | Recorded, awaiting triage/validation |
| `confirmed` | yes | Validated internally |
| `submitted` | yes | Submitted to client or bug bounty program |
| `triaged` | yes | Accepted by the receiving team for fixing |
| `resolved` | no | Fixed or otherwise closed after triage |
| `fixed` | no | Remediation verified |
| `duplicate` | no | Duplicate of another report |
| `informative` | no | Closed as informative |
| `false-positive` | no | Not a real issue |
| `accepted` | no | Risk accepted |

Active findings (`draft`, `open`, `confirmed`, `submitted`, `triaged`) drive counts in summaries and reports. Recon auto-findings are created `open` and reopen automatically if a `fixed` signal reappears.

## Scope syntax

One entry per `--scope` value or line in `--scope-file` (commas and newlines split):

| Entry | Matches |
| --- | --- |
| `example.com` | Exactly `example.com` |
| `*.example.com` | Any subdomain (`api.example.com`, `a.b.example.com`), not the apex |
| `app.example.com:8443` | Exact host on port 8443 |
| `*.example.com:443` | Subdomains on port 443 |

Rules:

- Scope entries must not include a scheme (`https://`) or path.
- Target URLs must use `http` or `https` and cannot contain credentials.
- Port matching uses the effective URL port (default 443 for HTTPS, 80 for HTTP).
- Initial URLs, redirect hops, and DNS-resolved addresses are all checked during recon.

## Output, automation, and exit codes

- Successful commands exit `0`; errors exit `1` and print `error: <message>` to stderr.
- `--json` prints machine-readable output for list/show/add/edit/status/report/recon/catalog/cvss commands.
- `-o/--output <file>` writes reports (`report`, `findings report`) to a file instead of stdout.
- Set `DEBUG=1` to include a Python traceback on error.
- Color is auto-disabled when stdout is not a TTY, when `NO_COLOR` is set, or with `--no-color`.

Examples:

```bash
# Findings as JSON for scripts
kral findings list --status triaged --json | python3 -m json.tool

# Current engagement as JSON
kral engagements show --json > engagement.json

# Recon result for one target as JSON file (avoid printing large output)
kral recon https://example.com/ --json > recon-result.json

# Machine-readable audit report
kral report --format json --output audit-report.json

# Bug report for a finding from another engagement
kral --engagement "Acme Audit" findings report 8feb66de --format md --output bug.md
```

## Workspace and configuration

| Setting | Value |
| --- | --- |
| Default data dir | `~/.kral` |
| Workspace file | `<data-dir>/workspace.json` |
| Env override | `KRAL_DATA_DIR` |
| Flag override | `--data-dir <dir>` |
| Active engagement | Stored as `activeId` in `workspace.json` |

Precedence: `--data-dir` > `KRAL_DATA_DIR` > `~/.kral`.

The workspace stores engagements, targets, recon results, findings, checklist states, threats, and the active engagement id. Writes are atomic (temp file + rename). Back it up by copying the data directory; share it only if the findings are not sensitive.

## Safety model

Kral is built for authorized assessments and constrains itself:

- **Authorization gate** — an engagement cannot be created without `--confirm-authorized`; recon refuses to run unless the engagement's authorization is confirmed.
- **Scope enforcement before every request** — host, port, and scheme are validated on the initial URL and on every redirect hop. Off-scope redirects are recorded and not followed. Targets and recon URLs are checked against the current engagement scope.
- **Address filtering** — each hostname is resolved before connecting. Loopback, link-local (including `169.254.169.254`), multicast, reserved/documentation, and IPv4-mapped/IPv6-equivalent classes are always blocked. RFC1918 and IPv6 ULA targets require the explicit `--allow-private` scope flag; loopback and link-local stay blocked even then.
- **Bounded, passive requests** — GET only, redirect limits, per-request timeouts, request/body size caps, sequential scans, and a fixed CORS probe origin. No crawling, fuzzing, brute forcing, authentication, payload injection, or exploitation.
- **Local single-user workspace** — a plain JSON file in the data directory; do not commit workspaces containing sensitive findings.
- **Destructive commands require `--force`** — engagement, target, finding, and threat deletion; removing a target or engagement also removes associated scan/finding state.

Residual consideration: hostname resolution and the HTTP connection are separate steps, so DNS rebinding is not fully eliminated for a host an attacker controls. Only scope hosts the engagement owner controls during the assessment window.

## Architecture

```
kral/
├── setup.py                 # pip packaging; console_scripts entry point: kral
├── README.md
├── .github/workflows/tests.yml
├── kral/
│   ├── __init__.py          # version
│   ├── __main__.py          # python -m kral
│   ├── cli.py               # entry point, help, dispatch
│   ├── cli_args.py          # flag/positional parser, option allow-listing
│   ├── commands.py          # all command handlers
│   ├── output.py            # ANSI colors, tables, formatting
│   ├── errors.py            # KralError / ScopeViolationError
│   ├── catalogs.py          # OWASP Top 10, checklist, CWE, STRIDE data
│   ├── cvss.py              # CVSS 3.1 base score calculator
│   ├── scope.py             # scope parsing/matching, SSRF address guard
│   ├── validation.py        # input validation + engagement/finding/threat builders
│   ├── store.py             # atomic JSON workspace persistence + active engagement
│   ├── report.py            # audit + standalone bug report generation
│   ├── util.py              # time/date helpers
│   └── recon/
│       ├── http.py          # scoped HTTP client with redirect validation
│       ├── headers.py       # security headers, cookies, tech fingerprinting
│       ├── tls.py           # TLS inspection + DER certificate parser
│       ├── dns.py           # UDP/TCP DNS client (A/AAAA/MX/NS/TXT/CAA/SPF/DMARC)
│       ├── robots.py        # robots.txt, security.txt, CORS analysis
│       ├── engine.py        # recon orchestration + signal generation
│       └── merge.py         # merge recon signals into deduplicated findings
└── tests/                   # unittest suites
```

## Testing and CI

Run the test suite from the repository root:

```bash
python3 -m unittest discover -s tests
```

36 tests cover scope parsing and address blocking, security header/cookie analysis, robots/security.txt/CORS parsing, CVSS 3.1 scoring and validation, catalogs/STRIDE, storage and legacy finding migration, audit and bug report content, recon-to-findings merge, and full CLI subprocess flows.

GitHub Actions (`.github/workflows/tests.yml`) runs the tests on Python 3.9, 3.10, 3.11, 3.12, and 3.13, installs the package, and smoke-tests `kral --version` on every push to `main` and on pull requests.

## Troubleshooting

**`kral: command not found`**

The launcher is not on `PATH`. Find it and either extend `PATH` or symlink it:

```bash
python3 -m site --user-base
ls "$(python3 -m site --user-base)/bin"
```

Or run directly with `python3 -m kral ...`.

**`error: externally-managed-environment` (PEP 668)**

Use a virtual environment (see Installation) or `python3 -m pip install --user --break-system-packages -e .` if you understand the trade-off.

**`No engagements yet` / `Multiple engagements exist`**

Create an engagement or select one:

```bash
kral engagements create ... --confirm-authorized
kral engagements use <id|name>
# or pass --engagement <ref> to a single command
```

**Scope rejected (`... is not in the authorized scope`)**

Check `kral engagements show` and update scope if the authorization covers the host:

```bash
kral engagements update --scope example.com --scope "*.example.com"
# keep existing hosts and add private addresses:
kral engagements update --allow-private
```

**Recon reports DNS errors**

Kral's built-in DNS client reads nameservers from `/etc/resolv.conf` and falls back to the system resolver for `A`/`AAAA`. If DNS queries fail, the scan still reports HTTP/TLS/header results where available.

**Recon error on an HTTPS target**

Certificates are verified for the main fetch; a self-signed or hostname-mismatched certificate will surface as a recon error while the TLS signal list explains the certificate issue. Use `kral recon --json` to inspect raw results.

**Invalid CVSS vector**

Ensure the vector starts with `CVSS:3.1/` (or `CVSS:3.0/`) and includes all eight base metrics: `AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, `A`. Example: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`. Use `kral cvss <vector>` to test.

## Limitations

- Recon is an indicator pass, not a vulnerability scanner: no crawling, authenticated testing, or exploitation.
- TLS inspection reports trust failures from the verification message and parses the presented certificate from DER; it does not perform independent chain validation beyond the handshake result.
- Fetched HTML is capped at 200 KB and used only for headers/tech/robots/security.txt analysis.
- CVSS scoring covers the CVSS 3.1 base metric group; severity is assessor-chosen and not auto-overwritten by the CVSS band.
- The workspace is a local single-user JSON store, not a collaborative multi-user database.
- No license file is included by default; add a `LICENSE` if you want others to reuse the code.

## Author

**Fayiz Banday** — [@Fayizzbanday](https://github.com/Fayizzbanday)

- GitHub: [github.com/Fayizzbanday](https://github.com/Fayizzbanday)
- Repository: [github.com/Fayizzbanday/kral](https://github.com/Fayizzbanday/kral)
- Issues: [github.com/Fayizzbanday/kral/issues](https://github.com/Fayizzbanday/kral/issues)

## Authorized use

Use Kral only against systems you own or have explicit written authorization to test, within the scope recorded in the engagement. The authorization gate and scope checks are guardrails, not a substitute for your own authorization and legal obligations.
