SEVERITIES = ("critical", "high", "medium", "low", "info")

FINDING_STATUSES = (
    "draft",
    "open",
    "confirmed",
    "submitted",
    "triaged",
    "resolved",
    "fixed",
    "duplicate",
    "informative",
    "false-positive",
    "accepted",
)

ACTIVE_FINDING_STATUSES = ("draft", "open", "confirmed", "submitted", "triaged")

CHECKLIST_STATUSES = ("untested", "pass", "fail", "na")

THREAT_STATUSES = ("open", "mitigated", "accepted")

OWASP_CATEGORIES = [
    {"id": "A01", "name": "Broken Access Control", "summary": "Access control enforces policy so users cannot act outside their intended permissions."},
    {"id": "A02", "name": "Cryptographic Failures", "summary": "Failures related to cryptography that expose sensitive data in transit or at rest."},
    {"id": "A03", "name": "Injection", "summary": "Untrusted input interpreted as code or commands by an interpreter."},
    {"id": "A04", "name": "Insecure Design", "summary": "Missing or ineffective control design and threat modeling for the application."},
    {"id": "A05", "name": "Security Misconfiguration", "summary": "Missing hardening, unnecessary features, default credentials, and verbose errors."},
    {"id": "A06", "name": "Vulnerable and Outdated Components", "summary": "Use of components with known vulnerabilities or unsupported versions."},
    {"id": "A07", "name": "Identification and Authentication Failures", "summary": "Weaknesses in confirming identity, session management, and credential handling."},
    {"id": "A08", "name": "Software and Data Integrity Failures", "summary": "Code and data assumed trustworthy without verification of integrity."},
    {"id": "A09", "name": "Security Logging and Monitoring Failures", "summary": "Insufficient logging, detection, and response to security events."},
    {"id": "A10", "name": "Server-Side Request Forgery (SSRF)", "summary": "Server-side fetches of user-influenced URLs reaching unintended destinations."},
]

CHECKLIST = [
    {"id": "A01-01", "owasp": "A01", "title": "Horizontal privilege escalation (IDOR)", "guidance": "Request object identifiers across two separate accounts and confirm the server enforces ownership."},
    {"id": "A01-02", "owasp": "A01", "title": "Vertical privilege escalation", "guidance": "Exercise admin and privileged routes and APIs with a low-privileged session."},
    {"id": "A01-03", "owasp": "A01", "title": "Missing function-level access control", "guidance": "Confirm every privileged endpoint enforces authorization server-side, not only in the UI."},
    {"id": "A01-04", "owasp": "A01", "title": "Forced browsing and path traversal", "guidance": "Attempt direct access to protected pages and traversal sequences on file and path parameters."},
    {"id": "A01-05", "owasp": "A01", "title": "CORS trust policy", "guidance": "Verify cross-origin access is limited to explicit trusted origins; no reflection with credentials."},
    {"id": "A01-06", "owasp": "A01", "title": "Exposed metadata and directory listing", "guidance": "Check for directory listing, source maps, backup archives, config files, and exposed .git metadata."},
    {"id": "A01-07", "owasp": "A01", "title": "Default-deny unauthenticated API routes", "guidance": "Enumerate API routes and confirm authentication is required unless the route is designed to be public."},
    {"id": "A01-08", "owasp": "A01", "title": "JWT and token claim tampering", "guidance": "Verify signatures, restrict accepted algorithms, and check claims such as role, tenant, and expiry server-side."},
    {"id": "A02-01", "owasp": "A02", "title": "TLS configuration", "guidance": "TLS 1.2+ only, modern cipher suites, valid trusted certificate, HSTS enabled where appropriate."},
    {"id": "A02-02", "owasp": "A02", "title": "Transport enforcement", "guidance": "All HTTP endpoints redirect to HTTPS and no mixed-content or plain-text transport remains."},
    {"id": "A02-03", "owasp": "A02", "title": "Data at rest encryption", "guidance": "Secrets and sensitive data are encrypted using managed keys; key rotation and access control exist."},
    {"id": "A02-04", "owasp": "A02", "title": "Password storage", "guidance": "Passwords use an adaptive hash (argon2, bcrypt, scrypt) with unique salts and a sane work factor."},
    {"id": "A02-05", "owasp": "A02", "title": "Sensitive data exposure in responses and logs", "guidance": "No secrets, tokens, or PII in URLs, responses, analytics, or logs."},
    {"id": "A02-06", "owasp": "A02", "title": "Cookie transport security", "guidance": "Session cookies set Secure, HttpOnly, and an appropriate SameSite attribute."},
    {"id": "A02-07", "owasp": "A02", "title": "Deprecated cryptography", "guidance": "No MD5/SHA1, ECB mode, static IVs, hard-coded keys, or custom crypto implementations."},
    {"id": "A03-01", "owasp": "A03", "title": "SQL and NoSQL injection", "guidance": "Queries are parameterized and raw query paths with user input are reviewed."},
    {"id": "A03-02", "owasp": "A03", "title": "OS command injection", "guidance": "No shell interpolation of user input; use argument arrays and allowlists."},
    {"id": "A03-03", "owasp": "A03", "title": "Server-side template injection", "guidance": "Templates do not evaluate user-controlled expressions or object traversal."},
    {"id": "A03-04", "owasp": "A03", "title": "Cross-site scripting", "guidance": "Contextual output encoding for reflected, stored, and DOM sinks, backed by a restrictive CSP."},
    {"id": "A03-05", "owasp": "A03", "title": "LDAP, XPath, and header injection", "guidance": "Inputs are validated and headers are not constructed from unvalidated user data."},
    {"id": "A03-06", "owasp": "A03", "title": "Insecure deserialization", "guidance": "Untrusted serialized data is not accepted by native deserializers."},
    {"id": "A03-07", "owasp": "A03", "title": "File upload handling", "guidance": "Extension, MIME, size, and content validation; files stored outside the webroot and served safely."},
    {"id": "A04-01", "owasp": "A04", "title": "Threat model maintained", "guidance": "Data flows, assets, trust boundaries, and STRIDE threats are documented in this workspace."},
    {"id": "A04-02", "owasp": "A04", "title": "Business logic abuse", "guidance": "Workflow invariants, anti-replay on state transitions, and anti-automation controls exist."},
    {"id": "A04-03", "owasp": "A04", "title": "Secure defaults and fail-closed behavior", "guidance": "Least privilege by default, non-guessable identifiers, and errors deny access rather than allow it."},
    {"id": "A04-04", "owasp": "A04", "title": "Password recovery and MFA flow abuse", "guidance": "Generic responses, expiring single-use tokens, no account enumeration, and rate limits."},
    {"id": "A04-05", "owasp": "A04", "title": "Resource limits and quotas", "guidance": "Per-user and per-tenant limits prevent abuse and denial of service."},
    {"id": "A04-06", "owasp": "A04", "title": "Trust boundaries documented", "guidance": "External inputs are validated and isolated at every documented trust boundary."},
    {"id": "A05-01", "owasp": "A05", "title": "Security headers baseline", "guidance": "CSP, X-Frame-Options or frame-ancestors, nosniff, Referrer-Policy, and Permissions-Policy configured."},
    {"id": "A05-02", "owasp": "A05", "title": "Default credentials and admin interfaces", "guidance": "Default accounts removed, admin surfaces restricted by network or strong authentication."},
    {"id": "A05-03", "owasp": "A05", "title": "Error handling", "guidance": "No stack traces, framework versions, or verbose errors returned to clients."},
    {"id": "A05-04", "owasp": "A05", "title": "Unnecessary features and services", "guidance": "Debug endpoints, sample apps, unused routes, and unnecessary ports are disabled."},
    {"id": "A05-05", "owasp": "A05", "title": "CORS configuration", "guidance": "Explicit origin allowlist; no wildcard combined with credentials; minimal allowed headers and methods."},
    {"id": "A05-06", "owasp": "A05", "title": "Cloud and storage hardening", "guidance": "No public buckets, least-privilege IAM, and origin protections in place."},
    {"id": "A05-07", "owasp": "A05", "title": "Email authentication (SPF, DKIM, DMARC)", "guidance": "Spoofing controls are published and DMARC enforcement is configured."},
    {"id": "A05-08", "owasp": "A05", "title": "Environment separation", "guidance": "Production, staging, and development are isolated with separate credentials and data."},
    {"id": "A06-01", "owasp": "A06", "title": "Dependency inventory (SBOM)", "guidance": "Lockfiles and versions are tracked and dependency inventory is generated."},
    {"id": "A06-02", "owasp": "A06", "title": "Known-vulnerable dependencies", "guidance": "Dependency audit (npm audit, pip-audit, osv-scanner) is clean or findings are waived with justification."},
    {"id": "A06-03", "owasp": "A06", "title": "Outdated runtime and platform", "guidance": "Runtime, OS, and database versions are supported and patched."},
    {"id": "A06-04", "owasp": "A06", "title": "Unpatched server, CMS, and plugins", "guidance": "CMS core and plugins are current and unused components are removed."},
    {"id": "A06-05", "owasp": "A06", "title": "Patch management process", "guidance": "A cadence, owner, and escalation path for patching exists."},
    {"id": "A06-06", "owasp": "A06", "title": "Third-party client-side scripts", "guidance": "External scripts are pinned, integrity-checked with SRI, and kept to a minimum."},
    {"id": "A07-01", "owasp": "A07", "title": "Password policy and breach checks", "guidance": "Length-first policy with breached-password blocking and no arbitrary composition rules."},
    {"id": "A07-02", "owasp": "A07", "title": "Credential stuffing protection", "guidance": "Rate limiting, lockout or exponential backoff, and bot defenses on authentication endpoints."},
    {"id": "A07-03", "owasp": "A07", "title": "Session management", "guidance": "Session identifiers rotate on login, cookies are hardened, and sessions are short-lived and revocable."},
    {"id": "A07-04", "owasp": "A07", "title": "MFA available and enforced", "guidance": "Multi-factor authentication is available, and enforced for privileged and administrative roles."},
    {"id": "A07-05", "owasp": "A07", "title": "Account enumeration", "guidance": "Login, registration, and password reset return uniform responses and timings."},
    {"id": "A07-06", "owasp": "A07", "title": "SSO and OAuth/OIDC configuration", "guidance": "State and nonce validated, PKCE used, redirect URIs allowlisted, issuer and audience checked."},
    {"id": "A07-07", "owasp": "A07", "title": "Password reset tokens", "guidance": "Tokens are single-use, short-lived, bound to the account, and unguessable."},
    {"id": "A08-01", "owasp": "A08", "title": "CI/CD pipeline integrity", "guidance": "Protected branches, least-privilege tokens, and reviewed or signed build artifacts."},
    {"id": "A08-02", "owasp": "A08", "title": "Deserialization of untrusted data", "guidance": "Untrusted data is signed/verified before deserialization or is not deserialized at all."},
    {"id": "A08-03", "owasp": "A08", "title": "Update and plugin integrity", "guidance": "Updates are sourced from verified origins with signature or checksum validation."},
    {"id": "A08-04", "owasp": "A08", "title": "Subresource integrity", "guidance": "Third-party scripts and styles are pinned with SRI or self-hosted."},
    {"id": "A08-05", "owasp": "A08", "title": "Webhook and callback verification", "guidance": "Inbound webhooks verify signatures and enforce replay protection."},
    {"id": "A09-01", "owasp": "A09", "title": "Authentication events logged", "guidance": "Logins, failures, lockouts, MFA changes, and privilege changes are logged."},
    {"id": "A09-02", "owasp": "A09", "title": "Audit trail for sensitive actions", "guidance": "Who, what, and when is recorded for sensitive operations in a tamper-resistant store."},
    {"id": "A09-03", "owasp": "A09", "title": "Alerting on suspicious activity", "guidance": "Thresholds, alert routing, and an on-call escalation path are defined and tested."},
    {"id": "A09-04", "owasp": "A09", "title": "Log injection and sensitive data", "guidance": "Structured logging, encoded output, and no secrets, tokens, or PII in logs."},
    {"id": "A09-05", "owasp": "A09", "title": "Retention and protection", "guidance": "Logs are retained, access-restricted, and protected from tampering."},
    {"id": "A09-06", "owasp": "A09", "title": "Incident response playbook", "guidance": "A documented incident response playbook exists and has been exercised."},
    {"id": "A10-01", "owasp": "A10", "title": "User-supplied URL restrictions", "guidance": "Server-side fetches use an allowlist, validate scheme and host, and reject internal targets."},
    {"id": "A10-02", "owasp": "A10", "title": "Cloud metadata protection", "guidance": "Metadata endpoints are blocked, IMDSv2 is enforced, and egress is restricted."},
    {"id": "A10-03", "owasp": "A10", "title": "DNS rebinding and redirects", "guidance": "Destination addresses are re-validated at connect time and redirects are constrained."},
    {"id": "A10-04", "owasp": "A10", "title": "Network segmentation", "guidance": "Server-side fetching runs with an egress allowlist and cannot reach management networks."},
    {"id": "A10-05", "owasp": "A10", "title": "Response handling", "guidance": "Fetched content is not blindly returned to callers or parsed by unsafe interpreters."},
]

CWE_ENTRIES = [
    {"id": "CWE-20", "name": "Improper Input Validation"},
    {"id": "CWE-22", "name": "Path Traversal"},
    {"id": "CWE-78", "name": "OS Command Injection"},
    {"id": "CWE-79", "name": "Cross-site Scripting (XSS)"},
    {"id": "CWE-89", "name": "SQL Injection"},
    {"id": "CWE-90", "name": "LDAP Injection"},
    {"id": "CWE-94", "name": "Code Injection"},
    {"id": "CWE-98", "name": "PHP Remote File Inclusion"},
    {"id": "CWE-200", "name": "Exposure of Sensitive Information"},
    {"id": "CWE-201", "name": "Insertion of Sensitive Information Into Sent Data"},
    {"id": "CWE-269", "name": "Improper Privilege Management"},
    {"id": "CWE-284", "name": "Improper Access Control"},
    {"id": "CWE-285", "name": "Improper Authorization"},
    {"id": "CWE-287", "name": "Improper Authentication"},
    {"id": "CWE-288", "name": "Authentication Bypass Using an Alternate Path"},
    {"id": "CWE-290", "name": "Authentication Bypass by Spoofing"},
    {"id": "CWE-295", "name": "Improper Certificate Validation"},
    {"id": "CWE-306", "name": "Missing Authentication for Critical Function"},
    {"id": "CWE-319", "name": "Cleartext Transmission of Sensitive Information"},
    {"id": "CWE-326", "name": "Inadequate Encryption Strength"},
    {"id": "CWE-327", "name": "Use of a Broken or Risky Cryptographic Algorithm"},
    {"id": "CWE-328", "name": "Use of Weak Hash"},
    {"id": "CWE-346", "name": "Origin Validation Error"},
    {"id": "CWE-352", "name": "Cross-Site Request Forgery (CSRF)"},
    {"id": "CWE-362", "name": "Race Condition"},
    {"id": "CWE-384", "name": "Session Fixation"},
    {"id": "CWE-400", "name": "Uncontrolled Resource Consumption"},
    {"id": "CWE-401", "name": "Missing Release of Memory after Effective Lifetime"},
    {"id": "CWE-434", "name": "Unrestricted Upload of File with Dangerous Type"},
    {"id": "CWE-444", "name": "Inconsistent Interpretation of HTTP Requests (HTTP Request Smuggling)"},
    {"id": "CWE-502", "name": "Deserialization of Untrusted Data"},
    {"id": "CWE-601", "name": "URL Redirection to Untrusted Site (Open Redirect)"},
    {"id": "CWE-611", "name": "Improper Restriction of XML External Entity Reference"},
    {"id": "CWE-613", "name": "Insufficient Session Expiration"},
    {"id": "CWE-614", "name": "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute"},
    {"id": "CWE-639", "name": "Authorization Bypass Through User-Controlled Key (IDOR)"},
    {"id": "CWE-640", "name": "Weak Password Recovery Mechanism"},
    {"id": "CWE-798", "name": "Use of Hard-coded Credentials"},
    {"id": "CWE-840", "name": "Business Logic Errors"},
    {"id": "CWE-862", "name": "Missing Authorization"},
    {"id": "CWE-863", "name": "Incorrect Authorization"},
    {"id": "CWE-918", "name": "Server-Side Request Forgery (SSRF)"},
    {"id": "CWE-1021", "name": "Improper Restriction of Rendered UI Layers (Clickjacking)"},
    {"id": "CWE-1321", "name": "Prototype Pollution"},
    {"id": "CWE-1336", "name": "Server-Side Template Injection (SSTI)"},
]

STRIDE_CATEGORIES = [
    {"id": "Spoofing", "code": "S", "property": "Authenticity", "question": "Can an attacker impersonate a user, service, or component?"},
    {"id": "Tampering", "code": "T", "property": "Integrity", "question": "Can data or code be modified in transit, at rest, or in memory?"},
    {"id": "Repudiation", "code": "R", "property": "Non-repudiation", "question": "Can an actor deny performing an action because logging is absent or forgeable?"},
    {"id": "Information Disclosure", "code": "I", "property": "Confidentiality", "question": "Can data be exposed to parties who should not see it?"},
    {"id": "Denial of Service", "code": "D", "property": "Availability", "question": "Can resources or service availability be exhausted or blocked?"},
    {"id": "Elevation of Privilege", "code": "E", "property": "Authorization", "question": "Can an actor gain capabilities beyond those granted to them?"},
]


def is_active_finding_status(status):
    return status in ACTIVE_FINDING_STATUSES


def cwe_name(identifier):
    for entry in CWE_ENTRIES:
        if entry["id"].lower() == identifier.lower():
            return entry["name"]
    return ""


def is_stride_category(value):
    return any(entry["id"] == value for entry in STRIDE_CATEGORIES)


def owasp_category_name(identifier):
    for entry in OWASP_CATEGORIES:
        if entry["id"] == identifier:
            return entry["name"]
    return identifier


def risk_score(likelihood, impact):
    l = min(5, max(1, round(likelihood)))
    i = min(5, max(1, round(impact)))
    return l * i


def risk_level(score):
    if score >= 20:
        return "critical"
    if score >= 12:
        return "high"
    if score >= 6:
        return "medium"
    return "low"
