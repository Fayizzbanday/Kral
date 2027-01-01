import re

SENSITIVE_COOKIE = re.compile(r"sess|sid|auth|token|jwt|login|remember", re.I)
MIN_HSTS_MAX_AGE = 15552000


def parse_set_cookies(lines):
    cookies = []
    for line in lines:
        parts = [part.strip() for part in line.split(";") if part.strip()]
        if not parts:
            continue
        first = parts[0]
        name = first.split("=", 1)[0].strip()
        if not name:
            continue
        attributes = {}
        for part in parts[1:]:
            if "=" in part:
                key, value = part.split("=", 1)
                attributes[key.strip().lower()] = value.strip()
            else:
                attributes[part.strip().lower()] = ""
        secure = "secure" in attributes
        http_only = "httponly" in attributes
        same_site = attributes.get("samesite")
        issues = []
        if not secure:
            issues.append("Missing Secure attribute")
        if not http_only:
            issues.append("Missing HttpOnly attribute")
        if not same_site:
            issues.append("Missing SameSite attribute")
        elif same_site.lower() == "none" and not secure:
            issues.append("SameSite=None without Secure")
        cookies.append({
            "name": name,
            "secure": secure,
            "httpOnly": http_only,
            "sameSite": same_site,
            "issues": issues,
        })
    return cookies


def analyze_headers(headers, is_https, set_cookies):
    security_headers = []
    cookies = parse_set_cookies(set_cookies)
    signals = []

    def add_signal(signal):
        if not any(existing["id"] == signal["id"] for existing in signals):
            signals.append(signal)

    csp = headers.get("content-security-policy", "")
    hsts = headers.get("strict-transport-security", "")

    if is_https:
        if not hsts:
            security_headers.append({
                "name": "Strict-Transport-Security",
                "present": False,
                "value": "",
                "status": "missing",
                "note": "Header not set",
                "severity": "low",
                "owasp": "A02",
            })
            add_signal({
                "id": "hsts-missing",
                "title": "HSTS not enabled",
                "severity": "low",
                "owasp": "A02",
                "evidence": "Strict-Transport-Security header is absent on an HTTPS response.",
                "recommendation": "Send Strict-Transport-Security with max-age of at least 15552000; add includeSubDomains where appropriate.",
                "check": "headers",
                "cwe": "CWE-319",
            })
        else:
            match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            max_age = int(match.group(1)) if match else None
            if max_age is None or max_age < MIN_HSTS_MAX_AGE:
                security_headers.append({
                    "name": "Strict-Transport-Security",
                    "present": True,
                    "value": hsts,
                    "status": "weak",
                    "note": "max-age missing or unparseable" if max_age is None else "max-age below 180 days",
                    "severity": "low",
                    "owasp": "A02",
                })
                add_signal({
                    "id": "hsts-max-age",
                    "title": "HSTS max-age too short",
                    "severity": "low",
                    "owasp": "A02",
                    "evidence": "Strict-Transport-Security sets "
                        + ("no parseable max-age." if max_age is None else f"max-age={max_age}."),
                    "recommendation": "Set max-age to at least 15552000 seconds (180 days); use 31536000 for preload eligibility.",
                    "check": "headers",
                })
            else:
                security_headers.append({
                    "name": "Strict-Transport-Security",
                    "present": True,
                    "value": hsts,
                    "status": "ok",
                    "note": "Configured",
                    "severity": "info",
                    "owasp": "A02",
                })
    else:
        security_headers.append({
            "name": "Strict-Transport-Security",
            "present": bool(hsts),
            "value": hsts,
            "status": "ok" if hsts else "missing",
            "note": "Only enforced over HTTPS",
            "severity": "info",
            "owasp": "A02",
        })

    if not csp:
        security_headers.append({
            "name": "Content-Security-Policy",
            "present": False,
            "value": "",
            "status": "missing",
            "note": "Header not set",
            "severity": "medium",
            "owasp": "A05",
        })
        add_signal({
            "id": "csp-missing",
            "title": "Content-Security-Policy missing",
            "severity": "medium",
            "owasp": "A05",
            "evidence": "Content-Security-Policy header is absent.",
            "recommendation": "Deploy a restrictive CSP (default-src self; object-src none; base-uri self) and tighten directives for scripts and frames.",
            "check": "headers",
        })
    else:
        weak_tokens = []
        if re.search(r"'unsafe-inline'", csp, re.I):
            weak_tokens.append("'unsafe-inline'")
        if re.search(r"'unsafe-eval'", csp, re.I):
            weak_tokens.append("'unsafe-eval'")
        if weak_tokens:
            security_headers.append({
                "name": "Content-Security-Policy",
                "present": True,
                "value": csp,
                "status": "weak",
                "note": "Contains " + ", ".join(weak_tokens),
                "severity": "low",
                "owasp": "A05",
            })
            add_signal({
                "id": "csp-weak",
                "title": "CSP allows unsafe script execution",
                "severity": "low",
                "owasp": "A05",
                "evidence": "Content-Security-Policy contains " + ", ".join(weak_tokens) + ".",
                "recommendation": "Replace unsafe-inline and unsafe-eval with nonces, hashes, or safer script loading patterns.",
                "check": "headers",
            })
        else:
            security_headers.append({
                "name": "Content-Security-Policy",
                "present": True,
                "value": csp,
                "status": "ok",
                "note": "Configured",
                "severity": "info",
                "owasp": "A05",
            })

    x_frame_options = headers.get("x-frame-options", "")
    has_frame_ancestors = re.search(r"frame-ancestors", csp, re.I) is not None
    if not x_frame_options and not has_frame_ancestors:
        security_headers.append({
            "name": "X-Frame-Options",
            "present": False,
            "value": "",
            "status": "missing",
            "note": "No X-Frame-Options or CSP frame-ancestors",
            "severity": "medium",
            "owasp": "A05",
        })
        add_signal({
            "id": "clickjacking-missing",
            "title": "Clickjacking protections missing",
            "severity": "medium",
            "owasp": "A05",
            "evidence": "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            "recommendation": "Send X-Frame-Options: DENY (or SAMEORIGIN) and add frame-ancestors to the CSP.",
            "check": "headers",
            "cwe": "CWE-1021",
        })
    else:
        security_headers.append({
            "name": "X-Frame-Options",
            "present": bool(x_frame_options),
            "value": x_frame_options or "frame-ancestors (via CSP)",
            "status": "ok",
            "note": "Covered by CSP frame-ancestors" if has_frame_ancestors else "Configured",
            "severity": "info",
            "owasp": "A05",
        })

    x_content_type = headers.get("x-content-type-options", "").lower()
    if x_content_type != "nosniff":
        security_headers.append({
            "name": "X-Content-Type-Options",
            "present": bool(x_content_type),
            "value": x_content_type,
            "status": "weak" if x_content_type else "missing",
            "note": "Not set to nosniff" if x_content_type else "Header not set",
            "severity": "low",
            "owasp": "A05",
        })
        add_signal({
            "id": "xcto-missing",
            "title": "X-Content-Type-Options not set to nosniff",
            "severity": "low",
            "owasp": "A05",
            "evidence": f'X-Content-Type-Options is "{x_content_type}".' if x_content_type else "X-Content-Type-Options header is absent.",
            "recommendation": "Send X-Content-Type-Options: nosniff on all responses.",
            "check": "headers",
        })
    else:
        security_headers.append({
            "name": "X-Content-Type-Options",
            "present": True,
            "value": "nosniff",
            "status": "ok",
            "note": "Configured",
            "severity": "info",
            "owasp": "A05",
        })

    referrer_policy = headers.get("referrer-policy", "")
    if not referrer_policy:
        security_headers.append({
            "name": "Referrer-Policy",
            "present": False,
            "value": "",
            "status": "missing",
            "note": "Header not set",
            "severity": "low",
            "owasp": "A05",
        })
        add_signal({
            "id": "referrer-policy-missing",
            "title": "Referrer-Policy missing",
            "severity": "low",
            "owasp": "A05",
            "evidence": "Referrer-Policy header is absent.",
            "recommendation": "Send Referrer-Policy: strict-origin-when-cross-origin or no-referrer to limit URL leakage.",
            "check": "headers",
        })
    else:
        security_headers.append({
            "name": "Referrer-Policy",
            "present": True,
            "value": referrer_policy,
            "status": "ok",
            "note": "Configured",
            "severity": "info",
            "owasp": "A05",
        })

    permissions_policy = headers.get("permissions-policy", "")
    security_headers.append({
        "name": "Permissions-Policy",
        "present": bool(permissions_policy),
        "value": permissions_policy,
        "status": "ok" if permissions_policy else "missing",
        "note": "Configured" if permissions_policy else "Header not set",
        "severity": "info",
        "owasp": "A05",
    })
    if not permissions_policy:
        add_signal({
            "id": "permissions-policy-missing",
            "title": "Permissions-Policy not set",
            "severity": "info",
            "owasp": "A05",
            "evidence": "Permissions-Policy header is absent.",
            "recommendation": "Restrict powerful browser features (camera, microphone, geolocation) with a Permissions-Policy header.",
            "check": "headers",
        })

    opener_policy = headers.get("cross-origin-opener-policy", "")
    security_headers.append({
        "name": "Cross-Origin-Opener-Policy",
        "present": bool(opener_policy),
        "value": opener_policy,
        "status": "ok" if opener_policy else "missing",
        "note": "Configured" if opener_policy else "Header not set",
        "severity": "info",
        "owasp": "A05",
    })
    if not opener_policy:
        add_signal({
            "id": "coop-missing",
            "title": "Cross-Origin-Opener-Policy not set",
            "severity": "info",
            "owasp": "A05",
            "evidence": "Cross-Origin-Opener-Policy header is absent.",
            "recommendation": "Send Cross-Origin-Opener-Policy: same-origin to isolate the browsing context.",
            "check": "headers",
        })

    resource_policy = headers.get("cross-origin-resource-policy", "")
    security_headers.append({
        "name": "Cross-Origin-Resource-Policy",
        "present": bool(resource_policy),
        "value": resource_policy,
        "status": "ok" if resource_policy else "missing",
        "note": "Configured" if resource_policy else "Header not set",
        "severity": "info",
        "owasp": "A05",
    })

    server = headers.get("server", "")
    if server and re.search(r"\d", server):
        add_signal({
            "id": "server-version-disclosure",
            "title": "Server banner discloses version",
            "severity": "info",
            "owasp": "A05",
            "evidence": f"Server: {server}",
            "recommendation": "Suppress version details in the Server header or strip them at the reverse proxy.",
            "check": "headers",
        })
    powered_by = headers.get("x-powered-by", "")
    if powered_by:
        add_signal({
            "id": "powered-by-disclosure",
            "title": "Technology disclosed via X-Powered-By",
            "severity": "info",
            "owasp": "A05",
            "evidence": f"X-Powered-By: {powered_by}",
            "recommendation": "Remove X-Powered-By or strip it at the reverse proxy to reduce fingerprinting.",
            "check": "headers",
        })
    generator = headers.get("x-generator", "")
    if generator:
        add_signal({
            "id": "generator-disclosure",
            "title": "Technology disclosed via X-Generator",
            "severity": "info",
            "owasp": "A05",
            "evidence": f"X-Generator: {generator}",
            "recommendation": "Remove X-Generator to reduce technology fingerprinting.",
            "check": "headers",
        })

    for cookie in cookies:
        sensitive = SENSITIVE_COOKIE.search(cookie["name"]) is not None
        name = cookie["name"]
        if not cookie["secure"] and is_https:
            add_signal({
                "id": f"cookie-insecure:{name}",
                "title": f'Cookie "{name}" lacks Secure',
                "severity": "medium" if sensitive else "low",
                "owasp": "A02",
                "evidence": f"Set-Cookie for {name} does not include the Secure attribute.",
                "recommendation": "Add Secure so the cookie is only transmitted over HTTPS.",
                "check": "cookies",
                "cwe": "CWE-614",
            })
        if sensitive and not cookie["httpOnly"]:
            add_signal({
                "id": f"cookie-httponly:{name}",
                "title": f'Cookie "{name}" lacks HttpOnly',
                "severity": "low",
                "owasp": "A07",
                "evidence": f"Session-like cookie {name} does not include the HttpOnly attribute.",
                "recommendation": "Add HttpOnly to prevent client-side script access to the cookie.",
                "check": "cookies",
            })
        if sensitive and not cookie["sameSite"]:
            add_signal({
                "id": f"cookie-samesite:{name}",
                "title": f'Cookie "{name}" lacks SameSite',
                "severity": "low",
                "owasp": "A01",
                "evidence": f"Session-like cookie {name} does not set a SameSite attribute.",
                "recommendation": "Set SameSite=Lax or Strict; use None with Secure only when cross-site delivery is required.",
                "check": "cookies",
            })
        if cookie["sameSite"] and cookie["sameSite"].lower() == "none" and not cookie["secure"]:
            add_signal({
                "id": f"cookie-samesite-none:{name}",
                "title": f'Cookie "{name}" is SameSite=None without Secure',
                "severity": "medium",
                "owasp": "A02",
                "evidence": f"Cookie {name} sets SameSite=None without the Secure attribute.",
                "recommendation": "Add Secure whenever SameSite=None is used.",
                "check": "cookies",
            })

    return {"securityHeaders": security_headers, "cookies": cookies, "signals": signals}


def detect_tech(headers, body):
    tech = []

    def add(value):
        value = value.strip()
        if value and not any(entry.lower() == value.lower() for entry in tech):
            tech.append(value)

    if headers.get("server"):
        add(f"Server: {headers['server']}")
    if headers.get("x-powered-by"):
        add(f"X-Powered-By: {headers['x-powered-by']}")
    if headers.get("x-generator"):
        add(f"Generator: {headers['x-generator']}")
    if headers.get("via"):
        add(f"Via: {headers['via']}")

    meta_generator = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", body, re.I)
    if meta_generator:
        add(f"Generator: {meta_generator.group(1)}")
    meta_generator_reversed = re.search(r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+name=[\"']generator[\"']", body, re.I)
    if meta_generator_reversed:
        add(f"Generator: {meta_generator_reversed.group(1)}")

    markers = (
        (r"/wp-content/", "WordPress assets"),
        (r"/wp-json/", "WordPress REST API"),
        (r"/_next/", "Next.js assets"),
        (r"/_nuxt/", "Nuxt assets"),
        (r"/cdn\.shopify\.com/", "Shopify assets"),
        (r"/static/js/main\.[a-f0-9]+\.js", "Webpack build output"),
    )
    for pattern, label in markers:
        if re.search(pattern, body, re.I):
            add(label)

    return tech
