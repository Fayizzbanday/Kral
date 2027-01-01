import re
import time
from urllib.parse import urlsplit, urlunsplit

from ..errors import KralError
from ..scope import validate_scoped_url
from ..util import now_iso
from .dns import lookup_dns
from .headers import analyze_headers, detect_tech
from .http import scoped_request
from .robots import analyze_cors_response, parse_robots, parse_security_txt, security_txt_expired
from .tls import check_tls


def _message(error):
    return str(error) or error.__class__.__name__


def _host_display(hostname):
    return f"[{hostname}]" if hostname and ":" in hostname else (hostname or "")


def _origin(url):
    parts = urlsplit(url)
    netloc = _host_display(parts.hostname)
    if parts.port is not None:
        netloc += f":{parts.port}"
    return f"{parts.scheme}://{netloc}"


def tls_signals(tls):
    signals = []
    if tls.get("error"):
        signals.append({
            "id": "tls-failed",
            "title": "TLS handshake failed",
            "severity": "high",
            "owasp": "A02",
            "evidence": f"{tls['host']}:{tls['port']} — {tls['error']}",
            "recommendation": "Verify the certificate chain, protocol support, and SNI configuration for this host.",
            "check": "tls",
            "cwe": "CWE-295",
        })
        return signals

    days = tls.get("daysRemaining")
    if days is not None and days < 0:
        signals.append({
            "id": "tls-expired",
            "title": "TLS certificate has expired",
            "severity": "high",
            "owasp": "A02",
            "evidence": f"Certificate for {tls['host']} expired on {tls.get('validTo') or 'an unknown date'}.",
            "recommendation": "Renew and deploy a valid certificate, and monitor expiry ahead of time.",
            "check": "tls",
            "cwe": "CWE-295",
        })
    elif days is not None and days <= 30:
        signals.append({
            "id": "tls-expiring",
            "title": "TLS certificate expires soon",
            "severity": "medium",
            "owasp": "A02",
            "evidence": f"Certificate for {tls['host']} expires on {tls.get('validTo') or 'an unknown date'} ({days} days remaining).",
            "recommendation": "Renew the certificate and automate renewal and expiry monitoring.",
            "check": "tls",
        })

    protocol = tls.get("protocol")
    if protocol and protocol not in ("TLSv1.2", "TLSv1.3"):
        legacy = protocol in ("TLSv1", "TLSv1.1")
        signals.append({
            "id": "tls-obsolete-protocol",
            "title": f"Obsolete {protocol} negotiated",
            "severity": "high" if legacy else "medium",
            "owasp": "A02",
            "evidence": f"{tls['host']}:{tls['port']} negotiated {protocol} with {tls.get('cipher') or 'an unknown cipher'}.",
            "recommendation": "Disable TLS 1.0 and TLS 1.1; require TLS 1.2 or TLS 1.3 with modern cipher suites.",
            "check": "tls",
            "cwe": "CWE-327",
        })

    if tls.get("authorized") is False:
        detail = tls.get("authorizationError") or "Certificate verification failed"
        lowered = detail.lower()
        if "hostname" in lowered or "not valid for" in lowered or "ip address mismatch" in lowered or "altnames" in lowered:
            signals.append({
                "id": "tls-hostname-mismatch",
                "title": "TLS certificate hostname mismatch",
                "severity": "high",
                "owasp": "A02",
                "evidence": f"{tls['host']} does not match the certificate names ({detail}).",
                "recommendation": "Deploy a certificate whose subject or SAN entries cover the served hostnames.",
                "check": "tls",
                "cwe": "CWE-295",
            })
        elif "self-signed" in lowered or "self signed" in lowered:
            signals.append({
                "id": "tls-self-signed",
                "title": "TLS certificate is self-signed",
                "severity": "medium",
                "owasp": "A02",
                "evidence": f"The certificate presented by {tls['host']} is self-signed ({detail}).",
                "recommendation": "Use a certificate issued by a publicly trusted or internally managed CA.",
                "check": "tls",
                "cwe": "CWE-295",
            })
        else:
            signals.append({
                "id": "tls-untrusted",
                "title": "TLS certificate is not trusted",
                "severity": "medium",
                "owasp": "A02",
                "evidence": f"Certificate verification failed for {tls['host']}: {detail}",
                "recommendation": "Serve the complete certificate chain from a trusted CA and confirm intermediate certificates are configured.",
                "check": "tls",
                "cwe": "CWE-295",
            })

    cipher = tls.get("cipher")
    if cipher and re.search(r"RC4|3DES|(^|[^A-Z])DES|NULL|EXPORT|MD5", cipher, re.I):
        signals.append({
            "id": "tls-weak-cipher",
            "title": "Weak TLS cipher suite negotiated",
            "severity": "medium",
            "owasp": "A02",
            "evidence": f"Negotiated cipher: {cipher}",
            "recommendation": "Restrict the TLS configuration to modern AEAD cipher suites.",
            "check": "tls",
            "cwe": "CWE-327",
        })

    return signals


def dns_signals(dns):
    signals = []
    try:
        import ipaddress
        ipaddress.ip_address(dns["host"])
        return signals
    except (ValueError, KeyError):
        pass
    if not (dns.get("a") or dns.get("aaaa") or dns.get("mx") or dns.get("ns") or dns.get("txt")):
        return signals
    if not dns.get("spf"):
        signals.append({
            "id": "spf-missing",
            "title": "SPF record missing",
            "severity": "low",
            "owasp": "A05",
            "evidence": f"No v=spf1 TXT record was found for {dns['host']}.",
            "recommendation": "Publish an SPF record that lists authorized sending hosts and ends with an explicit all policy.",
            "check": "dns",
        })
    if not dns.get("dmarcPresent"):
        signals.append({
            "id": "dmarc-missing",
            "title": "DMARC policy missing",
            "severity": "medium",
            "owasp": "A05",
            "evidence": f"No DMARC record (v=DMARC1) was found at _dmarc.{dns['host']}.",
            "recommendation": "Publish a DMARC record with v=DMARC1 and a p=quarantine or p=reject policy after a monitoring period.",
            "check": "dns",
        })
    return signals


def cors_signals(cors):
    signals = []
    if cors.get("wildcard"):
        signals.append({
            "id": "cors-wildcard",
            "title": "CORS allows any origin with credentials" if cors.get("allowCredentials") else "CORS allows any origin",
            "severity": "medium" if cors.get("allowCredentials") else "low",
            "owasp": "A05",
            "evidence": "Access-Control-Allow-Origin: *"
                + (" with Access-Control-Allow-Credentials: true" if cors.get("allowCredentials") else ""),
            "recommendation": "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
            "check": "cors",
            "cwe": "CWE-346",
        })
    elif cors.get("reflected"):
        if cors.get("allowCredentials"):
            signals.append({
                "id": "cors-reflect-credentials",
                "title": "CORS reflects arbitrary origins with credentials",
                "severity": "high",
                "owasp": "A05",
                "evidence": "The response reflected the probe origin in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true.",
                "recommendation": "Use an explicit origin allowlist and never reflect arbitrary Origin values, especially with credentials.",
                "check": "cors",
                "cwe": "CWE-346",
            })
        else:
            signals.append({
                "id": "cors-reflect",
                "title": "CORS reflects arbitrary origins",
                "severity": "low",
                "owasp": "A05",
                "evidence": "The response reflected the probe origin in Access-Control-Allow-Origin.",
                "recommendation": "Use an explicit origin allowlist rather than reflecting request Origin values.",
                "check": "cors",
                "cwe": "CWE-346",
            })
    return signals


def run_recon(target, engagement):
    started = time.monotonic()
    scope = engagement["scope"]
    target_url = validate_scoped_url(target, scope)
    parts = urlsplit(target_url)
    host = parts.hostname or ""
    initial_https = parts.scheme == "https"
    signals = []

    def add_signal(signal):
        if not any(existing["id"] == signal["id"] for existing in signals):
            signals.append(signal)

    requests_made = 0
    result = {
        "target": target_url,
        "finalUrl": target_url,
        "scannedAt": now_iso(),
        "durationMs": 0,
        "statusCode": None,
        "https": initial_https,
        "redirects": [],
        "headers": {},
        "securityHeaders": [],
        "cookies": [],
        "tls": None,
        "dns": None,
        "robots": None,
        "securityTxt": None,
        "cors": None,
        "plainHttp": None,
        "tech": [],
        "signals": [],
        "requestsMade": 0,
    }

    try:
        dns = lookup_dns(host)
        result["dns"] = dns
        for signal in dns_signals(dns):
            add_signal(signal)
    except Exception:
        result["dns"] = None

    root_ok = False
    try:
        root = scoped_request(target_url, scope, max_redirects=5)
        requests_made += 1 + len(root["redirects"])
        root_ok = True
        result["statusCode"] = root["status"]
        result["finalUrl"] = root["url"]
        result["redirects"] = root["redirects"]
        result["headers"] = root["headers"]
        result["https"] = root["url"].startswith("https://")
        analysis = analyze_headers(root["headers"], result["https"], root["setCookies"])
        result["securityHeaders"] = analysis["securityHeaders"]
        result["cookies"] = analysis["cookies"]
        for signal in analysis["signals"]:
            add_signal(signal)
        result["tech"] = detect_tech(root["headers"], root["body"])
        if root.get("blockedRedirect"):
            add_signal({
                "id": "redirect-out-of-scope",
                "title": "Redirect leaves authorized scope",
                "severity": "info",
                "owasp": "A05",
                "evidence": f"Response {root['status']} redirects to {root['blockedRedirect']}, which is outside the authorized scope and was not followed.",
                "recommendation": "Review the redirect target; only in-scope hosts were requested during this assessment.",
                "check": "http",
            })
    except Exception as error:
        result["error"] = _message(error)

    if initial_https:
        plain_parts = urlsplit(target_url)
        host_display = _host_display(plain_parts.hostname)
        plain_url = urlunsplit(("http", host_display, plain_parts.path or "/", plain_parts.query, ""))
        try:
            validate_scoped_url(plain_url, scope)
            plain_check = {"url": plain_url, "status": None, "finalUrl": None, "redirectsToHttps": False}
            try:
                response = scoped_request(plain_url, scope, max_redirects=3)
                requests_made += 1 + len(response["redirects"])
                plain_check["status"] = response["status"]
                plain_check["finalUrl"] = response["url"]
                redirected = response["url"].startswith("https://") or (
                    response.get("blockedRedirect") or ""
                ).startswith("https://")
                plain_check["redirectsToHttps"] = redirected
                if not redirected:
                    add_signal({
                        "id": "http-no-redirect",
                        "title": "Plain HTTP not redirected to HTTPS",
                        "severity": "medium",
                        "owasp": "A02",
                        "evidence": f"http://{host_display}/ responded with HTTP {response['status']} and did not redirect to HTTPS.",
                        "recommendation": "Redirect all HTTP traffic to HTTPS with a 301 response and enable HSTS.",
                        "check": "transport",
                    })
            except Exception as error:
                plain_check["error"] = _message(error)
            result["plainHttp"] = plain_check
        except KralError:
            pass

        if root_ok and result["finalUrl"].startswith("http://"):
            add_signal({
                "id": "https-downgrade",
                "title": "HTTPS request redirected to plain HTTP",
                "severity": "high",
                "owasp": "A02",
                "evidence": f"{_origin(target_url)} redirected to {result['finalUrl']}, which is not encrypted.",
                "recommendation": "Redirect to HTTPS equivalents only and remove any HTTP fallback redirects.",
                "check": "transport",
            })
    elif root_ok and result["finalUrl"].startswith("http://"):
        add_signal({
            "id": "plain-http",
            "title": "Target served over plain HTTP",
            "severity": "high",
            "owasp": "A02",
            "evidence": f"{_origin(target_url)} responded over http:// without redirecting to HTTPS.",
            "recommendation": "Serve the application over HTTPS and redirect all HTTP traffic.",
            "check": "transport",
        })

    tls_parts = None
    if initial_https:
        tls_parts = parts
    elif root_ok and result["finalUrl"].startswith("https://"):
        tls_parts = urlsplit(result["finalUrl"])
    if tls_parts is not None:
        tls_port = tls_parts.port if tls_parts.port is not None else 443
        tls = check_tls(tls_parts.hostname or host, tls_port)
        result["tls"] = tls
        for signal in tls_signals(tls):
            add_signal(signal)

    if root_ok:
        final_origin = _origin(result["finalUrl"])

        robots_url = f"{final_origin}/robots.txt"
        try:
            response = scoped_request(robots_url, scope, max_redirects=2)
            requests_made += 1 + len(response["redirects"])
            found = response["status"] == 200 and response["body"].strip() != ""
            if found:
                parsed = parse_robots(response["body"])
                result["robots"] = {
                    "url": robots_url,
                    "found": True,
                    "status": response["status"],
                    "disallow": parsed["disallow"],
                    "allow": parsed["allow"],
                    "sitemaps": parsed["sitemaps"],
                    "interesting": parsed["interesting"],
                }
                if parsed["interesting"]:
                    add_signal({
                        "id": "robots-interesting",
                        "title": "robots.txt reveals restricted paths",
                        "severity": "info",
                        "owasp": "A01",
                        "evidence": "robots.txt disallows paths of interest: " + ", ".join(parsed["interesting"][:8]),
                        "recommendation": "Do not rely on robots.txt for access control or secrecy; remove sensitive paths and enforce server-side authorization.",
                        "check": "robots",
                    })
            else:
                result["robots"] = {
                    "url": robots_url,
                    "found": False,
                    "status": response["status"],
                    "disallow": [],
                    "allow": [],
                    "sitemaps": [],
                    "interesting": [],
                }
        except Exception as error:
            result["robots"] = {
                "url": robots_url,
                "found": False,
                "status": None,
                "disallow": [],
                "allow": [],
                "sitemaps": [],
                "interesting": [],
                "error": _message(error),
            }

        security_txt_url = f"{final_origin}/.well-known/security.txt"
        try:
            response = scoped_request(security_txt_url, scope, max_redirects=2)
            requests_made += 1 + len(response["redirects"])
            found = response["status"] == 200 and response["body"].strip() != ""
            if found:
                fields = parse_security_txt(response["body"])
                expired = security_txt_expired(fields)
                result["securityTxt"] = {
                    "url": security_txt_url,
                    "found": True,
                    "status": response["status"],
                    "fields": fields,
                    "expired": expired,
                }
                if expired:
                    add_signal({
                        "id": "security-txt-expired",
                        "title": "security.txt Expires date has passed",
                        "severity": "low",
                        "owasp": "A05",
                        "evidence": f"{security_txt_url} declares Expires: {fields.get('expires', ['unknown'])[0]}.",
                        "recommendation": "Refresh the security.txt file and update the Expires field (recommended within one year).",
                        "check": "security-txt",
                    })
            else:
                result["securityTxt"] = {
                    "url": security_txt_url,
                    "found": False,
                    "status": response["status"],
                    "fields": {},
                    "expired": False,
                }
                add_signal({
                    "id": "security-txt-missing",
                    "title": "security.txt not published",
                    "severity": "info",
                    "owasp": "A05",
                    "evidence": f"No security.txt was found at {security_txt_url} (HTTP {response['status']}).",
                    "recommendation": "Publish /.well-known/security.txt with Contact and Expires to provide a vulnerability disclosure channel.",
                    "check": "security-txt",
                })
        except Exception as error:
            result["securityTxt"] = {
                "url": security_txt_url,
                "found": False,
                "status": None,
                "fields": {},
                "expired": False,
                "error": _message(error),
            }

        probe_origin = "https://audit-probe.invalid"
        try:
            response = scoped_request(result["finalUrl"], scope, origin=probe_origin, max_redirects=2)
            requests_made += 1 + len(response["redirects"])
            cors = analyze_cors_response(response["status"], response["headers"], probe_origin)
            result["cors"] = cors
            for signal in cors_signals(cors):
                add_signal(signal)
        except Exception as error:
            result["cors"] = {
                "status": None,
                "allowOrigin": None,
                "allowCredentials": False,
                "reflected": False,
                "wildcard": False,
                "error": _message(error),
            }

    result["signals"] = signals
    result["requestsMade"] = requests_made
    result["durationMs"] = int((time.monotonic() - started) * 1000)
    return result
