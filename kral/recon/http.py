import http.client
import ssl
from urllib.parse import urljoin, urlsplit

from ..errors import KralError, ScopeViolationError
from ..scope import resolve_and_check_host, validate_scoped_url


def _origin(parts):
    host = f"[{parts.hostname}]" if parts.hostname and ":" in parts.hostname else (parts.hostname or "")
    if parts.port is not None:
        return f"{parts.scheme}://{host}:{parts.port}"
    return f"{parts.scheme}://{host}"


def _request_once(url, scope, origin, timeout, max_bytes):
    validated = validate_scoped_url(url, scope)
    parts = urlsplit(validated)
    ok, addresses, error = resolve_and_check_host(parts.hostname or "", bool(scope.get("allowPrivateAddresses")))
    if not ok:
        raise ScopeViolationError(error or "Resolved address is blocked")

    scheme = parts.scheme
    port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    headers = {
        "User-Agent": "Kral/2.0 (authorized security assessment)",
        "Accept": "*/*",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    if origin:
        headers["Origin"] = origin

    connection = None
    try:
        if scheme == "https":
            context = ssl.create_default_context()
            connection = http.client.HTTPSConnection(parts.hostname, port, timeout=timeout, context=context)
        else:
            connection = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        status = response.status
        raw_headers = response.getheaders()
        body_bytes = response.read(max_bytes)
    except ssl.SSLCertVerificationError as exc:
        raise KralError(f"Request failed for {_origin(parts)}: {exc}")
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        reason = getattr(exc, "reason", None)
        raise KralError(f"Request failed for {_origin(parts)}: {reason or exc}")
    finally:
        if connection is not None:
            connection.close()

    headers_lower = {}
    set_cookies = []
    for key, value in raw_headers:
        lower = key.lower()
        if lower == "set-cookie":
            set_cookies.append(value)
        if lower in headers_lower:
            headers_lower[lower] += ", " + value
        else:
            headers_lower[lower] = value

    body = body_bytes[:max_bytes].decode("utf-8", errors="replace")
    return validated, status, headers_lower, set_cookies, body


def scoped_request(raw_url, scope, origin=None, max_redirects=5, timeout=10.0, max_bytes=200000):
    current = raw_url
    redirects = []
    for hop in range(max_redirects + 1):
        validated, status, headers, set_cookies, body = _request_once(current, scope, origin, timeout, max_bytes)
        location = headers.get("location")
        if 300 <= status < 400 and location:
            next_url = urljoin(validated, location)
            redirects.append({"from": validated, "to": next_url, "status": status})
            try:
                validate_scoped_url(next_url, scope)
            except KralError:
                return {
                    "url": validated,
                    "status": status,
                    "headers": headers,
                    "setCookies": set_cookies,
                    "body": "",
                    "redirects": redirects,
                    "blockedRedirect": next_url,
                }
            if hop == max_redirects:
                return {
                    "url": validated,
                    "status": status,
                    "headers": headers,
                    "setCookies": set_cookies,
                    "body": "",
                    "redirects": redirects,
                }
            current = next_url
            continue
        return {
            "url": validated,
            "status": status,
            "headers": headers,
            "setCookies": set_cookies,
            "body": body,
            "redirects": redirects,
        }
    raise KralError("Too many redirects")
