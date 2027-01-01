import ipaddress
import re
import socket
from urllib.parse import urlsplit

from .errors import KralError

HOSTNAME_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")

ALWAYS_BLOCKED_V4 = tuple(ipaddress.ip_network(value) for value in (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
))

PRIVATE_V4 = tuple(ipaddress.ip_network(value) for value in (
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.168.0.0/16",
))

ALWAYS_BLOCKED_V6 = tuple(ipaddress.ip_network(value) for value in (
    "::/128",
    "::1/128",
    "fe80::/10",
    "ff00::/8",
    "2001:db8::/32",
))

PRIVATE_V6 = ipaddress.ip_network("fc00::/7")
NAT64_V6 = ipaddress.ip_network("64:ff9b::/96")


def _ip_version(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return 0
    return 4 if isinstance(address, ipaddress.IPv4Address) else 6


def normalize_host(host):
    value = host.strip().lower()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    while value.endswith("."):
        value = value[:-1]
    return value


def parse_scope_entry(raw):
    entry = raw.strip().lower()
    if not entry or "/" in entry or "@" in entry or any(character.isspace() for character in entry):
        return None
    host_part = entry
    port = None
    if entry.startswith("["):
        match = re.match(r"^\[([^\]]+)\](?::(\d+))?$", entry)
        if not match:
            return None
        host_part = match.group(1)
        if match.group(2):
            port = int(match.group(2))
    elif entry.count(":") == 1:
        host_part, maybe_port = entry.split(":", 1)
        if maybe_port.isdigit():
            parsed = int(maybe_port)
            if parsed < 1 or parsed > 65535:
                return None
            port = parsed
        else:
            host_part = entry
    if port is not None and (port < 1 or port > 65535):
        return None

    wildcard = False
    if host_part.startswith("*."):
        wildcard = True
        host_part = host_part[2:]
    host_part = normalize_host(host_part)
    if not host_part:
        return None

    if wildcard:
        if _ip_version(host_part) or not HOSTNAME_PATTERN.match(host_part) or "." not in host_part:
            return None
    elif not _ip_version(host_part) and not HOSTNAME_PATTERN.match(host_part):
        return None

    return {"host": host_part, "port": port, "wildcard": wildcard}


def parse_scope(domains):
    entries = []
    for domain in domains:
        parsed = parse_scope_entry(domain)
        if parsed:
            entries.append(parsed)
    return entries


def host_matches_scope(host, port, entries):
    normalized = normalize_host(host)
    for entry in entries:
        if entry["port"] is not None and entry["port"] != port:
            continue
        if entry["wildcard"]:
            suffix = "." + entry["host"]
            if normalized.endswith(suffix) and len(normalized) > len(entry["host"]) + 1:
                return True
        elif normalized == entry["host"]:
            return True
    return False


def validate_scoped_url(raw, scope):
    text = raw.strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        raise KralError("Invalid URL")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise KralError("Only http and https URLs are supported")
    if parts.username is not None or parts.password is not None:
        raise KralError("URLs with embedded credentials are not allowed")
    try:
        explicit_port = parts.port
    except ValueError:
        raise KralError("Invalid port in URL")
    hostname = parts.hostname
    if not hostname:
        raise KralError("Invalid URL")
    hostname = normalize_host(hostname)
    if any(ord(character) > 127 for character in hostname):
        try:
            hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            raise KralError("Invalid URL")

    entries = parse_scope(scope.get("domains", []))
    if not entries:
        raise KralError("No authorized hosts are defined in scope")
    effective_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    if not host_matches_scope(hostname, effective_port, entries):
        shown_port = f":{explicit_port}" if explicit_port is not None else ""
        raise KralError(f"{hostname}{shown_port} is not in the authorized scope")

    host_display = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    netloc = host_display
    if explicit_port is not None and explicit_port != default_port:
        netloc += f":{explicit_port}"
    normalized = f"{scheme}://{netloc}{parts.path or '/'}"
    if parts.query:
        normalized += "?" + parts.query
    if parts.fragment:
        normalized += "#" + parts.fragment
    return normalized


def _blocked_v4(address, allow_private):
    if any(address in network for network in ALWAYS_BLOCKED_V4):
        return True
    if not allow_private and any(address in network for network in PRIVATE_V4):
        return True
    return False


def is_blocked_ip(ip, allow_private):
    text = ip.strip().strip("[]")
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return True
    if isinstance(address, ipaddress.IPv4Address):
        return _blocked_v4(address, allow_private)
    mapped = address.ipv4_mapped
    if mapped is not None:
        return _blocked_v4(mapped, allow_private)
    sixtofour = address.sixtofour
    if sixtofour is not None and _blocked_v4(sixtofour, allow_private):
        return True
    if any(address in network for network in ALWAYS_BLOCKED_V6):
        return True
    if address in PRIVATE_V6 and not allow_private:
        return True
    if address in NAT64_V6:
        embedded = ipaddress.IPv4Address(int(address) & 0xffffffff)
        if _blocked_v4(embedded, allow_private):
            return True
    return False


def resolve_and_check_host(hostname, allow_private):
    host = normalize_host(hostname)
    if not host:
        return False, [], "Empty hostname"
    if _ip_version(host):
        if is_blocked_ip(host, allow_private):
            return False, [host], f"Address {host} is blocked (loopback, link-local, private, or reserved)"
        return True, [host], None

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False, [], f"DNS resolution failed for {host}"

    addresses = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        return False, addresses, f"No addresses found for {host}"
    for address in addresses:
        if is_blocked_ip(address, allow_private):
            return False, addresses, f"{host} resolves to a blocked address ({address})"
    return True, addresses, None
