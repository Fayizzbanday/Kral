import ipaddress
import random
import re
import socket
import struct

from ..scope import normalize_host

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_CAA = 257

_QTYPES = {
    "A": TYPE_A,
    "NS": TYPE_NS,
    "MX": TYPE_MX,
    "TXT": TYPE_TXT,
    "AAAA": TYPE_AAAA,
    "CAA": TYPE_CAA,
}


def _nameservers():
    servers = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped.startswith("nameserver"):
                    parts = stripped.split()
                    if len(parts) >= 2:
                        servers.append(parts[1])
    except OSError:
        pass
    return servers[:3]


def _encode_name(name):
    output = b""
    for label in name.strip(".").split("."):
        if not label:
            continue
        try:
            encoded = label.encode("ascii")
        except UnicodeEncodeError:
            encoded = label.encode("idna")
        output += bytes([len(encoded)]) + encoded
    return output + b"\x00"


def _read_name(data, offset):
    labels = []
    jumped = False
    end_offset = offset
    seen = set()
    while True:
        if offset >= len(data):
            raise ValueError("name overflow")
        length = data[offset]
        if length == 0:
            if not jumped:
                end_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("name overflow")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end_offset = offset + 2
            if pointer in seen:
                raise ValueError("compression loop")
            seen.add(pointer)
            offset = pointer
            jumped = True
            continue
        offset += 1
        if offset + length > len(data):
            raise ValueError("name overflow")
        labels.append(data[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length
    return ".".join(labels), end_offset


def _recv_exact(sock, length):
    chunks = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise OSError("dns connection closed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _tcp_exchange(server, packet, timeout):
    info = socket.getaddrinfo(server, 53, type=socket.SOCK_STREAM)[0]
    family, socktype, proto, _, address = info
    with socket.socket(family, socktype, proto) as sock:
        sock.settimeout(timeout)
        sock.connect(address)
        sock.sendall(len(packet).to_bytes(2, "big") + packet)
        size = int.from_bytes(_recv_exact(sock, 2), "big")
        return _recv_exact(sock, size)


def _udp_exchange(server, packet, timeout):
    info = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)[0]
    family, socktype, proto, _, address = info
    with socket.socket(family, socktype, proto) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, address)
        data, _ = sock.recvfrom(4096)
        return data


def _parse_answers(data, expected_id, qtype):
    if len(data) < 12:
        raise ValueError("short dns response")
    response_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if response_id != expected_id:
        raise ValueError("dns id mismatch")
    if flags & 0x000F not in (0,):
        if flags & 0x000F == 3:
            return []
        raise ValueError(f"dns error {flags & 0x000F}")
    offset = 12
    for _ in range(qdcount):
        _, offset = _read_name(data, offset)
        offset += 4
    records = []
    for _ in range(ancount):
        _, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("short dns answer")
        record_type, _, _, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rstart = offset
        rdata = data[offset:offset + rdlength]
        offset += rdlength
        if record_type != qtype:
            continue
        if qtype == TYPE_A and len(rdata) == 4:
            records.append(str(ipaddress.ip_address(rdata)))
        elif qtype == TYPE_AAAA and len(rdata) == 16:
            records.append(str(ipaddress.ip_address(rdata)))
        elif qtype == TYPE_NS:
            name, _ = _read_name(data, rstart)
            records.append(name)
        elif qtype == TYPE_MX:
            preference = struct.unpack("!H", rdata[:2])[0]
            exchange, _ = _read_name(data, rstart + 2)
            records.append(f"{preference} {exchange}")
        elif qtype == TYPE_TXT:
            chunks = []
            index = 0
            while index < len(rdata):
                size = rdata[index]
                index += 1
                chunks.append(rdata[index:index + size].decode("utf-8", errors="replace"))
                index += size
            records.append("".join(chunks))
        elif qtype == TYPE_CAA and len(rdata) >= 2:
            flags_byte = rdata[0]
            tag_length = rdata[1]
            tag = rdata[2:2 + tag_length].decode("ascii", errors="replace")
            value = rdata[2 + tag_length:].decode("utf-8", errors="replace")
            records.append((("critical " if flags_byte & 0x80 else "") + (value or tag)).strip())
    return records


def _query(server, name, qtype):
    query_id = random.randrange(0, 65536)
    packet = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack("!HH", qtype, 1)
    data = _udp_exchange(server, packet, 2.0)
    flags = struct.unpack("!H", data[2:4])[0] if len(data) >= 4 else 0
    if flags & 0x0200:
        data = _tcp_exchange(server, packet, 3.0)
    return _parse_answers(data, query_id, qtype)


def _resolve(servers, name, qtype):
    last_error = None
    for server in servers:
        try:
            return _query(server, name, qtype)
        except Exception as exc:
            last_error = exc
    raise OSError(f"DNS query failed: {last_error}")


def lookup_dns(raw_host):
    host = normalize_host(raw_host)
    result = {
        "host": host,
        "a": [],
        "aaaa": [],
        "mx": [],
        "ns": [],
        "txt": [],
        "caa": [],
        "dmarc": [],
        "spf": False,
        "dmarcPresent": False,
    }
    try:
        ipaddress.ip_address(host)
        return result
    except ValueError:
        pass

    servers = _nameservers()

    def query(name, qtype):
        if not servers:
            return None
        try:
            return _resolve(servers, name, qtype)
        except Exception:
            return None

    a = query(host, TYPE_A)
    aaaa = query(host, TYPE_AAAA)
    mx = query(host, TYPE_MX)
    ns = query(host, TYPE_NS)
    txt = query(host, TYPE_TXT)
    caa = query(host, TYPE_CAA)

    if a is None and aaaa is None:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            fallback_a = []
            fallback_aaaa = []
            for info in infos:
                address = info[4][0]
                if ":" in address:
                    if address not in fallback_aaaa:
                        fallback_aaaa.append(address)
                elif address not in fallback_a:
                    fallback_a.append(address)
            if a is None:
                a = fallback_a
            if aaaa is None:
                aaaa = fallback_aaaa
        except OSError:
            pass

    result["a"] = a or []
    result["aaaa"] = aaaa or []
    result["mx"] = mx or []
    result["ns"] = ns or []
    result["txt"] = txt or []
    result["caa"] = caa or []
    result["spf"] = any(re.match(r"^v=spf1\b", record, re.I) for record in result["txt"])

    labels = host.split(".")
    candidates = [host]
    if len(labels) > 2:
        parent = ".".join(labels[-2:])
        if parent != host:
            candidates.append(parent)
    for candidate in candidates:
        records = query(f"_dmarc.{candidate}", TYPE_TXT)
        if not records:
            continue
        values = [record for record in records if re.match(r"^v=DMARC1\b", record, re.I)]
        if values:
            result["dmarc"] = values
            result["dmarcPresent"] = True
            break

    if not (result["a"] or result["aaaa"] or result["mx"] or result["ns"] or result["txt"]):
        result["error"] = f"No DNS records were returned for {host}"
    return result
