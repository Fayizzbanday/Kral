import datetime
import ipaddress
import math
import socket
import ssl


def _read_tlv(data, offset):
    if offset >= len(data):
        raise ValueError("truncated")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated")
    length_byte = data[offset]
    offset += 1
    if length_byte & 0x80:
        count = length_byte & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("invalid length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        length = length_byte
    end = offset + length
    if end > len(data):
        raise ValueError("truncated")
    return tag, data[offset:end], end


def _tlvs(data):
    offset = 0
    items = []
    while offset < len(data):
        tag, value, offset = _read_tlv(data, offset)
        items.append((tag, value))
    return items


def _decode_oid(data):
    if not data:
        return ""
    first = data[0]
    parts = [first // 40, first % 40]
    value = 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(part) for part in parts)


def _decode_string(tag, data):
    if tag == 0x1E:
        return data.decode("utf-16-be", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace")


def _parse_name(data):
    result = {"cn": None, "o": None}
    try:
        rdn_sets = _tlvs(data)
    except ValueError:
        return result
    for tag, rdn_set in rdn_sets:
        if tag != 0x31:
            continue
        try:
            sequences = _tlvs(rdn_set)
        except ValueError:
            continue
        for attr_tag, sequence in sequences:
            if attr_tag != 0x30:
                continue
            try:
                parts = _tlvs(sequence)
            except ValueError:
                continue
            if len(parts) < 2:
                continue
            oid = _decode_oid(parts[0][1])
            value = _decode_string(parts[1][0], parts[1][1])
            if oid == "2.5.4.3" and result["cn"] is None:
                result["cn"] = value
            elif oid == "2.5.4.10" and result["o"] is None:
                result["o"] = value
    return result


def _parse_time(tag, data):
    try:
        text = data.decode("ascii", errors="replace").rstrip("Z")
        if tag == 0x17:
            if len(text) < 12:
                return None
            year = int(text[:2])
            year += 1900 if year >= 50 else 2000
            month, day, hour, minute, second = (int(text[i:i + 2]) for i in (2, 4, 6, 8, 10))
        else:
            if len(text) < 14:
                return None
            year = int(text[:4])
            month, day, hour, minute, second = (int(text[i:i + 2]) for i in (4, 6, 8, 10, 12))
        return datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc)
    except (ValueError, IndexError):
        return None


def _format_time(value):
    if value is None:
        return None
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_san(octet_bytes):
    sans = []
    try:
        items = _tlvs(octet_bytes)
        if not items or items[0][0] != 0x30:
            return sans
        entries = _tlvs(items[0][1])
    except ValueError:
        return sans
    for tag, value in entries:
        if tag == 0x82:
            sans.append(value.decode("ascii", errors="replace"))
        elif tag == 0x87 and len(value) in (4, 16):
            sans.append(str(ipaddress.ip_address(value)))
    return sans


def parse_certificate(der):
    result = {"subject": None, "issuer": None, "validFrom": None, "validTo": None, "sans": []}
    try:
        top = _tlvs(der)
        if not top or top[0][0] != 0x30:
            return result
        certificate = _tlvs(top[0][1])
        if not certificate:
            return result
        tbs = _tlvs(certificate[0][1])
        index = 1 if tbs and tbs[0][0] == 0xA0 else 0
        issuer = _parse_name(tbs[index + 2][1])
        validity = _tlvs(tbs[index + 3][1])
        not_before = _parse_time(validity[0][0], validity[0][1]) if len(validity) > 0 else None
        not_after = _parse_time(validity[1][0], validity[1][1]) if len(validity) > 1 else None
        subject = _parse_name(tbs[index + 4][1])
        result["subject"] = subject["cn"]
        result["issuer"] = issuer["o"] or issuer["cn"]
        result["validFrom"] = _format_time(not_before)
        result["validTo"] = _format_time(not_after)
        for tag, value in tbs[index + 6:]:
            if tag != 0xA3:
                continue
            wrapped = _tlvs(value)
            if not wrapped or wrapped[0][0] != 0x30:
                continue
            for ext_tag, ext_value in _tlvs(wrapped[0][1]):
                if ext_tag != 0x30:
                    continue
                parts = _tlvs(ext_value)
                if len(parts) < 2:
                    continue
                oid = _decode_oid(parts[0][1])
                if oid == "2.5.29.17":
                    octet = next((part for part in parts[1:] if part[0] == 0x04), None)
                    if octet is not None:
                        result["sans"] = _parse_san(octet[1])
    except (ValueError, IndexError):
        pass
    return result


def _connect(host, port, timeout, verify):
    if verify:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=timeout)
    raw.settimeout(timeout)
    try:
        return context.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise


def check_tls(host, port, timeout=8.0):
    base = {
        "host": host,
        "port": port,
        "protocol": None,
        "cipher": None,
        "authorized": None,
        "authorizationError": None,
        "subject": None,
        "issuer": None,
        "validFrom": None,
        "validTo": None,
        "daysRemaining": None,
        "sans": [],
    }
    sock = None
    authorized = None
    authorization_error = None
    try:
        sock = _connect(host, port, timeout, True)
        authorized = True
    except ssl.SSLCertVerificationError as exc:
        authorized = False
        authorization_error = str(exc) or getattr(exc, "reason", None)
        try:
            sock = _connect(host, port, timeout, False)
        except Exception as inner:
            return {
                **base,
                "authorized": False,
                "authorizationError": authorization_error,
                "error": str(inner) or authorization_error or inner.__class__.__name__,
            }
    except Exception as exc:
        return {**base, "error": str(exc) or str(getattr(exc, "reason", "")) or exc.__class__.__name__}

    try:
        protocol = sock.version()
        cipher_info = sock.cipher()
        cipher = cipher_info[0] if cipher_info else None
        der = sock.getpeercert(binary_form=True)
        parsed = parse_certificate(der) if der else base
        days = None
        if parsed.get("validTo"):
            try:
                expires = datetime.datetime.strptime(parsed["validTo"], "%Y-%m-%dT%H:%M:%S.000Z").replace(
                    tzinfo=datetime.timezone.utc
                )
                days = math.floor((expires - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 86400)
            except ValueError:
                days = None
        return {
            **base,
            "protocol": protocol,
            "cipher": cipher,
            "authorized": authorized,
            "authorizationError": authorization_error,
            "subject": parsed.get("subject"),
            "issuer": parsed.get("issuer"),
            "validFrom": parsed.get("validFrom"),
            "validTo": parsed.get("validTo"),
            "daysRemaining": days,
            "sans": parsed.get("sans", []),
        }
    except Exception as exc:
        return {**base, "authorized": authorized, "authorizationError": authorization_error, "error": str(exc) or exc.__class__.__name__}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
