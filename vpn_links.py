#!/usr/bin/env python3
"""Happ / v2rayN URI & subscription parser + sing-box (1.12-1.14) config builder.

Pure Python 3 standard library (zero external dependencies).
Supports: vless://, vmess://, trojan://, ss://, hy2://, hysteria2://, tuic://, wireguard://,
plus base64/plain subscription payloads.
"""

import base64
import hashlib
import json
import os
import re
import urllib.parse


SUPPORTED_SCHEMES = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "hy2://",
    "hysteria2://",
    "tuic://",
    "wireguard://",
)

COUNTRY_KEYWORDS = {
    "netherlands": "NL", "amsterdam": "NL", "holland": "NL",
    "germany": "DE", "frankfurt": "DE", "berlin": "DE", "munich": "DE",
    "finland": "FI", "helsinki": "FI",
    "sweden": "SE", "stockholm": "SE", "gothenburg": "SE",
    "united states": "US", "usa": "US", "new york": "US", "los angeles": "US", "dallas": "US", "miami": "US",
    "united kingdom": "GB", "london": "GB", "britain": "GB",
    "france": "FR", "paris": "FR",
    "poland": "PL", "warsaw": "PL",
    "switzerland": "CH", "zurich": "CH",
    "austria": "AT", "vienna": "AT",
    "singapore": "SG",
    "japan": "JP", "tokyo": "JP", "osaka": "JP",
    "turkey": "TR", "istanbul": "TR",
    "canada": "CA", "toronto": "CA", "montreal": "CA",
    "kazakhstan": "KZ", "almaty": "KZ",
    "latvia": "LV", "riga": "LV",
    "estonia": "EE", "tallinn": "EE",
    "lithuania": "LT", "vilnius": "LT",
    "czech": "CZ", "prague": "CZ",
    "spain": "ES", "madrid": "ES",
    "italy": "IT", "milan": "IT",
    "norway": "NO", "oslo": "NO",
    "denmark": "DK", "copenhagen": "DK",
    "ireland": "IE", "dublin": "IE",
    "ukraine": "UA", "kyiv": "UA",
    "hong kong": "HK",
    "korea": "KR", "seoul": "KR",
    "brazil": "BR",
    "australia": "AU", "sydney": "AU",
    "india": "IN", "mumbai": "IN",
    "uae": "AE", "dubai": "AE",
    "israel": "IL",
    "romania": "RO", "bucharest": "RO",
    "bulgaria": "BG", "sofia": "BG",
    "moldova": "MD",
    "armenia": "AM",
    "georgia": "GE",
    "serbia": "RS",
}


def b64_decode_str(raw: str) -> str:
    s = (raw or "").strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    try:
        return base64.b64decode(s).decode("utf-8", errors="replace")
    except Exception:
        return ""


def extract_country_code(label: str) -> str:
    if not label:
        return ""
    # 1) Regional indicator flag emoji (e.g. 🇳🇱 -> NL)
    chars = list(label)
    for i in range(len(chars) - 1):
        c1, c2 = ord(chars[i]), ord(chars[i + 1])
        if 0x1F1E6 <= c1 <= 0x1F1FF and 0x1F1E6 <= c2 <= 0x1F1FF:
            return chr(65 + (c1 - 0x1F1E6)) + chr(65 + (c2 - 0x1F1E6))
    # 2) Whole-word country / city keyword (never match inside words like "Jerusalem" -> "usa")
    low = label.lower()
    for kw, cc in COUNTRY_KEYWORDS.items():
        if re.search(rf"(?:^|[^a-z]){re.escape(kw)}(?:$|[^a-z])", low):
            return cc
    # 3) Standalone 2-letter code like "[NL]" or "DE-01" or "US 1"
    m = re.search(r"(?:^|[\s\[\(\-_|:])([A-Z]{2})(?:$|[\s\]\)\-_|:0-9])", label)
    if m and m.group(1) in set(COUNTRY_KEYWORDS.values()):
        return m.group(1)
    return ""


def strip_flag_prefix(label: str) -> str:
    out = []
    for ch in (label or "").strip():
        cp = ord(ch)
        if 0x1F1E6 <= cp <= 0x1F1FF:
            continue
        out.append(ch)
    return " ".join("".join(out).split())


def _apply_transport(outbound: dict, net: str, params: dict) -> str:
    """Apply sing-box transport settings. Returns '' on success, or error string if unsupported."""
    net = (net or "tcp").strip().lower()
    host = params.get("host", "")
    path = params.get("path", "")
    if net in ("", "tcp", "raw"):
        header_type = str(params.get("headerType") or "").strip().lower()
        if header_type and header_type != "none":
            return f"unsupported_transport:tcp-{header_type}"
        return ""
    if net in ("ws", "websocket"):
        tr = {"type": "ws", "path": path or "/"}
        if host:
            tr["headers"] = {"Host": host}
        outbound["transport"] = tr
        return ""
    if net == "grpc":
        svc = params.get("serviceName") or params.get("servicename") or path.lstrip("/")
        tr = {"type": "grpc"}
        if svc:
            tr["service_name"] = svc
        outbound["transport"] = tr
        return ""
    if net == "httpupgrade":
        tr = {"type": "httpupgrade", "path": path or "/"}
        if host:
            tr["host"] = host
        outbound["transport"] = tr
        return ""
    if net in ("http", "h2"):
        tr = {"type": "http", "path": path or "/"}
        if host:
            tr["host"] = [h.strip() for h in host.split(",") if h.strip()]
        outbound["transport"] = tr
        return ""
    return f"unsupported_transport:{net}"


def _build_tls(server: str, security: str, params: dict) -> dict:
    sec = (security or "").lower()
    if sec not in ("tls", "reality", "xtls"):
        return None
    sni = params.get("sni") or params.get("peer") or server
    tls = {"enabled": True, "server_name": sni}
    if params.get("allowInsecure") in ("1", "true", "True") or params.get("insecure") in ("1", "true", "True"):
        tls["insecure"] = True
    alpn = params.get("alpn", "")
    if alpn:
        tls["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
    fp = params.get("fp", "")
    if sec == "reality":
        tls["utls"] = {"enabled": True, "fingerprint": fp or "chrome"}
        reality = {"enabled": True, "public_key": params.get("pbk", "")}
        if params.get("sid"):
            reality["short_id"] = params.get("sid", "")
        tls["reality"] = reality
    elif fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    return tls


def _parse_vless(uri: str):
    u = urllib.parse.urlsplit(uri)
    if not u.hostname or not u.username:
        return None
    port = u.port or 443
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items() if v}
    raw_name = urllib.parse.unquote(u.fragment or "").strip() or f"{u.hostname}:{port}"
    cc = extract_country_code(raw_name)
    name = strip_flag_prefix(raw_name) or raw_name

    sec = q.get("security", "none").lower()
    outbound = {
        "type": "vless",
        "tag": "proxy-out",
        "server": u.hostname,
        "server_port": int(port),
        "uuid": urllib.parse.unquote(u.username),
    }
    flow = q.get("flow", "").strip()
    if flow:
        outbound["flow"] = flow
    tls = _build_tls(u.hostname, sec, q)
    if tls:
        outbound["tls"] = tls
    tr_err = _apply_transport(outbound, q.get("type", "tcp"), q)
    if tr_err:
        return {"unsupported": tr_err}

    detail = "VLESS · Reality" if sec == "reality" else ("VLESS · TLS" if sec == "tls" else "VLESS")
    return {"name": name, "protocol": "vless", "detail": detail, "countryCode": cc, "outbound": outbound, "uri": uri}


def _parse_vmess(uri: str):
    payload = b64_decode_str(uri[len("vmess://"):])
    if not payload:
        return None
    try:
        j = json.loads(payload)
    except json.JSONDecodeError:
        return None
    server = str(j.get("add") or "").strip()
    uuid = str(j.get("id") or "").strip()
    if not server or not uuid:
        return None
    port = int(j.get("port") or 443)
    raw_name = str(j.get("ps") or "").strip() or f"{server}:{port}"
    cc = extract_country_code(raw_name)
    name = strip_flag_prefix(raw_name) or raw_name

    outbound = {
        "type": "vmess",
        "tag": "proxy-out",
        "server": server,
        "server_port": port,
        "uuid": uuid,
        "security": str(j.get("scy") or "auto"),
        "alter_id": int(j.get("aid") or 0),
    }
    tls_flag = str(j.get("tls") or "").lower()
    if tls_flag in ("tls", "1", "true"):
        tls = {"enabled": True, "server_name": str(j.get("sni") or j.get("host") or server)}
        if j.get("fp"):
            tls["utls"] = {"enabled": True, "fingerprint": str(j.get("fp"))}
        if j.get("alpn"):
            tls["alpn"] = [a.strip() for a in str(j.get("alpn")).split(",") if a.strip()]
        outbound["tls"] = tls
    tr_err = _apply_transport(outbound, str(j.get("net") or "tcp"), {
        "host": str(j.get("host") or ""),
        "path": str(j.get("path") or ""),
        "serviceName": str(j.get("path") or ""),
        "headerType": str(j.get("type") or ""),
    })
    if tr_err:
        return {"unsupported": tr_err}
    return {"name": name, "protocol": "vmess", "detail": "VMess", "countryCode": cc, "outbound": outbound, "uri": uri}


def _parse_trojan(uri: str):
    u = urllib.parse.urlsplit(uri)
    if not u.hostname or not u.username:
        return None
    port = u.port or 443
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items() if v}
    raw_name = urllib.parse.unquote(u.fragment or "").strip() or f"{u.hostname}:{port}"
    cc = extract_country_code(raw_name)
    name = strip_flag_prefix(raw_name) or raw_name

    sec = q.get("security", "tls").lower() or "tls"
    outbound = {
        "type": "trojan",
        "tag": "proxy-out",
        "server": u.hostname,
        "server_port": int(port),
        "password": urllib.parse.unquote(u.username),
    }
    tls = _build_tls(u.hostname, sec, q)
    if tls:
        outbound["tls"] = tls
    tr_err = _apply_transport(outbound, q.get("type", "tcp"), q)
    if tr_err:
        return {"unsupported": tr_err}
    return {"name": name, "protocol": "trojan", "detail": "Trojan", "countryCode": cc, "outbound": outbound, "uri": uri}


def _parse_ss(uri: str):
    body = uri[len("ss://"):]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
    query_str = ""
    if "?" in body:
        body, query_str = body.split("?", 1)
    if query_str:
        q = urllib.parse.parse_qs(query_str, keep_blank_values=True)
        if q.get("plugin") and any(str(v).strip() != "" for v in q["plugin"]):
            return {"unsupported": "unsupported_ss_plugin"}

    method = ""
    password = ""
    server = ""
    port = 0

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        if ":" in userinfo:
            method, password = userinfo.split(":", 1)
            method = urllib.parse.unquote(method)
            password = urllib.parse.unquote(password)
        else:
            decoded = b64_decode_str(urllib.parse.unquote(userinfo))
            if ":" not in decoded:
                return None
            method, password = decoded.split(":", 1)
    else:
        decoded = b64_decode_str(urllib.parse.unquote(body))
        if "@" not in decoded or ":" not in decoded:
            return None
        userinfo, hostport = decoded.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)

    parsed_hp = urllib.parse.urlsplit("http://" + hostport)
    server = parsed_hp.hostname or ""
    port = parsed_hp.port or 0
    if not server or not port or not method:
        return None

    raw_name = urllib.parse.unquote(frag).strip() or f"{server}:{port}"
    cc = extract_country_code(raw_name)
    name = strip_flag_prefix(raw_name) or raw_name

    outbound = {
        "type": "shadowsocks",
        "tag": "proxy-out",
        "server": server,
        "server_port": int(port),
        "method": method,
        "password": password,
    }
    return {"name": name, "protocol": "shadowsocks", "detail": "Shadowsocks", "countryCode": cc, "outbound": outbound, "uri": uri}


def _parse_hysteria2(uri: str):
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname:
        return None
    port = u.port or 443
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items() if v}
    password = urllib.parse.unquote(u.username or "")
    if u.password:
        password = f"{password}:{urllib.parse.unquote(u.password)}"
    raw_name = urllib.parse.unquote(u.fragment or "").strip() or f"{u.hostname}:{port}"
    cc = extract_country_code(raw_name)
    name = strip_flag_prefix(raw_name) or raw_name

    outbound = {
        "type": "hysteria2",
        "tag": "proxy-out",
        "server": u.hostname,
        "server_port": int(port),
        "password": password,
        "tls": {
            "enabled": True,
            "server_name": q.get("sni") or u.hostname,
        },
    }
    if q.get("insecure") in ("1", "true", "True") or q.get("allowInsecure") in ("1", "true", "True"):
        outbound["tls"]["insecure"] = True
    if q.get("obfs"):
        outbound["obfs"] = {
            "type": q.get("obfs"),
            "password": q.get("obfs-password", ""),
        }
    return {"name": name, "protocol": "hysteria2", "detail": "Hysteria2", "countryCode": cc, "outbound": outbound, "uri": uri}


def _parse_tuic(uri: str):
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.username:
        return None
    port = u.port or 443
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items() if v}
    raw_name = urllib.parse.unquote(u.fragment or "").strip() or f"{u.hostname}:{port}"
    cc = extract_country_code(raw_name)
    name = strip_flag_prefix(raw_name) or raw_name

    outbound = {
        "type": "tuic",
        "tag": "proxy-out",
        "server": u.hostname,
        "server_port": int(port),
        "uuid": urllib.parse.unquote(u.username),
        "password": urllib.parse.unquote(u.password or ""),
        "congestion_control": q.get("congestion_control") or "bbr",
        "udp_relay_mode": q.get("udp_relay_mode") or "native",
        "tls": {
            "enabled": True,
            "server_name": q.get("sni") or u.hostname,
        },
    }
    if q.get("alpn"):
        outbound["tls"]["alpn"] = [a.strip() for a in q["alpn"].split(",") if a.strip()]
    if q.get("allow_insecure") in ("1", "true", "True") or q.get("insecure") in ("1", "true", "True"):
        outbound["tls"]["insecure"] = True
    return {"name": name, "protocol": "tuic", "detail": "TUIC", "countryCode": cc, "outbound": outbound, "uri": uri}


def _parse_wireguard_uri(uri: str):
    """Parse wireguard://privkey@host:port?publickey=...&address=...#name into WireGuard .conf."""
    norm = "https://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.hostname or not u.username:
        return None
    port = u.port or 51820
    q = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items() if v}
    privkey = urllib.parse.unquote(u.username)
    pubkey = urllib.parse.unquote(q.get("publickey") or q.get("pubkey") or "")
    if not pubkey:
        return None
    addr = urllib.parse.unquote(q.get("address") or "10.0.0.2/32")
    dns = urllib.parse.unquote(q.get("dns") or "1.1.1.1")
    mtu = q.get("mtu", "")
    raw_name = urllib.parse.unquote(u.fragment or "").strip() or f"{u.hostname}"
    cc = extract_country_code(raw_name)
    name = strip_flag_prefix(raw_name) or raw_name

    lines = [
        "[Interface]",
        f"PrivateKey = {privkey}",
        f"Address = {addr}",
        f"DNS = {dns}",
    ]
    if mtu and mtu.isdigit():
        lines.append(f"MTU = {mtu}")
    lines.extend([
        "",
        "[Peer]",
        f"PublicKey = {pubkey}",
        f"Endpoint = {u.hostname}:{port}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        "PersistentKeepalive = 25",
    ])
    return {
        "name": name,
        "protocol": "wireguard_uri",
        "detail": "WireGuard",
        "countryCode": cc,
        "wgConf": "\n".join(lines) + "\n",
        "uri": uri,
    }


def parse_single_uri(raw_uri: str):
    uri = (raw_uri or "").strip()
    low = uri.lower()
    try:
        if low.startswith("vless://"):
            return _parse_vless(uri)
        if low.startswith("vmess://"):
            return _parse_vmess(uri)
        if low.startswith("trojan://"):
            return _parse_trojan(uri)
        if low.startswith("ss://"):
            return _parse_ss(uri)
        if low.startswith("hy2://") or low.startswith("hysteria2://"):
            return _parse_hysteria2(uri)
        if low.startswith("tuic://"):
            return _parse_tuic(uri)
        if low.startswith("wireguard://"):
            return _parse_wireguard_uri(uri)
    except Exception:
        return None
    return None


def extract_uris_from_payload(raw_payload: str) -> list:
    """Accept plain URI(s), newline-separated URIs, or base64-encoded Happ/v2rayN subscriptions."""
    text = (raw_payload or "").strip()
    if not text:
        return []

    def _collect(block: str) -> list:
        out = []
        for line in block.replace("\r", "\n").splitlines():
            ln = line.strip()
            if not ln:
                continue
            low = ln.lower()
            if any(low.startswith(s) for s in SUPPORTED_SCHEMES):
                out.append(ln)
        return out

    found = _collect(text)
    if found:
        return found

    decoded = b64_decode_str(text)
    if decoded:
        found = _collect(decoded)
        if found:
            return found
    return []


def profile_id_for_uri(uri: str) -> str:
    digest = hashlib.sha256(uri.encode("utf-8")).hexdigest()[:12]
    return f"link:{digest}"


def build_singbox_config(outbound: dict, iface_name: str = "singbox0") -> dict:
    """Build a sing-box 1.12-1.14 compliant TUN configuration."""
    return {
        "log": {
            "level": "warn",
            "timestamp": True,
        },
        "dns": {
            "servers": [
                {
                    "tag": "dns-remote",
                    "type": "udp",
                    "server": "1.1.1.1",
                    "server_port": 53,
                    "detour": "proxy-out",
                },
                {
                    "tag": "dns-direct",
                    "type": "udp",
                    "server": "1.1.1.1",
                    "server_port": 53,
                },
            ],
            "final": "dns-remote",
            "strategy": "prefer_ipv4",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": iface_name,
                "address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": True,
                "stack": "mixed",
            }
        ],
        "outbounds": [
            outbound,
            {
                "type": "direct",
                "tag": "direct-out",
            },
        ],
        "route": {
            "rules": [
                {"inbound": "tun-in", "action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": True, "outbound": "direct-out"},
            ],
            "final": "proxy-out",
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-direct",
        },
    }


def write_private_json(path: str, data) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
