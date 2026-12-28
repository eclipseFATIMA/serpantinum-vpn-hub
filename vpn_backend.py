#!/usr/bin/env python3
"""Universal VPN backend helper for the eclipsefatima.vpn-hub Serpantinum plugin.

Pure Python 3 standard library (zero external dependencies).
Supports:
- NetworkManager VPN & WireGuard connections (nmcli)
- WireGuard (wg-quick / systemd wg-quick@* / kernel wireguard interfaces)
- Tailscale (tailscale status --json, main toggle & exit nodes)
- Mullvad VPN (mullvad status / connect / disconnect)
- OpenVPN (systemd openvpn-client@* / openvpn@*)
- sing-box (systemd user/system sing-box.service / sing-box@*)
- Live interface RX/TX counters from /sys/class/net/<iface>/statistics/
- Single-packet latency check via ping
"""

import glob
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import vpn_links as links


SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,128}$")
SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,127}$")
SAFE_IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
VPN_IFACE_PREFIXES = ("wg", "tun", "tap", "tailscale", "mullvad", "ppp", "utun", "sing", "sb-")


ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text or "").strip()


def read_stdin_payload() -> str:
    """Read a JSON-encoded payload line from stdin (or raw stdin if not JSON)."""
    raw = sys.stdin.readline()
    if not raw:
        return ""
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict) and "payload" in obj:
            return str(obj["payload"] or "")
    except json.JSONDecodeError:
        pass
    rest = sys.stdin.read()
    return raw + rest


def emit(payload: dict, code: int = 0) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False))
    sys.stdout.flush()
    sys.exit(code)


def run_cmd(argv: list, timeout: float = 10.0) -> tuple:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, "", str(exc)


def read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def read_int(path: str) -> int:
    try:
        return int(read_text(path))
    except ValueError:
        return 0


def read_iface_stats(iface: str) -> dict:
    if not iface or not SAFE_IFACE_RE.match(iface):
        return {"ok": False, "iface": "", "rxBytes": 0, "txBytes": 0, "up": False}
    base = os.path.join("/sys/class/net", iface)
    if not os.path.isdir(base):
        return {"ok": False, "iface": iface, "rxBytes": 0, "txBytes": 0, "up": False}
    rx = read_int(os.path.join(base, "statistics", "rx_bytes"))
    tx = read_int(os.path.join(base, "statistics", "tx_bytes"))
    oper = read_text(os.path.join(base, "operstate")).lower()
    # TUN/WireGuard interfaces often report operstate "unknown" while UP
    up = oper in ("up", "unknown")
    return {"ok": True, "iface": iface, "rxBytes": rx, "txBytes": tx, "up": up}


def find_active_vpn_ifaces() -> dict:
    """Return {iface: devtype} for active kernel VPN/tunnel interfaces."""
    found = {}
    for entry in sorted(glob.glob("/sys/class/net/*")):
        iface = os.path.basename(entry)
        if iface == "lo":
            continue
        oper = read_text(os.path.join(entry, "operstate")).lower()
        if oper == "down":
            continue
        ue = read_text(os.path.join(entry, "uevent"))
        devtype = ""
        for ln in ue.splitlines():
            if ln.startswith("DEVTYPE="):
                devtype = ln.split("=", 1)[1].strip().lower()
        low = iface.lower()
        if devtype == "wireguard" or any(low.startswith(p) for p in VPN_IFACE_PREFIXES):
            found[iface] = devtype or "tun"
    return found


def pick_default_iface(preferred: str = "") -> str:
    if preferred and os.path.isdir(os.path.join("/sys/class/net", preferred)):
        return preferred
    vpn_ifaces = find_active_vpn_ifaces()
    if vpn_ifaces:
        return next(iter(vpn_ifaces.keys()))
    return ""


# ---------------------------------------------------------------------------
# Provider 1: NetworkManager (nmcli)
# ---------------------------------------------------------------------------
def scan_networkmanager() -> tuple:
    nmcli = shutil.which("nmcli")
    if not nmcli:
        return [], set()

    code, out, _ = run_cmd([nmcli, "-t", "-e", "yes", "-f", "NAME,UUID,TYPE,ACTIVE,DEVICE", "con", "show"], timeout=4.0)
    if code != 0:
        return [], set()

    profiles = []
    nm_ifaces = set()
    for line in out.splitlines():
        if not line.strip():
            continue
        # Split unescaped colons
        parts = re.split(r"(?<!\\):", line)
        if len(parts) < 5:
            continue
        name = parts[0].replace("\\:", ":")
        uuid = parts[1].replace("\\:", ":")
        ctype = parts[2].lower()
        active = parts[3].lower() == "yes"
        device = parts[4].replace("\\:", ":")
        if device == "--":
            device = ""

        if ctype not in ("vpn", "wireguard"):
            continue
        if device:
            nm_ifaces.add(device)
        profiles.append({
            "id": f"nm:{uuid}",
            "provider": "wireguard" if ctype == "wireguard" else "nm",
            "backend": "nm",
            "name": name or uuid,
            "active": active,
            "iface": device if active else "",
            "detail": "NetworkManager WireGuard" if ctype == "wireguard" else "NetworkManager VPN",
            "countryCode": "",
            "countryName": "",
        })
    return profiles, nm_ifaces


# ---------------------------------------------------------------------------
# Provider 2: WireGuard (wg-quick / systemd wg-quick@* / kernel sysfs)
# ---------------------------------------------------------------------------
def scan_wireguard(nm_ifaces: set) -> list:
    wg_quick = shutil.which("wg-quick")
    wg_bin = shutil.which("wg")
    systemctl = shutil.which("systemctl")

    active_wg = {iface for iface, dt in find_active_vpn_ifaces().items() if dt == "wireguard"}
    if wg_bin:
        code, out, _ = run_cmd([wg_bin, "show", "interfaces"], timeout=2.0)
        if code == 0:
            for tok in out.split():
                if SAFE_IFACE_RE.match(tok):
                    active_wg.add(tok)

    configured = set()
    # Read /etc/wireguard/*.conf if readable
    if os.path.isdir("/etc/wireguard"):
        try:
            for fn in os.listdir("/etc/wireguard"):
                if fn.endswith(".conf"):
                    stem = fn[:-5]
                    if SAFE_IFACE_RE.match(stem):
                        configured.add(stem)
        except OSError:
            pass

    # Discover wg-quick@<iface>.service systemd units (readable without root)
    if systemctl:
        code, out, _ = run_cmd([systemctl, "list-unit-files", "--no-legend", "--no-pager", "wg-quick@*.service"], timeout=3.0)
        if code == 0:
            for ln in out.splitlines():
                m = re.match(r"^wg-quick@([^\s]+)\.service\b", ln.strip())
                if m and m.group(1) != "" and SAFE_IFACE_RE.match(m.group(1)):
                    configured.add(m.group(1))
        code2, out2, _ = run_cmd([systemctl, "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "wg-quick@*.service"], timeout=3.0)
        if code2 == 0:
            for ln in out2.splitlines():
                m = re.search(r"wg-quick@([^\s]+)\.service\b", ln)
                if m and SAFE_IFACE_RE.match(m.group(1)):
                    configured.add(m.group(1))

    all_ifaces = sorted((active_wg | configured) - nm_ifaces)
    if not all_ifaces or (not wg_quick and not active_wg):
        return []

    profiles = []
    for iface in all_ifaces:
        if iface.lower().startswith("wg0-mullvad"):
            continue
        is_up = iface in active_wg
        profiles.append({
            "id": f"wg:{iface}",
            "provider": "wireguard",
            "backend": "wg",
            "name": iface,
            "active": is_up,
            "iface": iface if is_up else "",
            "detail": "WireGuard (wg-quick)",
            "countryCode": "",
            "countryName": "",
        })
    return profiles


# ---------------------------------------------------------------------------
# Provider 3: Tailscale
# ---------------------------------------------------------------------------
def scan_tailscale() -> list:
    ts = shutil.which("tailscale")
    if not ts:
        return []

    code, out, _ = run_cmd([ts, "status", "--json"], timeout=3.0)
    if code != 0 or not out.strip():
        return [{
            "id": "tailscale:main",
            "provider": "tailscale",
            "backend": "tailscale",
            "name": "Tailscale",
            "active": False,
            "iface": "",
            "detail": "Tailscale",
            "countryCode": "",
            "countryName": "",
        }]

    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []

    state = str(data.get("BackendState", ""))
    running = (state == "Running")
    iface = "tailscale0" if running and os.path.isdir("/sys/class/net/tailscale0") else ""
    self_ips = (data.get("TailscaleIPs") or [])
    ts_ip = str(self_ips[0]) if self_ips else ""

    exit_status = data.get("ExitNodeStatus") or {}
    active_exit_id = str(exit_status.get("ID", ""))

    profiles = [{
        "id": "tailscale:main",
        "provider": "tailscale",
        "backend": "tailscale",
        "name": "Tailscale",
        "active": running and active_exit_id == "",
        "connected": running,
        "iface": iface,
        "detail": f"Tailscale · {ts_ip}" if (running and ts_ip) else "Tailscale",
        "countryCode": "",
        "countryName": "",
    }]

    peers = data.get("Peer") or {}
    for peer in peers.values():
        if not isinstance(peer, dict) or not peer.get("ExitNodeOption"):
            continue
        pid = str(peer.get("ID", ""))
        dns = str(peer.get("DNSName", "")).rstrip(".")
        host = str(peer.get("HostName", "")) or dns.split(".")[0] or pid
        peer_ips = peer.get("TailscaleIPs") or []
        target = str(peer_ips[0]) if peer_ips else host
        loc = peer.get("Location") or {}
        cc = str(loc.get("CountryCode", "")).upper()
        cn = str(loc.get("Country", ""))
        city = str(loc.get("City", ""))
        label = f"{host} ({city})" if city else host
        is_exit_active = running and (bool(peer.get("ExitNode")) or (active_exit_id != "" and pid == active_exit_id))
        profiles.append({
            "id": f"tailscale:exit:{target}",
            "provider": "tailscale",
            "backend": "tailscale_exit",
            "name": label,
            "active": is_exit_active,
            "iface": iface if is_exit_active else "",
            "detail": "Tailscale exit node",
            "countryCode": cc,
            "countryName": cn,
        })

    # If an exit node is active, main Tailscale stays shown as inactive entry unless no exit node selected
    return profiles


# ---------------------------------------------------------------------------
# Provider 4: Mullvad VPN
# ---------------------------------------------------------------------------
def scan_mullvad() -> list:
    mv = shutil.which("mullvad")
    if not mv:
        return []

    code, out, _ = run_cmd([mv, "status"], timeout=3.0)
    if code != 0 and not out.strip():
        return []

    text = out.strip()
    low = text.lower()
    connected = low.startswith("connected")
    connecting = low.startswith("connecting")
    iface = ""
    if connected:
        for cand in ("wg0-mullvad", "tun0"):
            if os.path.isdir(os.path.join("/sys/class/net", cand)):
                iface = cand
                break
        if not iface:
            for k in find_active_vpn_ifaces():
                if "mullvad" in k.lower() or k.lower().startswith("wg"):
                    iface = k
                    break

    detail = "Mullvad VPN"
    country_code = ""
    country_name = ""
    # Current Mullvad multi-line format:
    #   Connected
    #       Relay:               se-got-wg-001
    #       Visible location:    Sweden, Gothenburg. IPv4: ...
    relay = ""
    loc_str = ""
    m_relay = re.search(r"^\s*Relay:\s+([^\s]+)", text, re.M | re.I)
    m_vis = re.search(r"^\s*Visible location:\s+(.+)$", text, re.M | re.I)
    if m_relay or m_vis:
        if m_relay:
            relay = m_relay.group(1).strip()
        if m_vis:
            loc_str = re.split(r"\.\s*(?:IPv[46]:|$)", m_vis.group(1).strip(), maxsplit=1)[0].strip().rstrip(".")
        detail = f"Mullvad · {loc_str}" if loc_str else (f"Mullvad · {relay}" if relay else "Mullvad VPN")
        m_cc = re.match(r"^([a-z]{2})-", relay.lower())
        if m_cc:
            country_code = m_cc.group(1).upper()
        if "," in loc_str:
            country_name = loc_str.split(",")[0].strip()
        elif loc_str:
            country_name = loc_str
    else:
        # Legacy single-line format: "Connected to se-got-wg-001 in Gothenburg, Sweden"
        m_loc = re.search(r"Connected to\s+([^\s]+)(?:\s+in\s+(.+))?", text, re.I)
        if m_loc:
            relay = m_loc.group(1)
            loc_str = (m_loc.group(2) or "").strip()
            detail = f"Mullvad · {loc_str}" if loc_str else f"Mullvad · {relay}"
            m_cc = re.match(r"^([a-z]{2})-", relay.lower())
            if m_cc:
                country_code = m_cc.group(1).upper()
            if "," in loc_str:
                country_name = loc_str.split(",")[-1].strip()
            elif loc_str:
                country_name = loc_str
        elif connecting:
            detail = "Mullvad · Connecting"

    return [{
        "id": "mullvad:main",
        "provider": "mullvad",
        "backend": "mullvad",
        "name": "Mullvad VPN",
        "active": connected,
        "connecting": connecting,
        "iface": iface,
        "detail": detail,
        "countryCode": country_code,
        "countryName": country_name,
    }]


# ---------------------------------------------------------------------------
# Provider 5: OpenVPN (systemd openvpn-client@* / openvpn@*)
# ---------------------------------------------------------------------------
def scan_openvpn() -> list:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return []

    units = set()
    for pattern in ("openvpn-client@*.service", "openvpn@*.service"):
        code, out, _ = run_cmd([systemctl, "list-unit-files", "--no-legend", "--no-pager", pattern], timeout=3.0)
        if code == 0:
            for ln in out.splitlines():
                unit = ln.strip().split()[0] if ln.strip() else ""
                if unit.endswith(".service") and "@." not in unit and SAFE_NAME_RE.match(unit):
                    units.add(unit)
        code2, out2, _ = run_cmd([systemctl, "list-units", "--type=service", "--all", "--no-legend", "--no-pager", pattern], timeout=3.0)
        if code2 == 0:
            for ln in out2.splitlines():
                m = re.search(r"(openvpn(?:-client)?@[^\s]+\.service)", ln)
                if m and SAFE_NAME_RE.match(m.group(1)):
                    units.add(m.group(1))

    if not units:
        return []

    profiles = []
    tun_ifaces = [k for k in find_active_vpn_ifaces() if k.lower().startswith(("tun", "tap"))]
    for unit in sorted(units):
        c_act, s_act, _ = run_cmd([systemctl, "is-active", unit], timeout=2.0)
        active = (c_act == 0 and s_act.strip() == "active")
        label = unit.split("@", 1)[1].replace(".service", "")
        profiles.append({
            "id": f"ovpn:{unit}",
            "provider": "openvpn",
            "backend": "systemd_sys",
            "name": label,
            "active": active,
            "iface": tun_ifaces[0] if (active and tun_ifaces) else "",
            "detail": "OpenVPN",
            "countryCode": "",
            "countryName": "",
        })
    return profiles


# ---------------------------------------------------------------------------
# Provider 6: sing-box (systemd user & system services)
# ---------------------------------------------------------------------------
def _singbox_sys_config_has_vpn_outbound() -> bool:
    txt = read_text("/etc/sing-box/config.json")
    if not txt:
        return False
    try:
        cfg = json.loads(txt)
    except json.JSONDecodeError:
        return False
    outs = cfg.get("outbounds") or []
    vpn_types = {"vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic", "wireguard", "ssh", "shadowtls"}
    for o in outs:
        if isinstance(o, dict) and str(o.get("type", "")).lower() in vpn_types:
            return True
    return False


def scan_singbox() -> list:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return []

    found = []
    seen = set()
    sys_cfg_vpn = None
    for scope_flag, scope_tag in (("--user", "user"), ("--system", "sys")):
        for pattern in ("sing-box.service", "sing-box@*.service"):
            code, out, _ = run_cmd([systemctl, scope_flag, "list-unit-files", "--no-legend", "--no-pager", pattern], timeout=2.5)
            if code != 0:
                continue
            for ln in out.splitlines():
                parts = ln.strip().split()
                unit = parts[0] if parts else ""
                unit_state = parts[1].lower() if len(parts) >= 2 else ""
                if not unit.endswith(".service") or "@." in unit or not SAFE_NAME_RE.match(unit):
                    continue
                key = f"{scope_tag}:{unit}"
                if key in seen:
                    continue
                seen.add(key)
                c_act, s_act, _ = run_cmd([systemctl, scope_flag, "is-active", unit], timeout=2.0)
                active = (c_act == 0 and s_act.strip() == "active")
                # Ignore disabled stock distro sing-box.service unless it actually has a VPN outbound configured
                if scope_tag == "sys" and unit == "sing-box.service" and not active and unit_state != "enabled":
                    if sys_cfg_vpn is None:
                        sys_cfg_vpn = _singbox_sys_config_has_vpn_outbound()
                    if not sys_cfg_vpn:
                        continue
                label = unit.split("@", 1)[1].replace(".service", "") if "@" in unit else "sing-box"
                found.append((scope_tag, unit, label, active))

    if not found:
        return []

    tun_ifaces = [k for k in find_active_vpn_ifaces() if k.lower().startswith(("tun", "sing", "sb-"))]
    profiles = []
    for scope_tag, unit, label, active in found:
        profiles.append({
            "id": f"singbox:{scope_tag}:{unit}",
            "provider": "sing-box",
            "backend": f"systemd_{scope_tag}",
            "name": label,
            "active": active,
            "iface": tun_ifaces[0] if (active and tun_ifaces) else "",
            "detail": "sing-box (user)" if scope_tag == "user" else "sing-box",
            "countryCode": "",
            "countryName": "",
        })
    return profiles


# ---------------------------------------------------------------------------
# Provider 7: Saved Happ / v2rayN link profiles (VLESS/VMess/Trojan/SS/Hy2/TUIC via sing-box)
# ---------------------------------------------------------------------------
def _pid_comm(pid: int) -> str:
    return read_text(f"/proc/{pid}/comm")


def _find_singbox_pid(expected_pid=None):
    if expected_pid and expected_pid > 1 and _pid_comm(expected_pid) == "sing-box":
        return expected_pid
    # Also scan /proc for sing-box running our plugin config
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if _pid_comm(pid) == "sing-box":
                cmdline = read_text(f"/proc/{pid}/cmdline")
                if "singbox_run.json" in cmdline:
                    return pid
    except OSError:
        pass
    return None


def _load_link_profiles(data_dir: str) -> list:
    if not data_dir:
        return []
    path = os.path.join(data_dir, "link_profiles.json")
    if not os.path.isfile(path):
        return []
    try:
        data = json.loads(read_text(path))
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def _find_pkexec_singbox_pid():
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if _pid_comm(pid) == "pkexec":
                cmdline = read_text(f"/proc/{pid}/cmdline")
                if "singbox_run.json" in cmdline:
                    return pid
    except OSError:
        pass
    return None


def _load_active_link(data_dir: str) -> dict:
    if not data_dir:
        return {}
    path = os.path.join(data_dir, "singbox_active.json")
    if not os.path.isfile(path):
        return {}
    try:
        data = json.loads(read_text(path))
    except json.JSONDecodeError:
        return {}
    if not isinstance(data, dict):
        return {}
    pid = _find_singbox_pid(data.get("pid"))
    if pid:
        if data.get("pid") != pid or data.get("starting"):
            data["pid"] = pid
            data["starting"] = False
            try:
                links.write_private_json(path, data)
            except OSError:
                pass
        return data

    # Process not found yet: do NOT delete state file while pkexec/startup is still pending
    if data.get("starting") or _find_pkexec_singbox_pid():
        started_at = float(data.get("startedAt") or 0)
        if _find_pkexec_singbox_pid() or (started_at > 0 and (time.time() - started_at) < 120.0):
            return {}
    try:
        os.unlink(path)
    except OSError:
        pass
    return {}


def scan_link_profiles(data_dir: str) -> list:
    saved = _load_link_profiles(data_dir)
    if not saved:
        return []
    active_info = _load_active_link(data_dir)
    active_id = str(active_info.get("profileId", ""))
    iface = str(active_info.get("iface", "singbox0"))
    iface_up = bool(active_id and os.path.isdir(os.path.join("/sys/class/net", iface)))

    profiles = []
    for item in saved:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        pid = str(item["id"])
        is_act = (pid == active_id)
        profiles.append({
            "id": pid,
            "provider": "sing-box",
            "backend": "link",
            "name": str(item.get("name") or "VPN"),
            "active": is_act,
            "iface": iface if (is_act and iface_up) else "",
            "detail": str(item.get("detail") or "sing-box"),
            "countryCode": str(item.get("countryCode") or ""),
            "countryName": "",
        })
    return profiles


def _singbox_has_caps(singbox_bin: str) -> bool:
    if os.geteuid() == 0:
        return True
    getcap = shutil.which("getcap")
    if not getcap:
        return False
    code, out, _ = run_cmd([getcap, os.path.realpath(singbox_bin)], timeout=2.0)
    return code == 0 and "cap_net_admin" in out.lower()


def _stop_managed_singbox(data_dir: str) -> tuple:
    """Stop plugin-managed sing-box and verify it actually exited before deleting state files.

    Returns (ok: bool, error_code: str).
    """
    if not data_dir:
        return True, ""
    active_path = os.path.join(data_dir, "singbox_active.json")
    run_cfg = os.path.join(data_dir, "singbox_run.json")
    info = _load_active_link(data_dir)
    pid = info.get("pid") or _find_singbox_pid()

    if pid:
        kill_err = ""
        try:
            os.kill(pid, signal.SIGTERM)
        except PermissionError:
            kill_bin = shutil.which("kill") or "/bin/kill"
            code, out, err = _run_privileged([kill_bin, "-TERM", str(pid)], timeout=60.0)
            if code in (126, 127):
                kill_err = "auth_cancelled"
            elif code != 0:
                kill_err = strip_ansi(err or out) or "stop_failed"
        except ProcessLookupError:
            pass
        except OSError as exc:
            kill_err = str(exc)

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and _find_singbox_pid(pid) is not None:
            time.sleep(0.1)

        if _find_singbox_pid(pid) is not None:
            # Tunnel is STILL running — keep state files intact and report error!
            return False, kill_err or "stop_failed"

    for p in (active_path, run_cfg):
        if os.path.exists(p):
            try:
                os.unlink(p)
            except OSError:
                pass
    return True, ""


def _toggle_link_profile(action: str, profile_id: str, data_dir: str) -> None:
    if not data_dir:
        emit({"ok": False, "error": "missing_data_dir"}, 1)

    if action == "disconnect":
        ok, err = _stop_managed_singbox(data_dir)
        if ok:
            emit({"ok": True})
        emit({"ok": False, "error": err or "stop_failed"}, 1)

    singbox = shutil.which("sing-box")
    if not singbox:
        emit({"ok": False, "error": "singbox_missing"}, 1)

    saved = _load_link_profiles(data_dir)
    target = None
    for item in saved:
        if item.get("id") == profile_id:
            target = item
            break
    if not target or not isinstance(target.get("outbound"), dict):
        emit({"ok": False, "error": "profile_not_found"}, 1)

    ok_stop, stop_err = _stop_managed_singbox(data_dir)
    if not ok_stop:
        emit({"ok": False, "error": stop_err or "stop_failed"}, 1)

    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    run_cfg = os.path.join(os.path.abspath(data_dir), "singbox_run.json")
    active_path = os.path.join(os.path.abspath(data_dir), "singbox_active.json")
    log_path = os.path.join(os.path.abspath(data_dir), "singbox.log")
    iface_name = "singbox0"
    cfg_obj = links.build_singbox_config(target["outbound"], iface_name=iface_name)
    links.write_private_json(run_cfg, cfg_obj)

    # Validate config first so bad URIs fail fast with a clean ANSI-free error
    chk_code, chk_out, chk_err = run_cmd([singbox, "check", "-c", run_cfg], timeout=5.0)
    if chk_code != 0:
        try:
            os.unlink(run_cfg)
        except OSError:
            pass
        emit({"ok": False, "error": strip_ansi(chk_err or chk_out) or "singbox_config_invalid"}, 1)

    # Write state file BEFORE starting so even a slow pkexec authentication is tracked
    links.write_private_json(active_path, {
        "profileId": profile_id,
        "pid": None,
        "iface": iface_name,
        "starting": True,
        "startedAt": time.time(),
    })

    argv = [singbox, "run", "-c", run_cfg]
    if not _singbox_has_caps(singbox):
        pkexec = shutil.which("pkexec")
        if pkexec:
            argv = [pkexec] + argv

    try:
        log_fh = open(log_path, "wb")
    except OSError as exc:
        try:
            os.unlink(active_path)
        except OSError:
            pass
        emit({"ok": False, "error": str(exc)}, 1)

    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        log_fh.close()
        try:
            os.unlink(active_path)
        except OSError:
            pass
        emit({"ok": False, "error": str(exc)}, 1)
    finally:
        log_fh.close()

    # Wait for either early failure or sing-box PID/interface startup
    using_pkexec = argv[0].endswith("pkexec")
    sb_pid = None
    deadline = time.monotonic() + (60.0 if using_pkexec else 3.0)
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            detail = ""
            try:
                lines = [strip_ansi(ln) for ln in read_text(log_path).splitlines() if strip_ansi(ln)]
                if lines:
                    detail = lines[-1]
            except OSError:
                pass
            if _find_singbox_pid() is None:
                for p in (active_path, run_cfg):
                    try:
                        if os.path.exists(p):
                            os.unlink(p)
                    except OSError:
                        pass
            if using_pkexec and rc in (126, 127):
                emit({"ok": False, "error": "auth_cancelled"}, 1)
            emit({"ok": False, "error": detail or f"singbox_exited_{rc}"}, 1)
        sb_pid = _find_singbox_pid(proc.pid if not using_pkexec else None)
        if sb_pid and os.path.isdir(os.path.join("/sys/class/net", iface_name)):
            break
        time.sleep(0.2)

    sb_pid = sb_pid or _find_singbox_pid(proc.pid if not using_pkexec else None)
    if not sb_pid:
        # Leave singbox_active.json intact if pkexec is still open; only fail with timeout
        emit({"ok": False, "error": "singbox_start_timeout"}, 1)

    links.write_private_json(active_path, {
        "profileId": profile_id,
        "pid": sb_pid,
        "iface": iface_name,
        "starting": False,
    })
    emit({"ok": True, "pid": sb_pid, "iface": iface_name})


def cmd_import_links(data_dir: str, display_name: str, raw_payload: str) -> None:
    if not data_dir:
        emit({"ok": False, "error": "missing_data_dir"}, 1)
    uris = links.extract_uris_from_payload(raw_payload)
    if not uris:
        emit({"ok": False, "error": "no_valid_links"}, 1)

    saved = _load_link_profiles(data_dir)
    by_id = {str(p["id"]): p for p in saved if isinstance(p, dict) and p.get("id")}
    order = [str(p["id"]) for p in saved if isinstance(p, dict) and p.get("id")]

    added_links = 0
    added_wg = 0
    unsupported_reason = ""
    custom_name = (display_name or "").strip()

    for uri in uris:
        parsed = links.parse_single_uri(uri)
        if not parsed:
            continue
        if parsed.get("unsupported"):
            if not unsupported_reason:
                unsupported_reason = str(parsed["unsupported"])
            continue
        if parsed.get("protocol") == "wireguard_uri" and parsed.get("wgConf"):
            # Import wireguard:// link directly into NetworkManager
            nmcli = shutil.which("nmcli")
            if nmcli:
                nm_label = custom_name if (custom_name and len(uris) == 1) else parsed["name"]
                tmp_dir = tempfile.mkdtemp(prefix="serpantinum-wg-")
                os.chmod(tmp_dir, 0o700)
                tmp_path = os.path.join(tmp_dir, sanitize_wg_iface_name(nm_label) + ".conf")
                try:
                    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(parsed["wgConf"])
                    c, out, _ = run_cmd([nmcli, "connection", "import", "type", "wireguard", "file", tmp_path], timeout=15.0)
                    if c == 0:
                        m_u = re.search(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", out, re.I)
                        if m_u:
                            uuid = m_u.group(1)
                            mod_args = [nmcli, "connection", "modify", "uuid", uuid, "connection.autoconnect", "no"]
                            if nm_label:
                                mod_args.extend(["connection.id", nm_label])
                            run_cmd(mod_args, timeout=5.0)
                        added_wg += 1
                finally:
                    try:
                        if os.path.exists(tmp_path):
                            os.unlink(tmp_path)
                        os.rmdir(tmp_dir)
                    except OSError:
                        pass
            continue

        pid = links.profile_id_for_uri(uri)
        entry = {
            "id": pid,
            "name": custom_name if (custom_name and len(uris) == 1) else parsed["name"],
            "protocol": parsed["protocol"],
            "detail": parsed["detail"],
            "countryCode": parsed["countryCode"],
            "outbound": parsed["outbound"],
        }
        if pid not in by_id:
            order.append(pid)
        by_id[pid] = entry
        added_links += 1

    if added_links == 0 and added_wg == 0:
        if unsupported_reason:
            emit({"ok": False, "error": unsupported_reason}, 1)
        emit({"ok": False, "error": "no_valid_links"}, 1)

    if added_links > 0:
        store_path = os.path.join(os.path.abspath(data_dir), "link_profiles.json")
        links.write_private_json(store_path, [by_id[k] for k in order if k in by_id])

    emit({
        "ok": True,
        "added": added_links + added_wg,
        "addedLinks": added_links,
        "addedWireguard": added_wg,
        "singboxInstalled": shutil.which("sing-box") is not None,
    })


# ---------------------------------------------------------------------------
# Commands: status, stats, ping, connect, disconnect
# ---------------------------------------------------------------------------
def cmd_status(data_dir: str = "") -> None:
    nm_profiles, nm_ifaces = scan_networkmanager()
    profiles = []
    profiles.extend(nm_profiles)
    profiles.extend(scan_wireguard(nm_ifaces))
    profiles.extend(scan_tailscale())
    profiles.extend(scan_mullvad())
    profiles.extend(scan_openvpn())
    profiles.extend(scan_singbox())
    profiles.extend(scan_link_profiles(data_dir))

    active = None
    for p in profiles:
        if p.get("active"):
            active = p
            break
    if active is None:
        for p in profiles:
            if p.get("connected"):
                active = p
                break

    iface = pick_default_iface(active.get("iface", "") if active else "")
    stats = read_iface_stats(iface) if iface else {"rxBytes": 0, "txBytes": 0}

    emit({
        "ok": True,
        "profiles": profiles,
        "active": active,
        "connected": active is not None,
        "iface": iface,
        "rxBytes": stats.get("rxBytes", 0),
        "txBytes": stats.get("txBytes", 0),
        "singboxInstalled": shutil.which("sing-box") is not None,
    })


def cmd_stats(iface: str) -> None:
    emit(read_iface_stats(iface))


def cmd_ping(host: str, iface: str = "") -> None:
    ping_bin = shutil.which("ping")
    if not ping_bin:
        emit({"ok": False, "error": "no_ping"}, 1)
    host = (host or "1.1.1.1").strip()
    if not SAFE_HOST_RE.match(host):
        host = "1.1.1.1"

    argv = [ping_bin, "-n", "-c", "1", "-W", "2"]
    if iface and SAFE_IFACE_RE.match(iface) and os.path.isdir(os.path.join("/sys/class/net", iface)):
        argv.extend(["-I", iface])
    argv.append(host)

    code, out, _ = run_cmd(argv, timeout=3.5)
    if code != 0 and "-I" in argv:
        # Retry without interface binding (some TUN setups route via fwmark/table)
        code, out, _ = run_cmd([ping_bin, "-n", "-c", "1", "-W", "2", host], timeout=3.5)

    if code != 0:
        emit({"ok": False, "ms": -1})

    m = re.search(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", out, re.I)
    if not m:
        emit({"ok": False, "ms": -1})
    emit({"ok": True, "ms": round(float(m.group(1)), 1)})


def _run_privileged(argv: list, timeout: float = 25.0) -> tuple:
    if os.geteuid() == 0:
        return run_cmd(argv, timeout=timeout)
    pkexec = shutil.which("pkexec")
    if pkexec:
        return run_cmd([pkexec] + argv, timeout=timeout)
    return run_cmd(argv, timeout=timeout)


def cmd_toggle_profile(action: str, profile_id: str, data_dir: str = "") -> None:
    if not profile_id or ":" not in profile_id:
        emit({"ok": False, "error": "invalid_profile"}, 1)

    kind, rest = profile_id.split(":", 1)

    if kind == "link":
        _toggle_link_profile(action, profile_id, data_dir)
        return

    if kind == "nm":
        nmcli = shutil.which("nmcli")
        if not nmcli:
            emit({"ok": False, "error": "nmcli_missing"}, 1)
        sub = "up" if action == "connect" else "down"
        code, out, err = run_cmd([nmcli, "con", sub, "uuid", rest], timeout=25.0)
        if code == 0:
            emit({"ok": True})
        emit({"ok": False, "error": (err or out or "nmcli_failed").strip()}, 1)

    if kind == "wg":
        if not SAFE_IFACE_RE.match(rest):
            emit({"ok": False, "error": "invalid_iface"}, 1)
        wg_quick = shutil.which("wg-quick")
        if not wg_quick:
            emit({"ok": False, "error": "wg_quick_missing"}, 1)
        sub = "up" if action == "connect" else "down"
        code, out, err = _run_privileged([wg_quick, sub, rest], timeout=25.0)
        if code == 0:
            emit({"ok": True})
        emit({"ok": False, "error": (err or out or "wg_quick_failed").strip()}, 1)

    if kind == "tailscale":
        ts = shutil.which("tailscale")
        if not ts:
            emit({"ok": False, "error": "tailscale_missing"}, 1)
        if rest == "main":
            argv = [ts, "up"] if action == "connect" else [ts, "down"]
        elif rest.startswith("exit:"):
            target = rest.split(":", 1)[1]
            if action == "connect":
                if not SAFE_HOST_RE.match(target):
                    emit({"ok": False, "error": "invalid_exit_node"}, 1)
                run_cmd([ts, "up"], timeout=10.0)
                argv = [ts, "set", f"--exit-node={target}"]
            else:
                argv = [ts, "set", "--exit-node="]
        else:
            emit({"ok": False, "error": "invalid_profile"}, 1)

        code, out, err = run_cmd(argv, timeout=20.0)
        if code != 0 and ("permission" in (err + out).lower() or "access denied" in (err + out).lower()):
            code, out, err = _run_privileged(argv, timeout=25.0)
        if code == 0:
            emit({"ok": True})
        emit({"ok": False, "error": (err or out or "tailscale_failed").strip()}, 1)

    if kind == "mullvad":
        mv = shutil.which("mullvad")
        if not mv:
            emit({"ok": False, "error": "mullvad_missing"}, 1)
        sub = "connect" if action == "connect" else "disconnect"
        code, out, err = run_cmd([mv, sub], timeout=15.0)
        if code == 0:
            emit({"ok": True})
        emit({"ok": False, "error": (err or out or "mullvad_failed").strip()}, 1)

    if kind == "ovpn":
        if not SAFE_NAME_RE.match(rest) or not rest.endswith(".service"):
            emit({"ok": False, "error": "invalid_unit"}, 1)
        systemctl = shutil.which("systemctl")
        if not systemctl:
            emit({"ok": False, "error": "systemctl_missing"}, 1)
        sub = "start" if action == "connect" else "stop"
        code, out, err = _run_privileged([systemctl, sub, rest], timeout=25.0)
        if code == 0:
            emit({"ok": True})
        emit({"ok": False, "error": (err or out or "systemctl_failed").strip()}, 1)

    if kind == "singbox":
        if ":" not in rest:
            emit({"ok": False, "error": "invalid_unit"}, 1)
        scope_tag, unit = rest.split(":", 1)
        if scope_tag not in ("user", "sys") or not SAFE_NAME_RE.match(unit) or not unit.endswith(".service"):
            emit({"ok": False, "error": "invalid_unit"}, 1)
        systemctl = shutil.which("systemctl")
        if not systemctl:
            emit({"ok": False, "error": "systemctl_missing"}, 1)
        sub = "start" if action == "connect" else "stop"
        if scope_tag == "user":
            code, out, err = run_cmd([systemctl, "--user", sub, unit], timeout=15.0)
        else:
            code, out, err = _run_privileged([systemctl, sub, unit], timeout=25.0)
        if code == 0:
            emit({"ok": True})
        emit({"ok": False, "error": (err or out or "systemctl_failed").strip()}, 1)

    emit({"ok": False, "error": "unknown_provider"}, 1)


# ---------------------------------------------------------------------------
# Profile management: scan local config files, import (.conf / .ovpn), delete
# ---------------------------------------------------------------------------
def detect_config_type(content: str, filename: str = "") -> str:
    low_name = (filename or "").lower()
    if low_name.endswith(".ovpn"):
        return "openvpn"
    has_wg_iface = bool(re.search(r"^\s*\[Interface\]\s*$", content, re.M | re.I))
    has_wg_peer = bool(re.search(r"^\s*\[Peer\]\s*$", content, re.M | re.I))
    if has_wg_iface and has_wg_peer:
        return "wireguard"
    if re.search(r"^\s*(remote\s+\S+|client\s*$|dev\s+tun|<ca>|<cert>)", content, re.M | re.I):
        return "openvpn"
    if has_wg_iface:
        return "wireguard"
    return ""


def sanitize_wg_iface_name(raw: str) -> str:
    stem = os.path.splitext(os.path.basename((raw or "").strip()))[0]
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", stem).strip("-_")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = "wg-" + cleaned.lstrip("-_")
    return cleaned[:15] if cleaned else "wg0"


def _clean_config_text(raw: str) -> str:
    text = (raw or "").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    return text.strip() + "\n"


def _import_via_nmcli(cfg_type: str, raw_content: str, display_name: str, source_name: str = "") -> None:
    nmcli = shutil.which("nmcli")
    if not nmcli:
        emit({"ok": False, "error": "nmcli_missing"}, 1)

    content = _clean_config_text(raw_content)
    if not cfg_type:
        cfg_type = detect_config_type(content, source_name)
    if cfg_type not in ("wireguard", "openvpn"):
        emit({"ok": False, "error": "unknown_format"}, 1)

    base_label = (display_name or "").strip() or os.path.splitext(os.path.basename(source_name or ""))[0] or ("wg0" if cfg_type == "wireguard" else "openvpn")
    if cfg_type == "wireguard":
        fname = sanitize_wg_iface_name(base_label) + ".conf"
    else:
        safe_ovpn = re.sub(r"[^A-Za-z0-9_.-]+", "-", base_label).strip(".-") or "vpn"
        fname = safe_ovpn[:48] + ".ovpn"

    tmp_dir = tempfile.mkdtemp(prefix="serpantinum-vpn-")
    os.chmod(tmp_dir, 0o700)
    tmp_path = os.path.join(tmp_dir, fname)
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)

        code, out, err = run_cmd([nmcli, "connection", "import", "type", cfg_type, "file", tmp_path], timeout=15.0)
        combined = (err or out or "").strip()
        if code != 0:
            low_err = combined.lower()
            if cfg_type == "openvpn" and ("plugin" in low_err or "service" in low_err or "not supported" in low_err or "не поддерживается" in low_err):
                emit({"ok": False, "error": "nm_openvpn_missing"}, 1)
            emit({"ok": False, "error": combined or "import_failed"}, 1)

        # Extract imported UUID, disable autoconnect so NM never auto-starts VPN on boot,
        # and rename connection.id if user specified a friendly display name
        m_uuid = re.search(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", out, re.I)
        uuid = m_uuid.group(1) if m_uuid else ""
        friendly = (display_name or "").strip()
        if uuid:
            mod_args = [nmcli, "connection", "modify", "uuid", uuid, "connection.autoconnect", "no"]
            if friendly:
                mod_args.extend(["connection.id", friendly])
            run_cmd(mod_args, timeout=5.0)

        emit({"ok": True, "type": cfg_type, "uuid": uuid, "name": friendly or base_label})
    finally:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            os.rmdir(tmp_dir)
        except OSError:
            pass


def cmd_import_file(raw_path: str, display_name: str = "") -> None:
    path = os.path.expanduser((raw_path or "").strip().strip("'\""))
    if not path or not os.path.isfile(path):
        emit({"ok": False, "error": "file_not_found"}, 1)
    try:
        if os.path.getsize(path) > 512 * 1024:
            emit({"ok": False, "error": "file_too_large"}, 1)
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            content = fh.read()
    except OSError as exc:
        emit({"ok": False, "error": str(exc)}, 1)

    cfg_type = detect_config_type(content, path)
    _import_via_nmcli(cfg_type, content, display_name, os.path.basename(path))


def cmd_import_text(display_name: str, raw_content: str) -> None:
    if not raw_content or not raw_content.strip():
        emit({"ok": False, "error": "empty_config"}, 1)
    if len(raw_content) > 512 * 1024:
        emit({"ok": False, "error": "file_too_large"}, 1)
    cfg_type = detect_config_type(raw_content, "")
    _import_via_nmcli(cfg_type, raw_content, display_name, "")


def cmd_scan_configs() -> None:
    """Discover .conf (WireGuard) and .ovpn files in standard user folders (non-recursive)."""
    home = os.path.expanduser("~")
    dirs = [
        os.path.join(home, "Downloads"),
        os.path.join(home, "Загрузки"),
        os.path.join(home, "Desktop"),
        os.path.join(home, "Documents"),
        os.path.join(home, "VPN"),
        os.path.join(home, "vpn"),
        home,
    ]
    found = []
    seen = set()
    for d in dirs:
        if not os.path.isdir(d):
            continue
        try:
            entries = sorted(os.listdir(d))
        except OSError:
            continue
        for fn in entries:
            low = fn.lower()
            if not (low.endswith(".conf") or low.endswith(".ovpn")):
                continue
            full = os.path.realpath(os.path.join(d, fn))
            if full in seen or not os.path.isfile(full):
                continue
            try:
                if os.path.getsize(full) > 256 * 1024:
                    continue
                with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                    sample = fh.read(8192)
            except OSError:
                continue
            ctype = detect_config_type(sample, fn)
            if ctype not in ("wireguard", "openvpn"):
                continue
            seen.add(full)
            found.append({
                "path": full,
                "name": fn,
                "type": ctype,
            })
            if len(found) >= 12:
                break
        if len(found) >= 12:
            break
    emit({"ok": True, "files": found})


def cmd_delete_profile(profile_id: str, data_dir: str = "") -> None:
    if profile_id and profile_id.startswith("link:"):
        if not data_dir:
            emit({"ok": False, "error": "missing_data_dir"}, 1)
        active = _load_active_link(data_dir)
        if active.get("profileId") == profile_id:
            ok_stop, stop_err = _stop_managed_singbox(data_dir)
            if not ok_stop:
                emit({"ok": False, "error": stop_err or "stop_failed"}, 1)
        saved = [p for p in _load_link_profiles(data_dir) if p.get("id") != profile_id]
        store_path = os.path.join(os.path.abspath(data_dir), "link_profiles.json")
        links.write_private_json(store_path, saved)
        emit({"ok": True})

    if not profile_id or not profile_id.startswith("nm:"):
        emit({"ok": False, "error": "delete_nm_only"}, 1)
    uuid = profile_id.split(":", 1)[1]
    nmcli = shutil.which("nmcli")
    if not nmcli:
        emit({"ok": False, "error": "nmcli_missing"}, 1)
    code, out, err = run_cmd([nmcli, "connection", "delete", "uuid", uuid], timeout=10.0)
    if code == 0:
        emit({"ok": True})
    emit({"ok": False, "error": (err or out or "delete_failed").strip()}, 1)


def main() -> None:
    if len(sys.argv) < 2:
        emit({"ok": False, "error": "missing_command"}, 1)

    cmd = sys.argv[1]
    if cmd == "status":
        data_dir = sys.argv[2] if len(sys.argv) >= 3 else ""
        cmd_status(data_dir)
    elif cmd == "stats" and len(sys.argv) >= 3:
        cmd_stats(sys.argv[2])
    elif cmd == "ping":
        host = sys.argv[2] if len(sys.argv) >= 3 else "1.1.1.1"
        iface = sys.argv[3] if len(sys.argv) >= 4 else ""
        cmd_ping(host, iface)
    elif cmd in ("connect", "disconnect") and len(sys.argv) >= 3:
        data_dir = sys.argv[3] if len(sys.argv) >= 4 else ""
        cmd_toggle_profile(cmd, sys.argv[2], data_dir)
    elif cmd == "scan-configs":
        cmd_scan_configs()
    elif cmd == "import-file" and len(sys.argv) >= 3:
        name = sys.argv[3] if len(sys.argv) >= 4 else ""
        cmd_import_file(sys.argv[2], name)
    elif cmd == "import-text" and len(sys.argv) >= 3:
        if len(sys.argv) >= 4 and sys.argv[3] != "--stdin":
            cmd_import_text(sys.argv[2], sys.argv[3])
        else:
            cmd_import_text(sys.argv[2], read_stdin_payload())
    elif cmd == "import-links" and len(sys.argv) >= 4:
        if len(sys.argv) >= 5 and sys.argv[4] != "--stdin":
            cmd_import_links(sys.argv[2], sys.argv[3], sys.argv[4])
        else:
            cmd_import_links(sys.argv[2], sys.argv[3], read_stdin_payload())
    elif cmd == "delete" and len(sys.argv) >= 3:
        data_dir = sys.argv[3] if len(sys.argv) >= 4 else ""
        cmd_delete_profile(sys.argv[2], data_dir)
    else:
        emit({"ok": False, "error": "invalid_arguments"}, 1)


if __name__ == "__main__":
    main()
