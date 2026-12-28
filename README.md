# VPN hub for Serpantinum

A unified VPN toggle and live tunnel monitor for the [Serpantinum](https://github.com/ilyamiro/serpantinum) desktop shell.

## Supported VPN providers

- **NetworkManager VPN & WireGuard** (`nmcli`)
- **WireGuard** (`wg-quick` / `wg-quick@*.service` / kernel `wireguard` interfaces)
- **Tailscale** (`tailscale` main toggle + 1-click Exit Node switching)
- **Mullvad VPN** (`mullvad` status, relay location, connect/disconnect)
- **OpenVPN** (`openvpn-client@*.service` / `openvpn@*.service`)
- **sing-box** (`sing-box.service` / `sing-box@*.service`, both user and system systemd units)

## Features

- **Top bar module (`pill` & `icon` variants):**
  - Shows connection status, country flag/code, and optional live download speed.
  - Hover tooltip displays active profile, country, public IP, latency (ping), and live download/upload speed.
  - **Left click:** open profile picker popup.
  - **Middle click:** toggle the active / last-used VPN profile.
  - **Right click:** refresh status, IP, and ping.
- **Anchored popup:**
  - 1-click switching between any detected profiles across all providers.
  - **Built-in profile setup (`+` button):**
    - **Paste Link (Happ / v2rayN style):** paste `vless://` (including Reality), `vmess://`, `trojan://`, `ss://`, `hy2://` / `hysteria2://`, `tuic://`, `wireguard://`, or an `https://` / `happ://add/...` subscription URL (auto-decodes base64 subscriptions, detects country flags, stores profiles with `0600` permissions inside the plugin's private data directory, and routes system traffic via `sing-box` TUN). Note: disconnect active link (`sing-box`) profiles before disabling or removing the plugin so the tunnel does not keep running in the background.
    - **From file / Paste config:** import WireGuard (`.conf`) or OpenVPN (`.ovpn`) configs into NetworkManager via `nmcli`, or pick auto-discovered files in `~/Downloads` & home folder. Delete profiles with 2-click confirmation.
  - Public IP & country display with 1-click copy, tunnel latency (ping), and live RX/TX traffic counters from `/sys/class/net/<iface>/statistics/`.
- **Drop notification:** sends a desktop notification if an active VPN disconnects unexpectedly (not triggered on manual disconnect).
- **Event-driven link watcher:** listens to `ip -o monitor link` for instant connect/drop detection with zero idle background polling.

## Hotkey IPC

Bind a compositor shortcut (e.g. Hyprland `bind`) to control VPN Hub from your keyboard:

```bash
# Toggle active or last-used VPN profile
serpantinum plugin ipc eclipsefatima.vpn-hub toggle

# Connect a specific profile by name or ID
serpantinum plugin ipc eclipsefatima.vpn-hub connect "My VPN"

# Disconnect active VPN
serpantinum plugin ipc eclipsefatima.vpn-hub disconnect

# Query JSON status
serpantinum plugin ipc eclipsefatima.vpn-hub status
```

## Permissions

- `exec`: monitors kernel tunnel interfaces (`ip -o monitor link`), reads/toggles installed VPN providers (`vpn_backend.py`), measures latency (`ping`), and copies the public IP (`wl-copy`).
- `network`: optional lookup of public IP and country code on VPN state change (can be disabled in plugin settings).

## License

MIT
