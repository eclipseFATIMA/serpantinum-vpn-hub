.pragma library

function countryFlag(code) {
    var cc = String(code || "").trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(cc)) return "";
    var base = 0x1F1E6;
    var first = base + (cc.charCodeAt(0) - 65);
    var second = base + (cc.charCodeAt(1) - 65);
    return String.fromCodePoint(first, second);
}

function formatSpeed(bytesPerSec) {
    var b = Number(bytesPerSec) || 0;
    if (b < 0) b = 0;
    if (b < 1024) return Math.round(b) + " B/s";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB/s";
    if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(1) + " MB/s";
    return (b / (1024 * 1024 * 1024)).toFixed(2) + " GB/s";
}

function formatBytes(bytes) {
    var b = Number(bytes) || 0;
    if (b < 0) b = 0;
    if (b < 1024) return Math.round(b) + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
    if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(1) + " MB";
    return (b / (1024 * 1024 * 1024)).toFixed(2) + " GB";
}

function formatPing(ms) {
    var v = Number(ms);
    if (isNaN(v) || v < 0) return "—";
    if (v < 10) return v.toFixed(1) + " ms";
    return Math.round(v) + " ms";
}

function pingColor(theme, ms) {
    if (!theme) return "#89b4fa";
    var v = Number(ms);
    if (isNaN(v) || v < 0) return theme.subtext0;
    if (v <= 70) return theme.green;
    if (v <= 150) return theme.blue;
    if (v <= 260) return theme.peach;
    return theme.red;
}

function providerIcon(provider) {
    var p = String(provider || "").toLowerCase();
    if (p === "wireguard") return "󰦝";
    if (p === "tailscale") return "󱗼";
    if (p === "mullvad") return "󰒍";
    if (p === "openvpn") return "󰌾";
    if (p === "sing-box") return "󰀻";
    return "󰖂";
}

function providerLabel(provider) {
    var p = String(provider || "").toLowerCase();
    if (p === "wireguard") return "WireGuard";
    if (p === "tailscale") return "Tailscale";
    if (p === "mullvad") return "Mullvad";
    if (p === "openvpn") return "OpenVPN";
    if (p === "sing-box") return "sing-box";
    return "NetworkManager";
}

function sanitizePingHost(raw) {
    var s = String(raw || "").trim();
    if (/^[A-Za-z0-9][A-Za-z0-9.:-]{0,127}$/.test(s)) return s;
    return "1.1.1.1";
}
