import QtQuick
import Quickshell.Io
import qs.sdk
import "VpnHelpers.js" as Vpn

PluginMain {
    id: root

    readonly property bool canExec: !!(plugin && plugin.permissions && plugin.permissions.has("exec"))
    readonly property bool canNetwork: !!(plugin && plugin.permissions && plugin.permissions.has("network"))

    readonly property bool lookupPublicIp: plugin ? !!plugin.setting("lookupPublicIp", true) : true
    readonly property bool notifyOnDrop: plugin ? !!plugin.setting("notifyOnDrop", true) : true
    readonly property bool showSpeedInBar: plugin ? !!plugin.setting("showSpeedInBar", false) : false
    readonly property bool showIpInTooltip: plugin ? !!plugin.setting("showIpInTooltip", true) : true
    readonly property string pingHost: plugin ? Vpn.sanitizePingHost(plugin.setting("pingHost", "1.1.1.1")) : "1.1.1.1"

    readonly property string backendPath: plugin ? (plugin.path + "/vpn_backend.py") : ""

    // Connection & profiles state
    property var profiles: []
    property var activeProfile: null
    property bool connected: false
    property bool loading: true
    property bool busy: false
    property string busyProfileId: ""
    property string activeIface: ""
    property string lastProfileId: ""
    property string errorText: ""
    property string actionError: ""
    property bool popupOpen: false
    property var localConfigFiles: []
    property bool importing: false
    property string importError: ""
    property bool singboxInstalled: false

    // External IP & geo state
    property string publicIp: ""
    property string countryCode: ""
    property string countryName: ""
    property string cityName: ""
    property bool ipLoading: false
    property bool ipCopied: false

    // Latency & live traffic
    property real pingMs: -1
    property real rxSpeed: 0
    property real txSpeed: 0
    property double rxTotal: 0
    property double txTotal: 0

    // Internal tracking
    property double _lastRxBytes: -1
    property double _lastTxBytes: -1
    property double _lastStatsMs: 0
    property double _sessionRxBase: -1
    property double _sessionTxBase: -1
    property bool _wasConnected: false
    property string _lastActiveId: ""
    property string _lastActiveName: ""
    property bool _initialized: false
    property bool _userToggling: false
    property bool _statusInFlight: false
    property bool _ipInitialFetched: false
    property bool _unloaded: false
    property var _life: ({ alive: true })
    property string _stdinPayload: ""
    property var _stdinCallback: null

    readonly property string effectiveCountryCode: {
        if (activeProfile && activeProfile.countryCode) return String(activeProfile.countryCode).toUpperCase();
        return countryCode;
    }

    readonly property string effectiveCountryName: {
        if (activeProfile && activeProfile.countryName) return String(activeProfile.countryName);
        return countryName;
    }

    readonly property string effectiveFlag: Vpn.countryFlag(effectiveCountryCode)

    function _t(key, fallback) {
        return plugin ? plugin.t(key, fallback) : fallback;
    }

    function setPopupOpen(open) {
        var next = !!open;
        if (popupOpen !== next) popupOpen = next;
        if (next) {
            actionError = "";
            refreshStatus();
            if (canExec) measurePing();
            if (lookupPublicIp && canNetwork && publicIp === "") fetchPublicIp();
        }
    }

    function copyText(text) {
        if (!text || !plugin || !canExec) return false;
        plugin.exec(["wl-copy", "--", String(text)], null);
        ipCopied = true;
        ipCopiedTimer.restart();
        return true;
    }

    function _resetTraffic() {
        rxSpeed = 0;
        txSpeed = 0;
        rxTotal = 0;
        txTotal = 0;
        _lastRxBytes = -1;
        _lastTxBytes = -1;
        _lastStatsMs = 0;
        _sessionRxBase = -1;
        _sessionTxBase = -1;
    }

    function _updateTrafficSample(rxBytes, txBytes) {
        var now = Date.now();
        var rx = Number(rxBytes) || 0;
        var tx = Number(txBytes) || 0;
        if (_sessionRxBase < 0 || rx < _sessionRxBase) _sessionRxBase = rx;
        if (_sessionTxBase < 0 || tx < _sessionTxBase) _sessionTxBase = tx;
        rxTotal = Math.max(0, rx - _sessionRxBase);
        txTotal = Math.max(0, tx - _sessionTxBase);

        if (_lastRxBytes >= 0 && _lastStatsMs > 0) {
            var dt = (now - _lastStatsMs) / 1000.0;
            if (dt > 0.2) {
                rxSpeed = rx >= _lastRxBytes ? ((rx - _lastRxBytes) / dt) : 0;
                txSpeed = tx >= _lastTxBytes ? ((tx - _lastTxBytes) / dt) : 0;
            }
        }
        _lastRxBytes = rx;
        _lastTxBytes = tx;
        _lastStatsMs = now;
    }

    function refreshNow() {
        actionError = "";
        refreshStatus();
        if (lookupPublicIp && canNetwork) fetchPublicIp();
        if (canExec) measurePing();
    }

    function refreshStatus() {
        if (!plugin || !canExec) {
            loading = false;
            profiles = [];
            activeProfile = null;
            connected = false;
            activeIface = "";
            pingMs = -1;
            _resetTraffic();
            errorText = _t("error.noExec", "Command execution permission is required.");
            return;
        }
        if (_statusInFlight) return;
        _statusInFlight = true;
        errorText = "";

        var guard = _life;
        plugin.exec(["python3", backendPath, "status", plugin.dataDir], function (code, stdout) {
            if (!guard.alive) return;
            _statusInFlight = false;
            loading = false;
            if (code !== 0 || !stdout || stdout.trim() === "") return;

            var data = null;
            try { data = JSON.parse(stdout); } catch (e) { return; }
            if (!data || !data.ok) return;

            singboxInstalled = !!data.singboxInstalled;

            var list = Array.isArray(data.profiles) ? data.profiles : [];
            list.sort(function (a, b) {
                var aAct = a.active ? 0 : 1;
                var bAct = b.active ? 0 : 1;
                if (aAct !== bAct) return aAct - bAct;
                return String(a.name || "").localeCompare(String(b.name || ""));
            });

            var nextConnected = !!data.connected;
            var nextActive = data.active || null;
            var nextActiveId = nextActive ? String(nextActive.id || "") : "";
            var nextActiveName = nextActive ? String(nextActive.name || "") : "";
            var nextIface = String(data.iface || "");

            // Detect unexpected VPN drop (never while a user toggle/disconnect is in flight)
            if (_initialized && _wasConnected && !nextConnected && !_userToggling && !busy && notifyOnDrop && plugin) {
                var title = _t("notif.droppedTitle", "VPN disconnected");
                var body = _t("notif.droppedBody", "{name} disconnected unexpectedly.").replace("{name}", _lastActiveName || "VPN");
                plugin.notify(title, body, { icon: "network-vpn-disconnected" });
            }

            var stateChanged = !_initialized || (_wasConnected !== nextConnected) || (_lastActiveId !== nextActiveId);

            profiles = list;
            activeProfile = nextActive;
            connected = nextConnected;
            activeIface = nextIface;

            if (nextConnected && nextActiveId !== "") {
                lastProfileId = nextActiveId;
                if (plugin) plugin.setSetting("_lastProfileId", nextActiveId);
            }

            if (!nextConnected) {
                _resetTraffic();
                if (stateChanged) pingMs = -1;
            } else if (nextIface !== "") {
                if (stateChanged) _resetTraffic();
                _updateTrafficSample(data.rxBytes, data.txBytes);
            }

            _wasConnected = nextConnected;
            _lastActiveId = nextActiveId;
            _lastActiveName = nextActiveName;
            _initialized = true;

            if (stateChanged) {
                if (lookupPublicIp && canNetwork) {
                    if (!_ipInitialFetched) {
                        _ipInitialFetched = true;
                        fetchPublicIp();
                    } else {
                        ipSettleTimer.restart();
                    }
                }
                if (nextConnected) {
                    pingSettleTimer.restart();
                }
            }
        });
    }

    function pollTrafficStats() {
        if (!plugin || !canExec || !connected || activeIface === "") return;
        var guard = _life;
        var iface = activeIface;
        plugin.exec(["python3", backendPath, "stats", iface], function (code, stdout) {
            if (!guard.alive || code !== 0 || !stdout) return;
            var res = null;
            try { res = JSON.parse(stdout); } catch (e) { return; }
            if (!res || !res.ok || !res.up) {
                statusDebounceTimer.restart();
                return;
            }
            _updateTrafficSample(res.rxBytes, res.txBytes);
        });
    }

    function measurePing() {
        if (!plugin || !canExec) return;
        var guard = _life;
        var argv = ["python3", backendPath, "ping", pingHost];
        if (connected && activeIface !== "") argv.push(activeIface);
        plugin.exec(argv, function (code, stdout) {
            if (!guard.alive) return;
            if (code !== 0 || !stdout) {
                pingMs = -1;
                return;
            }
            var res = null;
            try { res = JSON.parse(stdout); } catch (e) { return; }
            pingMs = (res && res.ok && typeof res.ms === "number") ? res.ms : -1;
        });
    }

    function fetchPublicIp() {
        if (!plugin || !canNetwork || !lookupPublicIp) {
            publicIp = "";
            countryCode = "";
            countryName = "";
            cityName = "";
            ipLoading = false;
            return;
        }
        // Clear previous IP/country first so stale values never remain if both services fail
        publicIp = "";
        countryCode = "";
        countryName = "";
        cityName = "";
        ipLoading = true;
        var guard = _life;
        plugin.fetch("https://ipwho.is/", { timeout: 8000 }, function (status, text, json) {
            if (!guard.alive) return;
            if (status >= 200 && status < 300 && json && json.success !== false && json.ip) {
                ipLoading = false;
                publicIp = String(json.ip || "");
                countryCode = String(json.country_code || "").toUpperCase();
                countryName = String(json.country || "");
                cityName = String(json.city || "");
                return;
            }
            // Fallback to ipapi.co
            plugin.fetch("https://ipapi.co/json/", { timeout: 8000 }, function (s2, t2, j2) {
                if (!guard.alive) return;
                ipLoading = false;
                if (s2 >= 200 && s2 < 300 && j2 && j2.ip) {
                    publicIp = String(j2.ip || "");
                    countryCode = String(j2.country_code || "").toUpperCase();
                    countryName = String(j2.country_name || "");
                    cityName = String(j2.city || "");
                }
            });
        });
    }

    function _markUserToggle() {
        _userToggling = true;
        userToggleResetTimer.restart();
    }

    function connectProfile(profileId) {
        if (!plugin || !canExec || !profileId || busy) return false;
        actionError = "";
        _markUserToggle();

        // If another profile is active, disconnect it first before switching
        if (connected && activeProfile && activeProfile.id !== profileId) {
            var oldId = activeProfile.id;
            // For Tailscale exit node switching, no need to tear down Tailscale first
            var sameTailscale = (oldId.indexOf("tailscale:") === 0 && profileId.indexOf("tailscale:") === 0);
            if (!sameTailscale) {
                busy = true;
                busyProfileId = profileId;
                var g1 = _life;
                plugin.exec(["python3", backendPath, "disconnect", oldId, plugin.dataDir], function (code, stdout) {
                    if (!g1.alive) return;
                    if (code !== 0) {
                        busy = false;
                        busyProfileId = "";
                        _markUserToggle();
                        _setActionErrorFromOutput(stdout);
                        statusDebounceTimer.restart();
                        return;
                    }
                    _execProfileAction("connect", profileId);
                });
                return true;
            }
        }
        busy = true;
        busyProfileId = profileId;
        _execProfileAction("connect", profileId);
        return true;
    }

    function disconnectProfile(profileId) {
        var targetId = profileId || (activeProfile ? activeProfile.id : "");
        if (!plugin || !canExec || !targetId || busy) return false;
        actionError = "";
        _markUserToggle();
        busy = true;
        busyProfileId = targetId;
        _execProfileAction("disconnect", targetId);
        return true;
    }

    function _setActionErrorFromOutput(stdout) {
        var errMsg = "";
        try {
            var parsed = JSON.parse(stdout);
            if (parsed && parsed.error) errMsg = String(parsed.error);
        } catch (e) {}
        if (errMsg === "singbox_missing") {
            singboxInstalled = false;
            actionError = _t("error.singboxMissing", "Install sing-box from your package manager to connect VLESS / Trojan / Shadowsocks / Hysteria2 links.");
        } else if (errMsg === "auth_cancelled") {
            actionError = _t("error.authCancelled", "Authentication cancelled.");
        } else if (errMsg === "stop_failed") {
            actionError = _t("error.stopFailed", "Could not stop sing-box tunnel. It is still running.");
        } else {
            actionError = errMsg !== "" ? errMsg : _t("error.toggleFailed", "Could not change VPN state.");
        }
    }

    function _execProfileAction(action, profileId) {
        var guard = _life;
        plugin.exec(["python3", backendPath, action, profileId, plugin.dataDir], function (code, stdout) {
            if (!guard.alive) return;
            busy = false;
            busyProfileId = "";
            _markUserToggle();
            if (code !== 0) {
                _setActionErrorFromOutput(stdout);
            } else {
                actionError = "";
            }
            statusDebounceTimer.restart();
        });
    }

    function toggleProfile(profile) {
        if (!profile || !profile.id) return;
        if (profile.active) disconnectProfile(profile.id);
        else connectProfile(profile.id);
    }

    function _formatImportError(codeStr) {
        var c = String(codeStr || "");
        if (c === "file_not_found") return _t("import.errNotFound", "File not found. Check the path.");
        if (c === "unknown_format") return _t("import.errFormat", "Not a valid WireGuard (.conf) or OpenVPN (.ovpn) config.");
        if (c === "nm_openvpn_missing") return _t("import.errOvpnPlugin", "Install networkmanager-openvpn to import .ovpn files (WireGuard works out of the box).");
        if (c === "nmcli_missing") return _t("import.errNmcli", "NetworkManager (nmcli) is required to import profiles.");
        if (c === "empty_config") return _t("import.errEmpty", "Paste a WireGuard or OpenVPN configuration first.");
        if (c === "file_too_large") return _t("import.errTooLarge", "Config file is too large.");
        if (c === "no_valid_links") return _t("import.errBadLink", "No supported VPN links found (vless://, vmess://, trojan://, ss://, hy2://, tuic://, wireguard://).");
        if (c.indexOf("unsupported_transport:") === 0) {
            var trName = c.slice("unsupported_transport:".length);
            return _t("import.errUnsupportedTransport", "Transport \"{name}\" is not supported by sing-box.").replace("{name}", trName);
        }
        if (c === "unsupported_ss_plugin") return _t("import.errUnsupportedPlugin", "Shadowsocks plugin links are not supported by sing-box.");
        if (c === "sub_fetch_failed") return _t("import.errSubFetch", "Could not download subscription link.");
        return c !== "" ? c : _t("import.errGeneric", "Could not import VPN profile.");
    }

    function _runStdinBackend(argv, payloadText, cb) {
        if (!canExec || importProc.running) {
            if (cb) cb(-1, "");
            return;
        }
        _stdinPayload = String(payloadText || "");
        _stdinCallback = cb;
        importProc.command = argv;
        importProc.running = true;
    }

    function importLinkOrSub(rawInput, displayName, onDone) {
        importError = "";
        if (!plugin || !canExec) {
            importError = _t("error.noExec", "Command execution permission is required.");
            if (onDone) onDone(false);
            return;
        }
        var input = String(rawInput || "").trim();
        if (input === "") {
            importError = _t("import.errBadLink", "Paste a VPN link or subscription URL.");
            if (onDone) onDone(false);
            return;
        }
        // Unwrap Happ deep links like happ://add/https://...
        if (/^happ:\/\/add\//i.test(input)) {
            input = input.replace(/^happ:\/\/add\//i, "").trim();
        }
        var name = String(displayName || "").trim();

        // Subscription URL (https:// or http://) — fetch via plugin.fetch, then parse URIs
        if (/^https?:\/\//i.test(input)) {
            if (!canNetwork) {
                importError = _t("import.errNoNetwork", "Network permission is required to download subscription links.");
                if (onDone) onDone(false);
                return;
            }
            importing = true;
            var guardSub = _life;
            plugin.fetch(input, {
                timeout: 15000,
                headers: { "User-Agent": "Happ/2.0 (Linux)" }
            }, function (status, text) {
                if (!guardSub.alive) return;
                if (status < 200 || status >= 300 || !text || text.trim() === "") {
                    importing = false;
                    importError = _formatImportError("sub_fetch_failed");
                    if (onDone) onDone(false);
                    return;
                }
                _submitLinksPayload(name, text, onDone);
            });
            return;
        }

        importing = true;
        _submitLinksPayload(name, input, onDone);
    }

    function _submitLinksPayload(displayName, payloadText, onDone) {
        var guard = _life;
        _runStdinBackend(["python3", backendPath, "import-links", plugin.dataDir, displayName, "--stdin"], payloadText, function (code, stdout) {
            if (!guard.alive) return;
            importing = false;
            var res = null;
            try { res = JSON.parse(stdout); } catch (e) {}
            if (code !== 0 || !res || !res.ok) {
                importError = _formatImportError(res && res.error ? res.error : "");
                if (onDone) onDone(false);
                return;
            }
            singboxInstalled = !!res.singboxInstalled;
            importError = "";
            refreshStatus();
            if (onDone) onDone(true);
        });
    }

    function scanLocalConfigs() {
        if (!plugin || !canExec) {
            localConfigFiles = [];
            return;
        }
        var guard = _life;
        plugin.exec(["python3", backendPath, "scan-configs"], function (code, stdout) {
            if (!guard.alive) return;
            if (code !== 0 || !stdout) {
                localConfigFiles = [];
                return;
            }
            try {
                var parsed = JSON.parse(stdout);
                localConfigFiles = (parsed && parsed.ok && Array.isArray(parsed.files)) ? parsed.files : [];
            } catch (e) {
                localConfigFiles = [];
            }
        });
    }

    function importConfigFile(filePath, displayName, onDone) {
        importError = "";
        if (!plugin || !canExec) {
            importError = _t("error.noExec", "Command execution permission is required.");
            if (onDone) onDone(false);
            return;
        }
        var p = String(filePath || "").trim();
        if (p === "") {
            importError = _t("import.errNotFound", "File not found. Check the path.");
            if (onDone) onDone(false);
            return;
        }
        importing = true;
        var guard = _life;
        plugin.exec(["python3", backendPath, "import-file", p, String(displayName || "").trim()], function (code, stdout) {
            if (!guard.alive) return;
            importing = false;
            var res = null;
            try { res = JSON.parse(stdout); } catch (e) {}
            if (code !== 0 || !res || !res.ok) {
                importError = _formatImportError(res && res.error ? res.error : "");
                if (onDone) onDone(false);
                return;
            }
            importError = "";
            refreshStatus();
            if (onDone) onDone(true);
        });
    }

    function importConfigText(displayName, rawText, onDone) {
        importError = "";
        if (!plugin || !canExec) {
            importError = _t("error.noExec", "Command execution permission is required.");
            if (onDone) onDone(false);
            return;
        }
        var txt = String(rawText || "").trim();
        if (txt === "") {
            importError = _t("import.errEmpty", "Paste a WireGuard or OpenVPN configuration first.");
            if (onDone) onDone(false);
            return;
        }
        importing = true;
        var guard = _life;
        _runStdinBackend(["python3", backendPath, "import-text", String(displayName || "").trim(), "--stdin"], txt, function (code, stdout) {
            if (!guard.alive) return;
            importing = false;
            var res = null;
            try { res = JSON.parse(stdout); } catch (e) {}
            if (code !== 0 || !res || !res.ok) {
                importError = _formatImportError(res && res.error ? res.error : "");
                if (onDone) onDone(false);
                return;
            }
            importError = "";
            refreshStatus();
            if (onDone) onDone(true);
        });
    }

    function deleteProfile(profileId) {
        if (!plugin || !canExec || !profileId || busy) return;
        actionError = "";
        busy = true;
        busyProfileId = profileId;
        var guard = _life;
        plugin.exec(["python3", backendPath, "delete", profileId, plugin.dataDir], function (code, stdout) {
            if (!guard.alive) return;
            busy = false;
            busyProfileId = "";
            if (code !== 0) {
                var res = null;
                try { res = JSON.parse(stdout); } catch (e) {}
                actionError = (res && res.error) ? String(res.error) : _t("error.deleteFailed", "Could not delete VPN profile.");
            }
            refreshStatus();
        });
    }

    function _preferredProfileId() {
        if (lastProfileId !== "") {
            for (var i = 0; i < profiles.length; i++) {
                if (profiles[i].id === lastProfileId) return lastProfileId;
            }
        }
        return profiles.length > 0 ? profiles[0].id : "";
    }

    function toggleDefault() {
        if (connected && activeProfile) {
            disconnectProfile(activeProfile.id);
            return JSON.stringify({ ok: true, action: "disconnect", profile: activeProfile.id });
        }
        var target = _preferredProfileId();
        if (target === "") {
            actionError = _t("error.noProfiles", "No VPN profiles found.");
            return JSON.stringify({ ok: false, error: "no_profiles" });
        }
        connectProfile(target);
        return JSON.stringify({ ok: true, action: "connect", profile: target });
    }

    function connectByIdOrName(query) {
        var q = String(query || "").trim();
        if (q === "") return toggleDefault();
        var qLow = q.toLowerCase();
        for (var i = 0; i < profiles.length; i++) {
            var p = profiles[i];
            if (p.id === q || String(p.name || "").toLowerCase() === qLow) {
                connectProfile(p.id);
                return JSON.stringify({ ok: true, action: "connect", profile: p.id });
            }
        }
        return JSON.stringify({ ok: false, error: "profile_not_found" });
    }

    function ipcStatus() {
        return JSON.stringify({
            connected: connected,
            active: activeProfile,
            iface: activeIface,
            ip: publicIp,
            countryCode: effectiveCountryCode,
            countryName: effectiveCountryName,
            pingMs: pingMs,
            rxSpeed: Math.round(rxSpeed),
            txSpeed: Math.round(txSpeed),
            profiles: profiles.map(function (p) {
                return { id: p.id, name: p.name, provider: p.provider, active: !!p.active };
            })
        });
    }

    // Hotkey IPC interface: `serpantinum plugin ipc eclipsefatima.vpn-hub <method>`
    Ipc {
        function toggle() { return root.toggleDefault(); }
        function connect(target) { return root.connectByIdOrName(target); }
        function disconnect() {
            if (!root.connected || !root.activeProfile) return JSON.stringify({ ok: true, action: "none" });
            root.disconnectProfile(root.activeProfile.id);
            return JSON.stringify({ ok: true, action: "disconnect", profile: root.activeProfile.id });
        }
        function status() { return root.ipcStatus(); }
        function refresh() { root.refreshNow(); return "ok"; }
    }

    // Stdin-enabled Process for importing secrets (WireGuard keys, VPN links) without exposing them in argv
    Process {
        id: importProc
        stdinEnabled: true
        stdout: StdioCollector { id: importOut }
        onStarted: {
            write(JSON.stringify({ payload: root._stdinPayload }) + "\n");
            root._stdinPayload = "";
        }
        onExited: function (exitCode) {
            var cb = root._stdinCallback;
            var text = importOut.text;
            root._stdinCallback = null;
            if (cb && root._life.alive) cb(exitCode, text);
        }
    }

    // Event-driven kernel interface monitor (zero idle polling when VPN is off)
    // Matches both named VPN interfaces and POINTOPOINT interfaces (e.g. NetworkManager WireGuard named "Berlin")
    Process {
        id: linkMonitor
        command: ["ip", "-o", "monitor", "link"]
        running: root.canExec && !root._unloaded
        stdout: SplitParser {
            onRead: function (line) {
                if (!root._life.alive) return;
                if (/\b(wg|tun|tap|tailscale|mullvad|ppp|utun|sing|sb-|POINTOPOINT)/i.test(line)) {
                    statusDebounceTimer.restart();
                }
            }
        }
    }

    Timer {
        id: statusDebounceTimer
        interval: 450
        repeat: false
        onTriggered: root.refreshStatus()
    }

    Timer {
        id: ipSettleTimer
        interval: 1200
        repeat: false
        onTriggered: root.fetchPublicIp()
    }

    Timer {
        id: pingSettleTimer
        interval: 1200
        repeat: false
        onTriggered: root.measurePing()
    }

    Timer {
        id: userToggleResetTimer
        interval: 4500
        repeat: false
        onTriggered: root._userToggling = false
    }

    Timer {
        id: ipCopiedTimer
        interval: 2000
        repeat: false
        onTriggered: root.ipCopied = false
    }

    // Live RX/TX traffic ticker runs ONLY when VPN is active AND (popup is open OR speed is shown in bar)
    Timer {
        id: statsTimer
        interval: 2000
        repeat: true
        running: root.canExec && root.connected && root.activeIface !== "" && (root.popupOpen || root.showSpeedInBar)
        onTriggered: root.pollTrafficStats()
    }

    onCanExecChanged: {
        if (!canExec) {
            profiles = [];
            activeProfile = null;
            connected = false;
            activeIface = "";
            pingMs = -1;
            _resetTraffic();
            errorText = _t("error.noExec", "Command execution permission is required.");
        } else {
            errorText = "";
            refreshStatus();
        }
    }

    onCanNetworkChanged: {
        if (!canNetwork) {
            publicIp = "";
            countryCode = "";
            countryName = "";
            cityName = "";
        } else if (lookupPublicIp) {
            fetchPublicIp();
        }
    }

    onLookupPublicIpChanged: {
        if (!lookupPublicIp) {
            publicIp = "";
            countryCode = "";
            countryName = "";
            cityName = "";
        } else if (canNetwork) {
            fetchPublicIp();
        }
    }

    onLoaded: {
        if (plugin) {
            lastProfileId = String(plugin.setting("_lastProfileId", "") || "");
        }
        refreshStatus();
    }

    onUnloading: {
        _unloaded = true;
        _life.alive = false;
        statusDebounceTimer.stop();
        ipSettleTimer.stop();
        pingSettleTimer.stop();
        userToggleResetTimer.stop();
        ipCopiedTimer.stop();
        statsTimer.stop();
    }

    Component.onDestruction: {
        _life.alive = false;
    }
}
