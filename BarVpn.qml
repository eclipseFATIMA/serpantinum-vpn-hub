import QtQuick
import qs.sdk
import "VpnHelpers.js" as Vpn

BarFace {
    id: root

    readonly property var main: plugin ? plugin.main : null
    readonly property var themeObj: plugin ? plugin.theme : null

    readonly property bool connected: main ? !!main.connected : false
    readonly property bool busy: main ? !!main.busy : false
    readonly property var activeProfile: main ? main.activeProfile : null
    readonly property string flag: main ? String(main.effectiveFlag || "") : ""
    readonly property string countryCode: main ? String(main.effectiveCountryCode || "") : ""
    readonly property string countryName: main ? String(main.effectiveCountryName || "") : ""
    readonly property string publicIp: main ? String(main.publicIp || "") : ""
    readonly property real pingMs: main ? Number(main.pingMs) : -1
    readonly property real rxSpeed: main ? Number(main.rxSpeed || 0) : 0
    readonly property real txSpeed: main ? Number(main.txSpeed || 0) : 0
    readonly property bool showSpeedInBar: main ? !!main.showSpeedInBar : false
    readonly property bool showIpInTooltip: main ? !!main.showIpInTooltip : true

    readonly property bool showPillText: !root.isVertical && root.variant !== "icon"
    readonly property bool showSpeedText: showPillText && !root.isPreview && root.connected && root.showSpeedInBar

    readonly property string pillLabel: {
        if (root.isPreview) return "🇳🇱 NL";
        if (root.busy) return "…";
        if (!root.connected) return "VPN";
        if (root.flag !== "" && root.countryCode !== "") return root.flag + " " + root.countryCode;
        if (root.countryCode !== "") return root.countryCode;
        if (root.activeProfile && root.activeProfile.name) {
            var nm = String(root.activeProfile.name);
            return nm.length > 12 ? (nm.slice(0, 11) + "…") : nm;
        }
        return "VPN";
    }

    tooltip: {
        if (!plugin || root.isPreview) return "VPN hub";
        if (!root.connected) {
            var offLines = [plugin.t("bar.tooltipOff", "VPN disconnected")];
            if (root.showIpInTooltip && root.publicIp !== "") {
                var locOff = (root.flag !== "" ? (root.flag + " ") : "") + (root.countryName !== "" ? (root.countryName + " · ") : "") + root.publicIp;
                offLines.push(locOff);
            }
            offLines.push(plugin.t("bar.tooltipHint", "Left-click: profiles · Middle-click: toggle"));
            return offLines.join("\n");
        }
        var lines = [];
        var pName = root.activeProfile ? String(root.activeProfile.name || "VPN") : "VPN";
        var pProv = root.activeProfile ? Vpn.providerLabel(root.activeProfile.provider) : "";
        lines.push(pProv !== "" ? (pName + " (" + pProv + ")") : pName);
        if (root.showIpInTooltip && (root.publicIp !== "" || root.countryName !== "")) {
            var loc = [];
            if (root.flag !== "") loc.push(root.flag);
            if (root.countryName !== "") loc.push(root.countryName);
            if (root.publicIp !== "") loc.push(root.publicIp);
            lines.push(loc.join(" "));
        }
        var metrics = [];
        if (root.pingMs >= 0) metrics.push(plugin.t("popup.ping", "Ping") + ": " + Vpn.formatPing(root.pingMs));
        metrics.push("↓ " + Vpn.formatSpeed(root.rxSpeed) + "  ↑ " + Vpn.formatSpeed(root.txSpeed));
        lines.push(metrics.join(" · "));
        return lines.join("\n");
    }

    onClicked: {
        if (root.isPreview) return;
        root.togglePopup("vpn-hub");
    }

    onMiddleClicked: {
        if (root.isPreview || !root.main) return;
        root.main.toggleDefault();
    }

    onRightClicked: {
        if (root.isPreview || !root.main) return;
        root.main.refreshNow();
    }

    Grid {
        id: barGrid
        readonly property int cellCount: 1 + (root.showPillText ? 1 : 0) + (root.showSpeedText ? 1 : 0)
        columns: root.isVertical ? 1 : barGrid.cellCount
        rowSpacing: Math.round(root.s(4))
        columnSpacing: Math.round(root.s(5))
        verticalItemAlignment: Grid.AlignVCenter
        horizontalItemAlignment: Grid.AlignHCenter

        Text {
            text: (root.isPreview || root.connected) ? "󰦝" : "󰦞"
            font.family: root.themeObj ? root.themeObj.iconFont : ""
            font.pixelSize: Math.round(root.s(15))
            color: {
                if (!root.themeObj) return "#a6e3a1";
                if (root.isPreview || root.connected) return root.themeObj.green;
                if (root.busy) return root.themeObj.peach;
                return root.themeObj.subtext0;
            }
            Behavior on color { ColorAnimation { duration: 150 } }
        }

        PluginText {
            visible: root.showPillText
            text: root.pillLabel
            textFormat: Text.PlainText
            font.pixelSize: Math.round(root.s(12))
            font.weight: (root.isPreview || root.connected) ? Font.Medium : Font.Normal
            color: root.themeObj
                ? ((root.isPreview || root.connected) ? root.themeObj.text : root.themeObj.subtext0)
                : "#cdd6f4"
        }

        PluginText {
            visible: root.showSpeedText
            text: "↓" + Vpn.formatSpeed(root.rxSpeed)
            textFormat: Text.PlainText
            font.pixelSize: Math.round(root.s(10.5))
            color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
        }
    }
}
