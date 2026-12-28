import QtQuick
import QtQuick.Layouts
import qs.sdk
import "VpnHelpers.js" as Vpn

Popup {
    id: root

    readonly property var main: plugin ? plugin.main : null
    readonly property var themeObj: plugin ? plugin.theme : null
    readonly property real cornerRadius: themeObj ? themeObj.borderRadius : 12

    readonly property var profiles: main ? (main.profiles || []) : []
    readonly property var activeProfile: main ? main.activeProfile : null
    readonly property bool connected: main ? !!main.connected : false
    readonly property bool loading: main ? !!main.loading : false
    readonly property bool busy: main ? !!main.busy : false
    readonly property string busyProfileId: main ? String(main.busyProfileId || "") : ""
    readonly property string activeIface: main ? String(main.activeIface || "") : ""
    readonly property string errorText: main ? String(main.errorText || "") : ""
    readonly property string actionError: main ? String(main.actionError || "") : ""

    readonly property var localConfigFiles: main ? (main.localConfigFiles || []) : []
    readonly property bool importing: main ? !!main.importing : false
    readonly property string importError: main ? String(main.importError || "") : ""
    readonly property bool singboxInstalled: main ? !!main.singboxInstalled : false
    readonly property string singboxInstallCmd: main ? String(main.singboxInstallCmd || "sudo pacman -S sing-box") : "sudo pacman -S sing-box"
    readonly property bool singboxCmdCopied: main ? !!main.singboxCmdCopied : false

    readonly property string publicIp: main ? String(main.publicIp || "") : ""
    readonly property string flag: main ? String(main.effectiveFlag || "") : ""
    readonly property string countryCode: main ? String(main.effectiveCountryCode || "") : ""
    readonly property string countryName: main ? String(main.effectiveCountryName || "") : ""
    readonly property string cityName: main ? String(main.cityName || "") : ""
    readonly property bool ipLoading: main ? !!main.ipLoading : false
    readonly property bool ipCopied: main ? !!main.ipCopied : false
    readonly property bool lookupPublicIp: main ? !!main.lookupPublicIp : true

    readonly property real pingMs: main ? Number(main.pingMs) : -1
    readonly property real rxSpeed: main ? Number(main.rxSpeed || 0) : 0
    readonly property real txSpeed: main ? Number(main.txSpeed || 0) : 0
    readonly property double rxTotal: main ? Number(main.rxTotal || 0) : 0
    readonly property double txTotal: main ? Number(main.txTotal || 0) : 0

    property bool addingProfile: false
    property string addMode: "link" // "link" | "file" | "paste"
    property string confirmDeleteId: ""

    function s(v) { return plugin ? plugin.s(v) : v; }
    function t(key, fb) { return plugin ? plugin.t(key, fb) : fb; }

    function openAddView() {
        addingProfile = true;
        confirmDeleteId = "";
        if (main) {
            main.importError = "";
            main.scanLocalConfigs();
        }
    }

    function closeAddView() {
        addingProfile = false;
        if (main) main.importError = "";
    }

    function submitLinkImport() {
        if (!main || importing) return;
        main.importLinkOrSub(linkInput.text, nameInput.text, function (ok) {
            if (ok) {
                nameInput.clear();
                linkInput.clear();
                addingProfile = false;
            }
        });
    }

    function submitFileImport(customPath) {
        if (!main || importing) return;
        var target = customPath !== undefined ? customPath : filePathInput.text;
        main.importConfigFile(target, nameInput.text, function (ok) {
            if (ok) {
                nameInput.clear();
                filePathInput.clear();
                addingProfile = false;
            }
        });
    }

    function submitTextImport() {
        if (!main || importing) return;
        main.importConfigText(nameInput.text, pasteConfigInput.text, function (ok) {
            if (ok) {
                nameInput.clear();
                pasteConfigInput.clear();
                addingProfile = false;
            }
        });
    }

    Timer {
        id: deleteConfirmTimer
        interval: 3000
        repeat: false
        onTriggered: root.confirmDeleteId = ""
    }

    onShownChanged: {
        if (!shown) {
            confirmDeleteId = "";
        }
        if (main) main.setPopupOpen(shown);
    }

    Component.onCompleted: {
        if (main && shown) main.setPopupOpen(true);
    }

    Component.onDestruction: {
        if (main) main.setPopupOpen(false);
    }

    PluginCard {
        anchors.fill: parent
        baseColor: root.themeObj ? root.themeObj.base : "#1e1e2e"

        ColumnLayout {
            anchors.fill: parent
            anchors.margins: Math.round(root.s(14))
            spacing: Math.round(root.s(10))

            // --- Header ---
            RowLayout {
                Layout.fillWidth: true
                spacing: Math.round(root.s(8))

                PluginIconButton {
                    visible: root.addingProfile
                    icon: "󰁍"
                    size: Math.round(root.s(30))
                    iconFontSize: Math.round(root.s(15))
                    accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                    textColor: root.themeObj ? root.themeObj.text : "#cdd6f4"
                    onClicked: root.closeAddView()
                }

                Text {
                    visible: !root.addingProfile
                    text: root.connected ? "󰦝" : "󰦞"
                    font.family: root.themeObj ? root.themeObj.iconFont : ""
                    font.pixelSize: Math.round(root.s(18))
                    color: root.themeObj
                        ? (root.connected ? root.themeObj.green : (root.busy ? root.themeObj.peach : root.themeObj.subtext0))
                        : "#a6e3a1"
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 1

                    PluginText {
                        Layout.fillWidth: true
                        text: root.addingProfile
                            ? root.t("import.title", "Add VPN profile")
                            : root.t("popup.title", "VPN hub")
                        textFormat: Text.PlainText
                        font.pixelSize: Math.round(root.s(14))
                        font.weight: Font.DemiBold
                        elide: Text.ElideRight
                    }

                    PluginText {
                        Layout.fillWidth: true
                        text: {
                            if (root.addingProfile) {
                                return root.t("import.subtitle", "Link (Happ / VLESS / sub), .conf or .ovpn");
                            }
                            if (root.busy) return root.t("popup.connecting", "Updating connection...");
                            if (root.connected && root.activeProfile) {
                                return String(root.activeProfile.name || "") + " · " + Vpn.providerLabel(root.activeProfile.provider);
                            }
                            return root.t("popup.disconnected", "Disconnected");
                        }
                        textFormat: Text.PlainText
                        font.pixelSize: Math.round(root.s(11))
                        color: root.themeObj
                            ? (!root.addingProfile && root.connected
                                ? root.themeObj.green
                                : (!root.addingProfile && root.busy ? root.themeObj.peach : root.themeObj.subtext0))
                            : "#a6adc8"
                        elide: Text.ElideRight
                    }
                }

                PluginIconButton {
                    visible: !root.addingProfile
                    icon: "󰐕"
                    size: Math.round(root.s(30))
                    iconFontSize: Math.round(root.s(16))
                    enabled: !root.busy
                    opacity: enabled ? 1.0 : 0.5
                    accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                    textColor: root.themeObj ? root.themeObj.text : "#cdd6f4"
                    onClicked: root.openAddView()
                }

                PluginIconButton {
                    visible: !root.addingProfile
                    icon: "󰑐"
                    size: Math.round(root.s(30))
                    iconFontSize: Math.round(root.s(15))
                    enabled: !root.busy
                    opacity: enabled ? 1.0 : 0.5
                    accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                    textColor: root.themeObj ? root.themeObj.text : "#cdd6f4"
                    onClicked: if (root.main) root.main.refreshNow()
                }
            }

            // =================================================================
            // VIEW A: Main VPN Hub (Status card + Profiles list)
            // =================================================================
            ColumnLayout {
                visible: !root.addingProfile
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: Math.round(root.s(10))

                // --- Status & Telemetry Card ---
                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: statusCol.implicitHeight + Math.round(root.s(20))
                    radius: root.cornerRadius
                    color: root.themeObj ? root.themeObj.surface0 : "#313244"

                    ColumnLayout {
                        id: statusCol
                        anchors.fill: parent
                        anchors.margins: Math.round(root.s(10))
                        spacing: Math.round(root.s(8))

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: Math.round(root.s(8))

                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: Math.round(root.s(2))

                                PluginText {
                                    Layout.fillWidth: true
                                    text: {
                                        if (root.ipLoading && root.publicIp === "") return root.t("popup.checkingIp", "Checking IP...");
                                        var parts = [];
                                        if (root.flag !== "") parts.push(root.flag);
                                        if (root.countryName !== "") parts.push(root.countryName);
                                        else if (root.countryCode !== "") parts.push(root.countryCode);
                                        if (root.cityName !== "" && root.cityName !== root.countryName) parts.push(root.cityName);
                                        if (parts.length > 0) return parts.join(" ");
                                        return root.connected
                                            ? root.t("popup.protected", "Tunnel active")
                                            : root.t("popup.unprotected", "Direct connection");
                                    }
                                    textFormat: Text.PlainText
                                    font.pixelSize: Math.round(root.s(12.5))
                                    font.weight: Font.Medium
                                    elide: Text.ElideRight
                                }

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: Math.round(root.s(6))

                                    PluginText {
                                        text: root.publicIp !== ""
                                            ? root.publicIp
                                            : (root.lookupPublicIp ? "—" : root.t("popup.ipHidden", "IP lookup off"))
                                        textFormat: Text.PlainText
                                        font.family: root.publicIp !== "" ? "monospace" : (root.themeObj ? root.themeObj.fontFamily : "")
                                        font.pixelSize: Math.round(root.s(11))
                                        color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                                    }

                                    PluginIconButton {
                                        visible: root.publicIp !== ""
                                        icon: root.ipCopied ? "󰄬" : "󰆏"
                                        size: Math.round(root.s(22))
                                        iconFontSize: Math.round(root.s(12))
                                        accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                                        textColor: root.themeObj
                                            ? (root.ipCopied ? root.themeObj.green : root.themeObj.subtext0)
                                            : "#a6adc8"
                                        onClicked: if (root.main) root.main.copyText(root.publicIp)
                                    }
                                }
                            }

                            PluginButton {
                                visible: root.profiles.length > 0
                                text: root.connected
                                    ? root.t("popup.disconnect", "Disconnect")
                                    : root.t("popup.connect", "Connect")
                                icon: root.connected ? "󰦞" : "󰦝"
                                enabled: !root.busy
                                implicitHeight: Math.round(root.s(30))
                                horizontalPadding: Math.round(root.s(10))
                                textFontSize: Math.round(root.s(11))
                                iconFontSize: Math.round(root.s(13))
                                accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                                textColor: root.themeObj
                                    ? (root.connected ? root.themeObj.red : root.themeObj.text)
                                    : "#cdd6f4"
                                onClicked: if (root.main) root.main.toggleDefault()
                            }
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: Math.round(root.s(6))

                            Rectangle {
                                Layout.fillWidth: true
                                implicitHeight: Math.round(root.s(40))
                                radius: root.cornerRadius
                                color: root.themeObj ? root.themeObj.surface1 : "#45475a"

                                ColumnLayout {
                                    anchors.centerIn: parent
                                    spacing: 1

                                    PluginText {
                                        Layout.alignment: Qt.AlignHCenter
                                        text: root.t("popup.ping", "Ping")
                                        textFormat: Text.PlainText
                                        font.pixelSize: Math.round(root.s(9.5))
                                        color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                                    }

                                    PluginText {
                                        Layout.alignment: Qt.AlignHCenter
                                        text: Vpn.formatPing(root.pingMs)
                                        textFormat: Text.PlainText
                                        font.pixelSize: Math.round(root.s(11.5))
                                        font.weight: Font.DemiBold
                                        color: Vpn.pingColor(root.themeObj, root.pingMs)
                                    }
                                }
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                implicitHeight: Math.round(root.s(40))
                                radius: root.cornerRadius
                                color: root.themeObj ? root.themeObj.surface1 : "#45475a"

                                ColumnLayout {
                                    anchors.centerIn: parent
                                    spacing: 1

                                    PluginText {
                                        Layout.alignment: Qt.AlignHCenter
                                        text: root.t("popup.download", "Down")
                                        textFormat: Text.PlainText
                                        font.pixelSize: Math.round(root.s(9.5))
                                        color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                                    }

                                    PluginText {
                                        Layout.alignment: Qt.AlignHCenter
                                        text: root.connected ? Vpn.formatSpeed(root.rxSpeed) : "—"
                                        textFormat: Text.PlainText
                                        font.pixelSize: Math.round(root.s(11.5))
                                        font.weight: Font.DemiBold
                                    }
                                }
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                implicitHeight: Math.round(root.s(40))
                                radius: root.cornerRadius
                                color: root.themeObj ? root.themeObj.surface1 : "#45475a"

                                ColumnLayout {
                                    anchors.centerIn: parent
                                    spacing: 1

                                    PluginText {
                                        Layout.alignment: Qt.AlignHCenter
                                        text: root.t("popup.upload", "Up")
                                        textFormat: Text.PlainText
                                        font.pixelSize: Math.round(root.s(9.5))
                                        color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                                    }

                                    PluginText {
                                        Layout.alignment: Qt.AlignHCenter
                                        text: root.connected ? Vpn.formatSpeed(root.txSpeed) : "—"
                                        textFormat: Text.PlainText
                                        font.pixelSize: Math.round(root.s(11.5))
                                        font.weight: Font.DemiBold
                                    }
                                }
                            }
                        }

                        PluginText {
                            visible: root.connected && root.activeIface !== ""
                            Layout.fillWidth: true
                            text: root.activeIface + " · ↓ " + Vpn.formatBytes(root.rxTotal) + "  ↑ " + Vpn.formatBytes(root.txTotal)
                            textFormat: Text.PlainText
                            font.pixelSize: Math.round(root.s(10))
                            color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                            elide: Text.ElideRight
                        }
                    }
                }

                // --- Divider ---
                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 1
                    color: root.themeObj ? root.themeObj.surface1 : "#45475a"
                }

                // --- Error Banner ---
                Rectangle {
                    visible: root.errorText !== "" || root.actionError !== ""
                    Layout.fillWidth: true
                    implicitHeight: errLabel.implicitHeight + Math.round(root.s(12))
                    radius: root.cornerRadius
                    color: root.themeObj ? root.themeObj.surface0 : "#313244"

                    PluginText {
                        id: errLabel
                        anchors.fill: parent
                        anchors.margins: Math.round(root.s(6))
                        anchors.leftMargin: Math.round(root.s(10))
                        anchors.rightMargin: Math.round(root.s(10))
                        text: root.errorText !== "" ? root.errorText : root.actionError
                        textFormat: Text.PlainText
                        font.pixelSize: Math.round(root.s(11))
                        color: root.themeObj ? root.themeObj.red : "#f38ba8"
                        wrapMode: Text.Wrap
                    }
                }

                // --- Profiles List ---
                Item {
                    Layout.fillWidth: true
                    Layout.fillHeight: true

                    ListView {
                        id: profilesList
                        anchors.fill: parent
                        clip: true
                        spacing: Math.round(root.s(6))
                        boundsBehavior: Flickable.StopAtBounds
                        model: root.profiles
                        visible: root.profiles.length > 0

                        delegate: Rectangle {
                            id: profRow
                            required property var modelData
                            readonly property bool isActive: !!modelData.active
                            readonly property bool isRowBusy: root.busy && root.busyProfileId === modelData.id
                            readonly property bool canDelete: (String(modelData.id || "").indexOf("nm:") === 0 || String(modelData.id || "").indexOf("link:") === 0) && !isActive
                            readonly property bool armedDelete: root.confirmDeleteId === modelData.id
                            readonly property string rowFlag: Vpn.countryFlag(modelData.countryCode || "")

                            width: profilesList.width
                            height: Math.round(root.s(50))
                            radius: root.cornerRadius
                            color: profMouse.containsMouse
                                ? (root.themeObj ? root.themeObj.surface1 : "#45475a")
                                : (root.themeObj ? root.themeObj.surface0 : "#313244")
                            Behavior on color { ColorAnimation { duration: 120 } }

                            MouseArea {
                                id: profMouse
                                anchors.fill: parent
                                hoverEnabled: true
                                enabled: !root.busy
                                cursorShape: Qt.PointingHandCursor
                                onClicked: if (root.main) root.main.toggleProfile(profRow.modelData)
                            }

                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: Math.round(root.s(10))
                                anchors.rightMargin: Math.round(root.s(8))
                                spacing: Math.round(root.s(6))

                                Text {
                                    text: Vpn.providerIcon(profRow.modelData.provider)
                                    font.family: root.themeObj ? root.themeObj.iconFont : ""
                                    font.pixelSize: Math.round(root.s(17))
                                    color: root.themeObj
                                        ? (profRow.isActive ? root.themeObj.green : root.themeObj.subtext0)
                                        : "#a6adc8"
                                }

                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 1

                                    PluginText {
                                        Layout.fillWidth: true
                                        text: (profRow.rowFlag !== "" ? (profRow.rowFlag + " ") : "") + String(profRow.modelData.name || "")
                                        textFormat: Text.PlainText
                                        font.pixelSize: Math.round(root.s(12.5))
                                        font.weight: profRow.isActive ? Font.DemiBold : Font.Medium
                                        color: root.themeObj
                                            ? (profRow.isActive ? root.themeObj.green : root.themeObj.text)
                                            : "#cdd6f4"
                                        elide: Text.ElideRight
                                    }

                                    PluginText {
                                        Layout.fillWidth: true
                                        text: String(profRow.modelData.detail || Vpn.providerLabel(profRow.modelData.provider))
                                        textFormat: Text.PlainText
                                        font.pixelSize: Math.round(root.s(10.5))
                                        color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                                        elide: Text.ElideRight
                                    }
                                }

                                PluginIconButton {
                                    visible: profRow.canDelete
                                    icon: profRow.armedDelete ? "󰄬" : "󰆴"
                                    size: Math.round(root.s(26))
                                    iconFontSize: Math.round(root.s(13))
                                    enabled: !root.busy
                                    accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                                    textColor: root.themeObj
                                        ? (profRow.armedDelete ? root.themeObj.red : root.themeObj.subtext0)
                                        : "#a6adc8"
                                    onClicked: {
                                        if (profRow.armedDelete) {
                                            root.confirmDeleteId = "";
                                            deleteConfirmTimer.stop();
                                            if (root.main) root.main.deleteProfile(profRow.modelData.id);
                                        } else {
                                            root.confirmDeleteId = profRow.modelData.id;
                                            deleteConfirmTimer.restart();
                                        }
                                    }
                                }

                                PluginButton {
                                    text: profRow.isRowBusy
                                        ? "…"
                                        : (profRow.isActive
                                            ? root.t("popup.off", "Off")
                                            : root.t("popup.on", "On"))
                                    enabled: !root.busy
                                    implicitHeight: Math.round(root.s(26))
                                    horizontalPadding: Math.round(root.s(10))
                                    textFontSize: Math.round(root.s(11))
                                    accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                                    textColor: root.themeObj
                                        ? (profRow.isActive ? root.themeObj.red : root.themeObj.text)
                                        : "#cdd6f4"
                                    onClicked: if (root.main) root.main.toggleProfile(profRow.modelData)
                                }
                            }
                        }
                    }

                    // Empty state with direct Add profile button
                    ColumnLayout {
                        anchors.centerIn: parent
                        width: parent.width - Math.round(root.s(16))
                        spacing: Math.round(root.s(8))
                        visible: root.profiles.length === 0

                        Text {
                            Layout.alignment: Qt.AlignHCenter
                            text: root.errorText !== "" ? "󰀦" : "󰦞"
                            font.family: root.themeObj ? root.themeObj.iconFont : ""
                            font.pixelSize: Math.round(root.s(26))
                            color: root.themeObj
                                ? (root.errorText !== "" ? root.themeObj.red : root.themeObj.subtext0)
                                : "#a6adc8"
                        }

                        PluginText {
                            Layout.fillWidth: true
                            horizontalAlignment: Text.AlignHCenter
                            wrapMode: Text.WordWrap
                            text: root.loading
                                ? root.t("popup.loading", "Checking VPN profiles...")
                                : (root.errorText !== ""
                                    ? root.errorText
                                    : root.t("popup.empty", "No VPN profiles yet. Import a WireGuard (.conf) or OpenVPN (.ovpn) profile right here."))
                            textFormat: Text.PlainText
                            font.pixelSize: Math.round(root.s(11.5))
                            color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                        }

                        PluginButton {
                            visible: !root.loading && root.errorText === ""
                            Layout.alignment: Qt.AlignHCenter
                            text: root.t("import.addBtn", "Add VPN profile")
                            icon: "󰐕"
                            implicitHeight: Math.round(root.s(30))
                            horizontalPadding: Math.round(root.s(12))
                            textFontSize: Math.round(root.s(11.5))
                            iconFontSize: Math.round(root.s(14))
                            accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                            onClicked: root.openAddView()
                        }
                    }
                }
            }

            // =================================================================
            // VIEW B: Add / Import VPN Profile (Link, File, or Paste Config)
            // =================================================================
            ColumnLayout {
                visible: root.addingProfile
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: Math.round(root.s(8))

                // Mode switcher (3 tabs: Link / File / Config)
                RowLayout {
                    Layout.fillWidth: true
                    spacing: Math.round(root.s(5))

                    PluginButton {
                        Layout.fillWidth: true
                        text: root.t("import.tabLink", "Link")
                        icon: "󰌷"
                        implicitHeight: Math.round(root.s(28))
                        horizontalPadding: Math.round(root.s(6))
                        textFontSize: Math.round(root.s(11))
                        iconFontSize: Math.round(root.s(13))
                        accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                        textColor: root.themeObj
                            ? (root.addMode === "link" ? root.themeObj.blue : root.themeObj.subtext0)
                            : "#cdd6f4"
                        onClicked: {
                            root.addMode = "link";
                            if (root.main) root.main.importError = "";
                        }
                    }

                    PluginButton {
                        Layout.fillWidth: true
                        text: root.t("import.tabFile", "File")
                        icon: "󰈔"
                        implicitHeight: Math.round(root.s(28))
                        horizontalPadding: Math.round(root.s(6))
                        textFontSize: Math.round(root.s(11))
                        iconFontSize: Math.round(root.s(13))
                        accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                        textColor: root.themeObj
                            ? (root.addMode === "file" ? root.themeObj.blue : root.themeObj.subtext0)
                            : "#cdd6f4"
                        onClicked: {
                            root.addMode = "file";
                            if (root.main) root.main.importError = "";
                        }
                    }

                    PluginButton {
                        Layout.fillWidth: true
                        text: root.t("import.tabPaste", "Config")
                        icon: "󰆒"
                        implicitHeight: Math.round(root.s(28))
                        horizontalPadding: Math.round(root.s(6))
                        textFontSize: Math.round(root.s(11))
                        iconFontSize: Math.round(root.s(13))
                        accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                        textColor: root.themeObj
                            ? (root.addMode === "paste" ? root.themeObj.blue : root.themeObj.subtext0)
                            : "#cdd6f4"
                        onClicked: {
                            root.addMode = "paste";
                            if (root.main) root.main.importError = "";
                        }
                    }
                }

                // Shared optional display name
                PluginInput {
                    id: nameInput
                    Layout.fillWidth: true
                    implicitHeight: Math.round(root.s(32))
                    placeholderText: root.t("import.namePlaceholder", "Profile name (optional, e.g. Netherlands)")
                    showClearButton: true
                    baseColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                    borderColor: "transparent"
                    cornerRadius: root.cornerRadius
                }

                // Import error banner
                Rectangle {
                    visible: root.importError !== ""
                    Layout.fillWidth: true
                    implicitHeight: impErrTxt.implicitHeight + Math.round(root.s(12))
                    radius: root.cornerRadius
                    color: root.themeObj ? root.themeObj.surface0 : "#313244"

                    PluginText {
                        id: impErrTxt
                        anchors.fill: parent
                        anchors.margins: Math.round(root.s(6))
                        anchors.leftMargin: Math.round(root.s(10))
                        anchors.rightMargin: Math.round(root.s(10))
                        text: root.importError
                        textFormat: Text.PlainText
                        font.pixelSize: Math.round(root.s(11))
                        color: root.themeObj ? root.themeObj.red : "#f38ba8"
                        wrapMode: Text.Wrap
                    }
                }

                // --- Mode 0: Paste Happ / VLESS / Trojan / SS / Hy2 / Subscription URL ---
                ColumnLayout {
                    visible: root.addMode === "link"
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    spacing: Math.round(root.s(8))

                    PluginInput {
                        id: linkInput
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        multiLine: true
                        placeholderText: root.t("import.linkPlaceholder", "Paste vless://, trojan://, ss://, hy2://, vmess://, tuic://, wireguard:// or subscription URL (https://... / happ://add/...)")
                        isBusy: root.importing
                        baseColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                        borderColor: "transparent"
                        cornerRadius: root.cornerRadius
                    }

                    // Helpful sing-box install hint when sing-box is not yet installed
                    Rectangle {
                        visible: !root.singboxInstalled
                        Layout.fillWidth: true
                        implicitHeight: sbCol.implicitHeight + Math.round(root.s(14))
                        radius: root.cornerRadius
                        color: root.themeObj ? root.themeObj.surface0 : "#313244"

                        ColumnLayout {
                            id: sbCol
                            anchors.fill: parent
                            anchors.margins: Math.round(root.s(7))
                            anchors.leftMargin: Math.round(root.s(10))
                            anchors.rightMargin: Math.round(root.s(8))
                            spacing: Math.round(root.s(4))

                            PluginText {
                                Layout.fillWidth: true
                                text: root.t("import.singboxHint", "VLESS / Trojan / SS / Hysteria2 links require sing-box:")
                                textFormat: Text.PlainText
                                font.pixelSize: Math.round(root.s(10))
                                color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                                wrapMode: Text.Wrap
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                implicitHeight: sbCmdRow.implicitHeight + Math.round(root.s(8))
                                radius: root.cornerRadius
                                color: root.themeObj ? root.themeObj.surface1 : "#45475a"

                                RowLayout {
                                    id: sbCmdRow
                                    anchors.fill: parent
                                    anchors.leftMargin: Math.round(root.s(8))
                                    anchors.rightMargin: Math.round(root.s(4))
                                    anchors.topMargin: Math.round(root.s(4))
                                    anchors.bottomMargin: Math.round(root.s(4))
                                    spacing: Math.round(root.s(6))

                                    PluginText {
                                        Layout.fillWidth: true
                                        text: root.singboxInstallCmd
                                        textFormat: Text.PlainText
                                        font.family: "monospace"
                                        font.pixelSize: Math.round(root.s(10.5))
                                        elide: Text.ElideRight
                                    }

                                    PluginIconButton {
                                        icon: root.singboxCmdCopied ? "󰄬" : "󰆏"
                                        size: Math.round(root.s(22))
                                        iconFontSize: Math.round(root.s(12))
                                        accentColor: root.themeObj ? root.themeObj.surface0 : "#313244"
                                        textColor: root.themeObj ? (root.singboxCmdCopied ? root.themeObj.green : root.themeObj.text) : "#cdd6f4"
                                        onClicked: if (root.main) root.main.copySingboxCmd()
                                    }
                                }
                            }
                        }
                    }

                    PluginButton {
                        Layout.fillWidth: true
                        text: root.importing
                            ? root.t("import.importing", "Importing...")
                            : root.t("import.submitLink", "Add from link")
                        icon: "󰌷"
                        enabled: !root.importing && linkInput.text.trim() !== ""
                        implicitHeight: Math.round(root.s(32))
                        accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                        onClicked: root.submitLinkImport()
                    }
                }

                // --- Mode 1: From file (path input + auto-found local configs) ---
                ColumnLayout {
                    visible: root.addMode === "file"
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    spacing: Math.round(root.s(8))

                    PluginInput {
                        id: filePathInput
                        Layout.fillWidth: true
                        implicitHeight: Math.round(root.s(32))
                        placeholderText: root.t("import.pathPlaceholder", "Path to .conf or .ovpn (e.g. ~/Downloads/wg0.conf)")
                        showClearButton: true
                        isBusy: root.importing
                        baseColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                        borderColor: "transparent"
                        cornerRadius: root.cornerRadius
                        onAccepted: root.submitFileImport()
                    }

                    PluginText {
                        visible: root.localConfigFiles.length > 0
                        text: root.t("import.foundLocal", "Found in Downloads & home folder:")
                        textFormat: Text.PlainText
                        font.pixelSize: Math.round(root.s(10.5))
                        color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                    }

                    Item {
                        Layout.fillWidth: true
                        Layout.fillHeight: true

                        ListView {
                            id: localFilesList
                            anchors.fill: parent
                            clip: true
                            spacing: Math.round(root.s(5))
                            boundsBehavior: Flickable.StopAtBounds
                            model: root.localConfigFiles
                            visible: root.localConfigFiles.length > 0

                            delegate: Rectangle {
                                id: fileRow
                                required property var modelData
                                width: localFilesList.width
                                height: Math.round(root.s(40))
                                radius: root.cornerRadius
                                color: fileMa.containsMouse
                                    ? (root.themeObj ? root.themeObj.surface1 : "#45475a")
                                    : (root.themeObj ? root.themeObj.surface0 : "#313244")
                                Behavior on color { ColorAnimation { duration: 120 } }

                                MouseArea {
                                    id: fileMa
                                    anchors.fill: parent
                                    hoverEnabled: true
                                    enabled: !root.importing
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: {
                                        filePathInput.text = String(fileRow.modelData.path || "");
                                    }
                                }

                                RowLayout {
                                    anchors.fill: parent
                                    anchors.leftMargin: Math.round(root.s(10))
                                    anchors.rightMargin: Math.round(root.s(6))
                                    spacing: Math.round(root.s(8))

                                    Text {
                                        text: Vpn.providerIcon(fileRow.modelData.type)
                                        font.family: root.themeObj ? root.themeObj.iconFont : ""
                                        font.pixelSize: Math.round(root.s(15))
                                        color: root.themeObj ? root.themeObj.blue : "#89b4fa"
                                    }

                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 0

                                        PluginText {
                                            Layout.fillWidth: true
                                            text: String(fileRow.modelData.name || "")
                                            textFormat: Text.PlainText
                                            font.pixelSize: Math.round(root.s(12))
                                            font.weight: Font.Medium
                                            elide: Text.ElideRight
                                        }

                                        PluginText {
                                            Layout.fillWidth: true
                                            text: Vpn.providerLabel(fileRow.modelData.type)
                                            textFormat: Text.PlainText
                                            font.pixelSize: Math.round(root.s(10))
                                            color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                                        }
                                    }

                                    PluginButton {
                                        text: root.t("import.importShort", "Add")
                                        enabled: !root.importing
                                        implicitHeight: Math.round(root.s(24))
                                        horizontalPadding: Math.round(root.s(8))
                                        textFontSize: Math.round(root.s(10.5))
                                        accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                                        onClicked: root.submitFileImport(fileRow.modelData.path)
                                    }
                                }
                            }
                        }

                        PluginText {
                            anchors.centerIn: parent
                            width: parent.width - Math.round(root.s(12))
                            visible: root.localConfigFiles.length === 0
                            horizontalAlignment: Text.AlignHCenter
                            wrapMode: Text.WordWrap
                            text: root.t("import.noLocalFiles", "Enter a path to a .conf or .ovpn file above, or switch to \"Paste config\" to paste your WireGuard keys directly.")
                            textFormat: Text.PlainText
                            font.pixelSize: Math.round(root.s(11))
                            color: root.themeObj ? root.themeObj.subtext0 : "#a6adc8"
                        }
                    }

                    PluginButton {
                        Layout.fillWidth: true
                        text: root.importing
                            ? root.t("import.importing", "Importing...")
                            : root.t("import.submitFile", "Import profile")
                        icon: "󰋺"
                        enabled: !root.importing && filePathInput.text.trim() !== ""
                        implicitHeight: Math.round(root.s(32))
                        accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                        onClicked: root.submitFileImport()
                    }
                }

                // --- Mode 2: Paste raw WireGuard / OpenVPN config ---
                ColumnLayout {
                    visible: root.addMode === "paste"
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    spacing: Math.round(root.s(8))

                    PluginInput {
                        id: pasteConfigInput
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        multiLine: true
                        placeholderText: root.t("import.pastePlaceholder", "[Interface]\nPrivateKey = ...\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = ...\nEndpoint = host:51820\nAllowedIPs = 0.0.0.0/0")
                        isBusy: root.importing
                        baseColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                        borderColor: "transparent"
                        cornerRadius: root.cornerRadius
                    }

                    PluginButton {
                        Layout.fillWidth: true
                        text: root.importing
                            ? root.t("import.importing", "Importing...")
                            : root.t("import.submitPaste", "Save & add profile")
                        icon: "󰆓"
                        enabled: !root.importing && pasteConfigInput.text.trim() !== ""
                        implicitHeight: Math.round(root.s(32))
                        accentColor: root.themeObj ? root.themeObj.surface1 : "#45475a"
                        onClicked: root.submitTextImport()
                    }
                }
            }
        }
    }
}
