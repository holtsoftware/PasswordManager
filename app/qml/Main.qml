import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.ApplicationWindow {
    id: root

    width: Kirigami.Units.gridUnit * 60
    height: Kirigami.Units.gridUnit * 34
    minimumWidth: Kirigami.Units.gridUnit * 18
    minimumHeight: Kirigami.Units.gridUnit * 20
    pageStack.defaultColumnWidth: Kirigami.Units.gridUnit * 18
    // iOS puts its keyboard over the window, which would hide the buttons at the bottom. Android makes the window smaller.
    property real keyboardSpace: Qt.platform.os === "ios" && Qt.inputMethod.visible
        ? Math.max(0, Qt.inputMethod.keyboardRectangle.height - (Screen.height - y - height)) : 0
    pageStack.anchors.bottomMargin: keyboardSpace

    readonly property string wanted: Vault.recoveryKey !== "" ? "RecoveryPage"
        : Vault.status === Vault.Setup || Vault.adding ? "SetupPage"
        : Vault.status === Vault.Locked ? "UnlockPage" : "EntriesPage"
    property string shown
    onWantedChanged: showWanted()
    Component.onCompleted: showWanted()

    globalDrawer: CategoryDrawer {
        objectName: "categories"
        // Beside the list if there is room for it, or else over it.
        modal: root.width < Kirigami.Units.gridUnit * 46
        handleVisible: root.wanted === "EntriesPage"
        onModalChanged: root.showDrawer()
        onOpened: if (root.wanted !== "EntriesPage") close()
    }
    function showDrawer() { globalDrawer.drawerOpen = wanted === "EntriesPage" && !globalDrawer.modal; }

    function showWanted() {
        if (shown === wanted)
            return;
        shown = wanted;
        showDrawer();
        unsavedDialog.close();
        pageStack.clear();
        pageStack.push(Qt.resolvedUrl(wanted + ".qml"));
    }

    // Runs `next`, after asking what to do with unsaved changes.
    property var next: null
    property bool closing: false
    function leave(next) {
        const page = pageStack.items.find(p => p.objectName === "entryPage");
        if (!page || !page.hasUnsavedChanges())
            return next();
        root.next = () => { if (page) next(); };
        unsavedDialog.page = page;
        unsavedDialog.open();
    }
    onClosing: close => {
        if (closing)
            return;
        close.accepted = false;
        leave(() => { closing = true; root.close(); });
    }
    Kirigami.PromptDialog {
        id: unsavedDialog
        objectName: "unsavedDialog"
        property var page: null
        function finish() { close(); root.next(); }
        function save() { if (page.save()) finish(); }
        title: qsTr("Save your changes?")
        subtitle: qsTr("This entry has changes that aren't saved.")
        standardButtons: Kirigami.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action { text: qsTr("Save"); icon.name: "document-save"; onTriggered: unsavedDialog.save() },
            Kirigami.Action { text: qsTr("Discard"); icon.name: "edit-delete"; onTriggered: unsavedDialog.finish() }
        ]
    }

    function showVaults() { vaultsDialog.open(); }
    // Changes what is shown, after asking about unsaved changes.
    function chooseVault(id) {
        leave(() => {
            while (Vault.status === Vault.Unlocked && pageStack.depth > 1)
                pageStack.pop();
            Vault.selectVault(id);
        });
    }
    VaultUnlockDialog { id: vaultUnlockDialog }
    Kirigami.Dialog {
        id: vaultsDialog
        objectName: "vaultsDialog"
        title: qsTr("Vaults")
        preferredWidth: Kirigami.Units.gridUnit * 18
        standardButtons: Kirigami.Dialog.NoButton
        customFooterActions: Kirigami.Action {
            text: qsTr("Add a vault…")
            icon.name: "list-add"
            enabled: Vault.canAddVault
            onTriggered: { vaultsDialog.close(); root.leave(() => Vault.addAnother()); }
        }
        ColumnLayout {
            spacing: 0
            Repeater {
                model: Vault.vaults
                RowLayout {
                    id: vaultRow
                    required property var modelData
                    Controls.ItemDelegate {
                        Layout.fillWidth: true
                        icon.name: vaultRow.modelData.current ? "checkmark" : vaultRow.modelData.open ? "folder" : "folder-locked"
                        text: vaultRow.modelData.name
                        onClicked: { const id = vaultRow.modelData.vaultId; vaultsDialog.close(); root.chooseVault(id); }
                    }
                    Controls.Label {
                        visible: vaultRow.modelData.main
                        Layout.rightMargin: Kirigami.Units.largeSpacing
                        opacity: 0.7
                        text: qsTr("Main vault")
                    }
                    Controls.Button {
                        visible: !vaultRow.modelData.main && Vault.status === Vault.Unlocked
                        enabled: vaultRow.modelData.open
                        flat: true
                        text: qsTr("Make main")
                        onClicked: Vault.setMainVault(vaultRow.modelData.vaultId)
                    }
                }
            }
            Controls.Label {
                Layout.fillWidth: true
                Layout.margins: Kirigami.Units.largeSpacing
                wrapMode: Text.Wrap
                font: Kirigami.Theme.smallFont
                text: qsTr("Unlocking the main vault opens the others too, because it keeps their keys. Give it your strongest master password.")
            }
        }
    }

    header: ColumnLayout {
        spacing: 0
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Header
            type: Kirigami.MessageType.Error
            text: Vault.error
            visible: Vault.error !== ""
            showCloseButton: true
            onVisibleChanged: if (!visible) Vault.clearError()
        }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Header
            type: Kirigami.MessageType.Warning
            text: Vault.warnings.join("\n")
            visible: Vault.status === Vault.Unlocked && Vault.warnings.length > 0
            showCloseButton: true
        }
    }

    BrowserDialog {}
    Connections {
        target: Browser
        function onShowWindow() { root.show(); root.raise(); root.requestActivate(); }
    }
    Connections {
        target: Vault
        function onCopied() { root.showPassiveNotification(qsTr("Copied. It will be cleared in 30 seconds.")); }
        function onVaultLocked(vaultId, name) {
            vaultUnlockDialog.vaultId = vaultId;
            vaultUnlockDialog.vaultName = name;
            vaultUnlockDialog.open();
        }
        function onClosing() { // a page can be about something in a vault that was just closed
            while (root.wanted === "EntriesPage" && pageStack.depth > 1)
                pageStack.pop();
        }
        function onPasswordChanged() { root.showPassiveNotification(qsTr("Master password changed.")); }
    }
}
