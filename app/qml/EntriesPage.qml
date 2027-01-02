import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.ScrollablePage {
    id: page
    title: Vault.category === "none" ? qsTr("No category")
        : Vault.categories.find(c => c.categoryId === Vault.category)?.name ?? Vault.name

    function open(editor) {
        if (!editor)
            return;
        show("EntryPage.qml", { editor: editor });
    }
    function show(file, properties) {
        applicationWindow().leave(() => {
            while (pageStack.depth > 1)
                pageStack.pop();
            pageStack.push(Qt.resolvedUrl(file), properties ?? {});
        });
    }

    // The list highlights what is open next to it, also after that was renamed or the list changed.
    readonly property EntryEditor shown: (pageStack.depth, pageStack.items.find(p => p.objectName === "entryPage")?.editor ?? null)
    onShownChanged: follow()
    function follow() { list.currentIndex = shown ? Vault.entries.rowOf(shown.entryId) : -1; }
    Connections { target: Vault.entries; function onCountChanged() { page.follow(); } }

    function add(templateId, vaultId) {
        open(templateId === "" ? Vault.newEntry(vaultId ?? "") : Vault.newFromTemplate(templateId));
    }
    Shortcut { sequences: [StandardKey.New]; onActivated: page.add("") }
    Component {
        id: addFrom
        Kirigami.Action {
            property string templateId: ""
            property string vaultId: ""
            onTriggered: page.add(templateId, vaultId)
        }
    }
    function fillAddMenu() {
        const old = Array.from(addAction.children);
        const made = [];
        const make = (text, icon, properties) => made.push(addFrom.createObject(page, Object.assign({ text: text, "icon.name": icon }, properties)));
        if (Vault.allVaults) // a new item has to go into one of them
            Vault.vaults.filter(v => v.open).forEach(v => make(qsTr("Login in %1").arg(v.name), "password-generate", { vaultId: v.vaultId }));
        else if (Vault.templates.length > 0)
            make(qsTr("Login"), "password-generate", {});
        Vault.templates.forEach(t => make(Vault.allVaults ? qsTr("%1 in %2").arg(t.title).arg(t.vaultName) : t.title,
                                          "document-new-from-template", { templateId: t.entryId }));
        addAction.children = made;
        old.forEach(a => a.destroy());
    }
    Component.onCompleted: fillAddMenu()
    Connections { target: Vault; function onTemplatesChanged() { page.fillAddMenu(); } function onVaultsChanged() { page.fillAddMenu(); } }

    actions: [
        Kirigami.Action {
            id: addAction
            objectName: "add"
            icon.name: "list-add"
            text: qsTr("Add")
            onTriggered: if (children.length === 0) page.add("") // with templates, this opens a menu
        },
        Kirigami.Action {
            icon.name: "lock"
            text: qsTr("Lock")
            shortcut: "Ctrl+L"
            onTriggered: Vault.lock()
        },
        Kirigami.Action {
            icon.name: "view-refresh"
            text: Vault.syncing ? qsTr("Syncing…") : qsTr("Sync now")
            enabled: !Vault.syncing
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: Vault.sync()
        },
        Kirigami.Action {
            icon.name: "internet-services"
            text: qsTr("Sign in to OneDrive…")
            visible: Vault.oneDriveSignInNeeded
            onTriggered: Vault.signInToOneDrive()
        },
        Kirigami.Action {
            icon.name: "folder-locked"
            text: qsTr("Vaults…")
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: applicationWindow().showVaults()
        },
        Kirigami.Action {
            icon.name: "document-new-from-template"
            text: qsTr("Templates")
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: page.show("TemplatesPage.qml")
        },
        Kirigami.Action {
            icon.name: "user-trash"
            text: qsTr("Trash")
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: page.show("TrashPage.qml")
        },
        Kirigami.Action {
            icon.name: "document-import"
            text: qsTr("Import from Enpass…")
            visible: !Vault.allVaults // it is about one vault
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: page.show("ImportPage.qml")
        },
        Kirigami.Action {
            icon.name: "fingerprint"
            text: qsTr("Unlock with %1").arg(Vault.systemUnlockName)
            visible: Vault.systemUnlockSupported
            checkable: true
            checked: Vault.systemUnlockEnabled
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: {
                if (Vault.systemUnlockEnabled)
                    Vault.systemUnlockEnabled = false;
                else
                    fingerprintDialog.open();
                checked = Qt.binding(() => Vault.systemUnlockEnabled);
            }
        },
        Kirigami.Action {
            objectName: "fillSettings"
            icon.name: "configure"
            text: qsTr("Use in other apps…")
            visible: Vault.fillSettingsSupported
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: Vault.openFillSettings()
        },
        Kirigami.Action {
            icon.name: "password-copy"
            text: qsTr("Change master password…")
            visible: !Vault.allVaults // it is about one vault
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: passwordDialog.open()
        },
        Kirigami.Action {
            icon.name: "documentinfo"
            text: qsTr("Show secret key…")
            visible: !Vault.allVaults // it is about one vault
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: keyDialog.open()
        }
    ]

    Kirigami.PromptDialog {
        id: fingerprintDialog
        title: qsTr("Unlock with %1?").arg(Vault.systemUnlockName)
        subtitle: Vault.systemUnlockAfterRestart
            ? qsTr("You can then unlock the vault with %1 instead of your master password.\n\nYour master password always works too, and you'll need it at least every 14 days.").arg(Vault.systemUnlockName)
                + (Qt.platform.os === "windows" ? "\n\n" + qsTr("Windows Hello can be your face, your fingerprint or your PIN.") : "")
            : Qt.platform.os === "windows"
            ? qsTr("After you've unlocked once with your master password, Windows Hello can unlock the vault again until you close the app. That can be your face, your fingerprint or your PIN.\n\nThis makes a locked vault less protected, because its key stays in memory while it's locked.")
            : qsTr("After you've unlocked once with your master password, your fingerprint or your login password can unlock the vault again until you close the app.\n\nWhile it is locked, the key stays in this computer's memory, so a locked vault is a little less protected.")
        standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
        onAccepted: Vault.systemUnlockEnabled = true
    }
    Kirigami.PromptDialog {
        id: keyDialog
        title: qsTr("Show secret key")
        standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
        onAccepted: { Vault.showRecoveryKey(keyPassword.text); keyPassword.text = ""; }
        onRejected: keyPassword.text = ""
        Kirigami.PasswordField {
            id: keyPassword
            placeholderText: qsTr("Master password")
        }
    }
    Kirigami.PromptDialog {
        id: passwordDialog
        title: qsTr("Change master password")
        standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
        function clear() { oldPassword.text = newPassword.text = repeatPassword.text = ""; }
        onAccepted: {
            if (newPassword.text === repeatPassword.text)
                Vault.changePassword(oldPassword.text, newPassword.text);
            else
                applicationWindow().showPassiveNotification(qsTr("The new passwords don't match."));
            clear();
        }
        onRejected: clear()
        ColumnLayout {
            Kirigami.PasswordField { id: oldPassword; Layout.fillWidth: true; placeholderText: qsTr("Current master password") }
            Kirigami.PasswordField { id: newPassword; Layout.fillWidth: true; placeholderText: qsTr("New master password") }
            Kirigami.PasswordField { id: repeatPassword; Layout.fillWidth: true; placeholderText: qsTr("Repeat the new password") }
        }
    }

    header: ColumnLayout {
        spacing: 0
        Controls.Control { // not a ToolBar, which Android's style paints in a strong colour
            Layout.fillWidth: true
            padding: Kirigami.Units.smallSpacing
            Kirigami.Theme.inherit: false
            Kirigami.Theme.colorSet: Kirigami.Theme.Header
            background: Rectangle {
                color: Kirigami.Theme.backgroundColor
                Kirigami.Separator { anchors { left: parent.left; right: parent.right; bottom: parent.bottom } }
            }
            contentItem: Kirigami.SearchField {
                id: search
                text: Vault.searchText
                autoAccept: false
                onTextChanged: Vault.searchText = text
                Component.onCompleted: if (!Kirigami.Settings.isMobile) forceActiveFocus() // it would open the keyboard
            }
        }
        Kirigami.InlineMessage { // or a search would quietly leave them out
            readonly property var closed: Vault.vaults.filter(v => !v.open)
            Layout.fillWidth: true
            position: Kirigami.InlineMessage.Header
            visible: Vault.allVaults && !Vault.syncing && closed.length > 0
            text: qsTr("Still locked: %1").arg(closed.map(v => v.name).join(", "))
            actions: Kirigami.Action { text: qsTr("Unlock…"); icon.name: "unlock"; onTriggered: Vault.selectVault(closed[0].vaultId) }
        }
    }

    ListView {
        id: list
        objectName: "entryList"
        model: Vault.entries
        function openNew() { page.open(Vault.newEntry()); }
        function openRow(row) { currentIndex = row; currentItem.clicked(); }
        currentIndex: -1
        reuseItems: true
        delegate: Controls.ItemDelegate {
            id: item
            required property int index
            required property string entryId
            required property string title
            required property string username
            required property string url
            required property string vaultName
            width: ListView.view.width
            highlighted: ListView.isCurrentItem
            onClicked: { page.open(Vault.openEntry(entryId)); page.follow(); } // stays where it was if there are unsaved changes
            contentItem: ColumnLayout {
                spacing: 0
                RowLayout {
                    Controls.Label {
                        Layout.fillWidth: true
                        elide: Text.ElideRight
                        color: item.highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                        text: item.title !== "" ? item.title : qsTr("(no title)")
                    }
                    Controls.Label {
                        objectName: "vaultLabel"
                        visible: Vault.allVaults
                        Layout.maximumWidth: item.width * 0.4
                        elide: Text.ElideRight
                        font: Kirigami.Theme.smallFont
                        color: item.highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                        opacity: 0.8
                        text: item.vaultName
                    }
                }
                Controls.Label {
                    Layout.fillWidth: true
                    elide: Text.ElideRight
                    font: Kirigami.Theme.smallFont
                    color: item.highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
                    opacity: item.highlighted ? 0.9 : 0.7
                    visible: text !== ""
                    text: item.username !== "" ? item.username : item.url
                }
            }
        }
        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 2
            visible: list.count === 0
            icon.name: Vault.searchText !== "" ? "search" : "lock"
            text: Vault.searchText !== "" ? qsTr("Nothing found") : Vault.category !== "" ? qsTr("Nothing in this category") : qsTr("No entries yet")
            explanation: Vault.searchText !== "" || Vault.category !== "" ? "" : qsTr("Choose Add to save your first login.")
        }
    }
}
