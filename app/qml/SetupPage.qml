import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.ScrollablePage {
    id: page
    title: Vault.vaults.length > 0 ? qsTr("Add a vault") : qsTr("Set up your vault")
    objectName: "setupPage"

    property url folder // of an existing vault that is kept somewhere else
    property var found: Vault.foundVaults()
    property int choice: found.length > 0 ? 0 : -1 // which of them, or -1 for another folder
    property alias existing: existingButton.checked

    readonly property url location: oneDriveButton.checked ? "onedrive:" : choice >= 0 ? found[choice].folder : folder
    readonly property bool located: oneDriveButton.checked ? Vault.oneDriveReady : !existing || location.toString() !== ""

    Controls.ButtonGroup { id: vaultGroup }
    Controls.ButtonGroup { id: locationGroup }
    FolderDialog {
        id: folderDialog
        title: qsTr("Choose the vault folder")
        onAccepted: page.folder = selectedFolder
    }

    // Not `checked: true` on each: until the groups are set up, checking one button unchecks all others.
    Component.onCompleted: {
        newButton.checked = true;
        deviceButton.checked = true;
    }

    ColumnLayout {
        Kirigami.FormLayout {
            id: form
            Layout.fillWidth: true
            enabled: !Vault.busy

            Controls.RadioButton {
                Kirigami.FormData.label: qsTr("Vault:")
                id: newButton
                objectName: "newVault"
                text: qsTr("Create a new vault")
                Controls.ButtonGroup.group: vaultGroup
            }
            Controls.RadioButton {
                id: existingButton
                text: qsTr("Add existing vault")
                Controls.ButtonGroup.group: vaultGroup
            }
            Controls.RadioButton {
                Kirigami.FormData.label: qsTr("Location:")
                id: deviceButton
                objectName: "thisDevice"
                visible: Vault.oneDriveSupported
                text: qsTr("This device")
                Controls.ButtonGroup.group: locationGroup
            }
            Controls.RadioButton {
                id: oneDriveButton
                visible: Vault.oneDriveSupported
                text: qsTr("OneDrive")
                Controls.ButtonGroup.group: locationGroup
            }
            Controls.Button {
                visible: oneDriveButton.checked
                enabled: !Vault.oneDriveReady
                icon.name: Vault.oneDriveReady ? "checkmark" : "internet-services"
                text: Vault.oneDriveReady ? qsTr("Signed in") : qsTr("Sign in to OneDrive…")
                onClicked: Vault.signInToOneDrive()
            }
            Repeater {
                model: page.existing && !oneDriveButton.checked ? page.found : []
                Controls.RadioButton {
                    required property var modelData
                    required property int index
                    Kirigami.FormData.label: index === 0 ? qsTr("Found here:") : ""
                    text: modelData.name
                    checked: page.choice === index
                    onClicked: page.choice = index
                }
            }
            Controls.RadioButton {
                visible: page.existing && !oneDriveButton.checked && page.found.length > 0
                text: qsTr("Another folder")
                checked: page.choice < 0
                onClicked: page.choice = -1
            }
            RowLayout {
                visible: page.existing && !oneDriveButton.checked && page.choice < 0
                Kirigami.FormData.label: qsTr("Folder:")
                Controls.TextField {
                    Layout.fillWidth: true
                    readOnly: true
                    Accessible.name: qsTr("Folder")
                    // Android's address ends with the folder's path, after a colon.
                    text: decodeURIComponent(page.folder.toString().replace(/^file:\/\/(\/(?=[A-Za-z]:))?/, "")).replace(/^content:.*[:\/](?=.)/, "")
                    placeholderText: qsTr("A folder that syncs, such as Nextcloud")
                }
                Controls.Button {
                    icon.name: "folder-open"
                    text: qsTr("Choose…")
                    onClicked: folderDialog.open()
                }
            }
            Controls.TextField {
                id: nameField
                Accessible.name: qsTr("Name")
                Kirigami.FormData.label: qsTr("Name:")
                visible: !page.existing
                text: qsTr("My vault")
            }
            Kirigami.PasswordField {
                id: passwordField
                placeholderText: qsTr("Master password") // screen readers read it: Qt ignores names of password fields
                Kirigami.FormData.label: qsTr("Master password:")
            }
            Kirigami.PasswordField {
                id: repeatField
                placeholderText: qsTr("Repeat the master password")
                Kirigami.FormData.label: qsTr("Repeat it:")
                visible: !page.existing
            }
            Controls.Button {
                visible: !page.existing
                icon.name: "randomize"
                text: qsTr("Suggest a passphrase")
                onClicked: {
                    const phrase = Vault.generatePassphrase(6);
                    passwordField.text = phrase;
                    repeatField.text = "";
                    suggestion.text = phrase;
                }
            }
            Kirigami.SelectableLabel {
                id: suggestion
                visible: text !== "" && !page.existing
                Layout.fillWidth: true
                font.bold: true
            }
            Controls.TextField {
                id: keyField
                Accessible.name: qsTr("Secret key")
                Kirigami.FormData.label: qsTr("Secret key:")
                visible: page.existing
                Layout.fillWidth: true
                placeholderText: "PM1-…"
                font.family: "monospace"
                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
            }
            Controls.Button {
                icon.name: page.existing ? "list-add" : "document-new"
                text: page.existing ? qsTr("Add vault") : qsTr("Create vault")
                enabled: page.located && passwordField.text !== ""
                    && (page.existing ? keyField.text !== "" : repeatField.text === passwordField.text)
                onClicked: page.existing
                    ? Vault.addExistingVault(page.location, passwordField.text, keyField.text)
                    : Vault.createVault(nameField.text, passwordField.text, oneDriveButton.checked)
            }
            Controls.Button {
                visible: Vault.vaults.length > 0
                icon.name: "dialog-cancel"
                text: qsTr("Cancel")
                onClicked: Vault.cancelAdding()
            }
        }
        Controls.Label {
            Layout.fillWidth: true
            visible: !page.existing && !oneDriveButton.checked
            wrapMode: Text.Wrap
            color: Kirigami.Theme.disabledTextColor
            text: ["android", "ios"].includes(Qt.platform.os) ? qsTr("The vault is kept on this device, and everything in it is encrypted.")
                : qsTr("The vault gets its own folder in %1. The folder has the vault's name, but everything in it is encrypted.").arg(Vault.vaultsFolder)
        }
        Controls.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            color: Kirigami.Theme.disabledTextColor
            text: page.existing
                ? qsTr("The secret key is on the recovery sheet you saved when you created the vault.")
                : qsTr("Nobody can recover a forgotten master password, so choose one you'll remember. A passphrase of several random words is strong and easy to type.")
        }
        Controls.BusyIndicator {
            Layout.alignment: Qt.AlignHCenter
            running: Vault.busy
        }
    }
}
