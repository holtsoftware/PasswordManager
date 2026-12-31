import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.ScrollablePage {
    id: page
    title: qsTr("Set up your vault")

    property url folder
    property alias existing: existingButton.checked

    readonly property url location: oneDriveButton.checked ? "onedrive:" : folder
    readonly property bool located: oneDriveButton.checked ? Vault.oneDriveReady : folder.toString() !== ""

    Controls.ButtonGroup { id: vaultGroup }
    Controls.ButtonGroup { id: locationGroup }
    FolderDialog {
        id: folderDialog
        title: qsTr("Choose the vault folder")
        onAccepted: page.folder = selectedFolder
    }

    ColumnLayout {
        Kirigami.FormLayout {
            id: form
            Layout.fillWidth: true
            enabled: !Vault.busy

            Controls.RadioButton {
                Kirigami.FormData.label: qsTr("Vault:")
                text: qsTr("Create a new vault")
                Controls.ButtonGroup.group: vaultGroup
                checked: true
            }
            Controls.RadioButton {
                id: existingButton
                text: qsTr("Add existing vault")
                Controls.ButtonGroup.group: vaultGroup
            }
            Controls.RadioButton {
                Kirigami.FormData.label: qsTr("Location:")
                visible: Vault.oneDriveSupported
                text: qsTr("A folder on this computer")
                checked: true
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
            RowLayout {
                visible: !oneDriveButton.checked
                Kirigami.FormData.label: qsTr("Folder:")
                Controls.TextField {
                    Layout.fillWidth: true
                    readOnly: true
                    text: decodeURIComponent(page.folder.toString().replace("file://", ""))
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
                Kirigami.FormData.label: qsTr("Name:")
                visible: !page.existing
                text: qsTr("My vault")
            }
            Kirigami.PasswordField {
                id: passwordField
                Kirigami.FormData.label: qsTr("Master password:")
            }
            Kirigami.PasswordField {
                id: repeatField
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
                    : Vault.createVault(page.location, nameField.text, passwordField.text)
            }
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
