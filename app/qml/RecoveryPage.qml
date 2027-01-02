import QtCore
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.ScrollablePage {
    id: page
    title: qsTr("Save your secret key")

    FileDialog {
        id: saveDialog
        title: qsTr("Save the recovery sheet")
        fileMode: FileDialog.SaveFile
        currentFolder: StandardPaths.writableLocation(StandardPaths.DocumentsLocation)
        selectedFile: currentFolder + "/recovery-sheet.txt"
        onAccepted: if (Vault.saveRecoverySheet(selectedFile))
            applicationWindow().showPassiveNotification(qsTr("Recovery sheet saved."))
    }

    Connections {
        target: Vault
        function onRecoverySheetPrinted() { applicationWindow().showPassiveNotification(qsTr("Recovery sheet sent to the printer.")); }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing
        Controls.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: qsTr("To open this vault on another device, you need this secret key and your master password. This device remembers the key for you.")
        }
        Kirigami.SelectableLabel {
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            font.family: "monospace"
            font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.3
            text: Vault.recoveryKey
        }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: true
            type: Kirigami.MessageType.Warning
            text: qsTr("If you lose every copy of this key, nobody can open the vault. Print it or save it somewhere safe, but not in the same cloud storage as the vault.")
        }
        Flow { // it wraps on a phone
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            Layout.maximumWidth: buttons.implicitWidth
            spacing: Kirigami.Units.smallSpacing
            id: buttons
            Controls.Button {
                objectName: "print"
                icon.name: "document-print"
                text: qsTr("Print…")
                onClicked: Vault.printRecoverySheet()
            }
            Controls.Button {
                icon.name: "document-save"
                text: qsTr("Save recovery sheet…")
                onClicked: saveDialog.open()
            }
            Controls.Button {
                icon.name: "edit-copy"
                text: qsTr("Copy")
                onClicked: Vault.copySecret(Vault.recoveryKey)
            }
        }
        Controls.CheckBox {
            id: savedBox
            Layout.alignment: Qt.AlignHCenter
            text: qsTr("I have saved the secret key")
        }
        Controls.Button {
            Layout.alignment: Qt.AlignHCenter
            text: qsTr("Continue")
            icon.name: "go-next"
            enabled: savedBox.checked
            onClicked: Vault.closeRecoveryKey()
        }
    }
}
