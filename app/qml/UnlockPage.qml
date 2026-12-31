import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.Page {
    id: page
    title: Vault.name

    actions: Kirigami.Action {
        icon.name: "folder-locked"
        text: qsTr("Vaults…")
        onTriggered: applicationWindow().showVaults()
    }

    function submit() {
        if (passwordField.text !== "")
            Vault.unlock(passwordField.text);
        passwordField.text = "";
    }

    ColumnLayout {
        anchors.centerIn: parent
        width: Math.min(parent.width, Kirigami.Units.gridUnit * 20)
        spacing: Kirigami.Units.largeSpacing
        Kirigami.Icon {
            Layout.alignment: Qt.AlignHCenter
            implicitWidth: Kirigami.Units.iconSizes.huge
            implicitHeight: implicitWidth
            source: "lock"
        }
        Kirigami.Heading {
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            text: Vault.name
        }
        Kirigami.PasswordField {
            id: passwordField
            Layout.fillWidth: true
            enabled: !Vault.busy
            focus: true
            placeholderText: qsTr("Master password")
            onAccepted: page.submit()
            Component.onCompleted: forceActiveFocus()
        }
        Controls.Button {
            Layout.fillWidth: true
            enabled: !Vault.busy && passwordField.text !== ""
            icon.name: "unlock"
            text: qsTr("Unlock")
            onClicked: page.submit()
        }
        Controls.Button {
            Layout.fillWidth: true
            visible: Vault.systemUnlockReady
            enabled: !Vault.busy
            icon.name: "fingerprint"
            text: qsTr("Unlock with %1").arg(Vault.systemUnlockName)
            onClicked: Vault.unlockWithSystem()
        }
        Controls.BusyIndicator {
            Layout.alignment: Qt.AlignHCenter
            running: Vault.busy
        }
    }
}
