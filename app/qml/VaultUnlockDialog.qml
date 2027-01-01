import QtQuick
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

// For a vault that the main vault doesn't have the key of yet.
Kirigami.PromptDialog {
    id: dialog
    objectName: "vaultUnlockDialog"
    property string vaultId: ""
    property string vaultName: ""

    title: qsTr("Unlock “%1”").arg(vaultName)
    subtitle: Vault.vaults.find(v => v.main)?.open ?? false
        ? qsTr("You only have to do this once. After that, unlocking your main vault opens this one too.")
        : qsTr("Enter its master password.")
    standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
    onOpened: field.forceActiveFocus()
    onAccepted: { Vault.unlockVault(vaultId, field.text); field.text = ""; }
    onRejected: field.text = ""
    Kirigami.PasswordField {
        id: field
        objectName: "vaultPassword"
        placeholderText: qsTr("Master password")
        onAccepted: dialog.accept()
    }
}
