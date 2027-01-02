import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.ScrollablePage {
    id: page
    title: qsTr("Trash")

    actions: Kirigami.Action {
        icon.name: "edit-delete"
        text: qsTr("Empty trash…")
        enabled: Vault.trash.count > 0
        onTriggered: emptyDialog.open()
    }
    Kirigami.PromptDialog {
        id: emptyDialog
        title: qsTr("Empty the trash?")
        subtitle: (Vault.allVaults ? qsTr("This empties the trash of all open vaults.") + " " : "") + qsTr("The entries are erased on all your devices and can't be restored. Your cloud storage may keep old encrypted copies for a while.")
        standardButtons: Kirigami.Dialog.Yes | Kirigami.Dialog.Cancel
        onAccepted: Vault.emptyTrash()
    }

    ListView {
        id: list
        model: Vault.trash
        delegate: Controls.ItemDelegate {
            id: item
            required property string entryId
            required property string title
            required property date modified
            required property string vaultName
            width: ListView.view.width
            hoverEnabled: false
            down: false
            contentItem: RowLayout {
                ColumnLayout {
                    spacing: 0
                    Controls.Label { Layout.fillWidth: true; elide: Text.ElideRight; text: item.title }
                    Controls.Label {
                        font: Kirigami.Theme.smallFont
                        opacity: 0.7
                        text: (Vault.allVaults ? item.vaultName + " · " : "") + qsTr("Deleted %1").arg(item.modified.toLocaleString(Qt.locale(), Locale.ShortFormat))
                    }
                }
                Controls.Button {
                    icon.name: "edit-undo"
                    text: qsTr("Restore")
                    onClicked: Vault.restoreEntry(item.entryId)
                }
            }
        }
        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            visible: list.count === 0
            icon.name: "user-trash"
            text: qsTr("The trash is empty")
            explanation: qsTr("Deleted entries stay here for 30 days.")
        }
    }
}
