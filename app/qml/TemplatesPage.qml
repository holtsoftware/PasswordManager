import QtQuick
import QtQuick.Controls as Controls
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.ScrollablePage {
    id: page
    title: qsTr("Templates")

    function open(editor) {
        if (editor)
            pageStack.replace(Qt.resolvedUrl("EntryPage.qml"), { editor: editor });
    }
    actions: Kirigami.Action {
        icon.name: "list-add"
        text: qsTr("New template")
        enabled: !Vault.allVaults // which vault would it be for?
        onTriggered: page.open(Vault.newTemplate())
    }
    ListView {
        id: list
        model: Vault.templates
        delegate: Controls.ItemDelegate {
            required property var modelData
            width: ListView.view.width
            icon.name: "document-new-from-template"
            text: (modelData.title !== "" ? modelData.title : qsTr("(no name)")) + (Vault.allVaults ? " – " + modelData.vaultName : "")
            onClicked: page.open(Vault.openEntry(modelData.entryId))
        }
        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 2
            visible: list.count === 0
            icon.name: "document-new-from-template"
            text: qsTr("No templates yet")
            explanation: qsTr("A template has the fields that new items start with. Make one here, or open an item and choose “Save as template…”.")
        }
    }
}
