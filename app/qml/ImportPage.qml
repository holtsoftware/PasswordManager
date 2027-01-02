import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.ScrollablePage {
    id: page
    title: qsTr("Import from Enpass")
    property var preview: null
    property int imported: -1
    Component.onDestruction: Vault.closeImport()

    Connections {
        target: Vault
        function onImportReady(preview) { page.imported = -1; page.preview = preview; }
        function onImportDone(count) { page.preview = null; page.imported = count; }
    }
    FileDialog {
        id: fileDialog
        title: qsTr("Choose the Enpass export")
        nameFilters: [qsTr("Enpass export (*.json)")]
        onAccepted: Vault.readImport(selectedFile)
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        ColumnLayout {
            visible: page.preview === null && page.imported < 0
            Controls.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: qsTr("In Enpass on your computer, choose File > Export and the .json format. The file isn't encrypted, so don't save it in a synced folder, and delete it when you're done.")
            }
            Controls.Button {
                icon.name: "document-open"
                text: qsTr("Choose file…")
                onClicked: fileDialog.open()
            }
        }

        ColumnLayout {
            visible: page.preview !== null
            Kirigami.Heading {
                level: 3
                text: page.preview ? qsTr("%1 items found").arg(page.preview.total) : ""
            }
            Controls.CheckBox {
                id: duplicatesBox
                visible: page.preview !== null && page.preview.duplicates > 0
                text: page.preview ? qsTr("Also import %1 that you probably already have").arg(page.preview.duplicates) : ""
            }
            Controls.CheckBox {
                id: trashedBox
                visible: page.preview !== null && page.preview.trashed > 0
                text: page.preview ? qsTr("Also import %1 from Enpass's trash, into the trash").arg(page.preview.trashed) : ""
            }
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                visible: page.preview !== null && page.preview.warnings.length > 0
                type: Kirigami.MessageType.Warning
                text: page.preview ? page.preview.warnings.join("\n") : ""
            }
            Controls.Button {
                icon.name: "document-import"
                text: qsTr("Import")
                enabled: !Vault.busy
                onClicked: Vault.runImport(trashedBox.checked, duplicatesBox.checked)
            }
            Controls.BusyIndicator { running: Vault.busy; visible: running }
            Repeater {
                model: page.preview ? page.preview.items : []
                Controls.Label {
                    required property var modelData
                    readonly property bool skipped: (modelData.trashed && !trashedBox.checked) || (modelData.duplicate && !duplicatesBox.checked)
                    Layout.fillWidth: true
                    elide: Text.ElideRight
                    opacity: skipped ? 0.5 : 1
                    font.strikeout: skipped
                    textFormat: Text.PlainText
                    text: modelData.username !== "" ? modelData.title + " — " + modelData.username : modelData.title
                }
            }
        }

        ColumnLayout {
            visible: page.imported >= 0
            Kirigami.Heading { level: 3; text: qsTr("%1 items imported").arg(page.imported) }
            Kirigami.InlineMessage {
                id: deleteMessage
                Layout.fillWidth: true
                visible: true
                type: Kirigami.MessageType.Warning
                text: qsTr("The export still has all your passwords, unencrypted. Check that everything came across, then delete it.")
                actions: Kirigami.Action {
                    icon.name: "edit-delete"
                    text: qsTr("Delete the export")
                    onTriggered: if (Vault.deleteImportFile()) {
                        deleteMessage.visible = false;
                        applicationWindow().showPassiveNotification(qsTr("Export deleted."));
                    }
                }
            }
        }
    }
}
