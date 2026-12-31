import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.OverlayDrawer {
    id: drawer
    edge: Qt.LeftEdge
    width: Kirigami.Units.gridUnit * 12
    leftPadding: 0
    rightPadding: 0
    topPadding: 0
    bottomPadding: 0

    property var collapsed: ({}) // ids of categories whose contents are hidden
    readonly property var rows: Vault.categories.filter(c => !c.parents.some(p => collapsed[p]))

    function choose(id) {
        Vault.searchText = ""; // a search looks everywhere
        Vault.category = id;
        if (modal)
            close();
    }
    function toggle(id) { collapsed = Object.assign({}, collapsed, {[id]: !collapsed[id]}); }

    component Row: Controls.ItemDelegate {
        id: row
        property string name
        property int count
        property int depth: 0
        property bool parentRow: false
        property bool open: true
        signal toggled
        width: ListView.view?.width ?? parent?.width ?? 0
        contentItem: RowLayout {
            spacing: Kirigami.Units.smallSpacing
            Item { implicitWidth: row.depth * Kirigami.Units.gridUnit }
            Controls.ToolButton {
                opacity: row.parentRow ? 1 : 0
                enabled: row.parentRow
                implicitWidth: Kirigami.Units.iconSizes.smallMedium
                implicitHeight: implicitWidth
                icon.name: row.open ? "arrow-down" : "arrow-right"
                icon.width: Kirigami.Units.iconSizes.small
                icon.height: Kirigami.Units.iconSizes.small
                display: Controls.AbstractButton.IconOnly
                text: row.open ? qsTr("Collapse") : qsTr("Expand")
                onClicked: row.toggled()
            }
            Controls.Label {
                Layout.fillWidth: true
                elide: Text.ElideRight
                textFormat: Text.PlainText
                text: row.name
                color: row.highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
            }
            Controls.Label {
                text: row.count
                opacity: 0.7
                color: row.highlighted ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor
            }
        }
    }

    Controls.Menu {
        id: menu
        property var category: ({})
        Controls.MenuItem { text: qsTr("New category inside…"); icon.name: "folder-new"; onTriggered: categoryDialog.add(menu.category.categoryId) }
        Controls.MenuItem { text: qsTr("Edit…"); icon.name: "document-edit"; onTriggered: categoryDialog.edit(menu.category) }
        Controls.MenuItem { text: qsTr("Remove…"); icon.name: "edit-delete"; onTriggered: removeDialog.open() }
    }
    CategoryDialog { id: categoryDialog }
    Kirigami.PromptDialog {
        id: removeDialog
        title: qsTr("Remove this category?")
        subtitle: (menu.category.parents ?? []).length > 0
            ? qsTr("What is in “%1” moves to the category around it. No items are deleted.").arg(menu.category.name ?? "")
            : qsTr("What is in “%1” is kept, without a category. No items are deleted.").arg(menu.category.name ?? "")
        standardButtons: Kirigami.Dialog.Yes | Kirigami.Dialog.Cancel
        onAccepted: Vault.removeCategory(menu.category.categoryId)
    }

    contentItem: ColumnLayout {
        spacing: 0
        Controls.ScrollView {
            Layout.fillWidth: true
            Layout.fillHeight: true
            ListView {
                id: tree
                objectName: "categoryTree"
                clip: true
                model: drawer.rows
                header: Row {
                    name: qsTr("All items")
                    count: Vault.categoryTotals.all ?? 0
                    highlighted: Vault.category === ""
                    onClicked: drawer.choose("")
                }
                footer: Row {
                    visible: Vault.categories.length > 0 && count > 0
                    height: visible ? implicitHeight : 0
                    name: qsTr("No category")
                    count: Vault.categoryTotals.none ?? 0
                    highlighted: Vault.category === "none"
                    onClicked: drawer.choose("none")
                }
                delegate: Row {
                    id: item
                    required property var modelData
                    name: modelData.name
                    count: modelData.count
                    depth: modelData.parents.length
                    parentRow: modelData.hasChildren
                    open: !drawer.collapsed[modelData.categoryId]
                    highlighted: Vault.category === modelData.categoryId
                    onClicked: drawer.choose(modelData.categoryId)
                    onToggled: drawer.toggle(modelData.categoryId)
                    function showMenu() { menu.category = modelData; menu.popup(); }
                    onPressAndHold: showMenu()
                    TapHandler { acceptedButtons: Qt.RightButton; onTapped: item.showMenu() }
                }
            }
        }
        Kirigami.Separator { Layout.fillWidth: true }
        RowLayout {
            Layout.margins: Kirigami.Units.smallSpacing
            Controls.ToolButton {
                Layout.fillWidth: true
                icon.name: "folder-new"
                text: qsTr("New category…")
                onClicked: categoryDialog.add(Vault.category === "none" ? "" : Vault.category)
            }
            Controls.ToolButton {
                readonly property var selected: Vault.categories.find(c => c.categoryId === Vault.category)
                enabled: selected !== undefined
                icon.name: "overflow-menu"
                display: Controls.AbstractButton.IconOnly
                text: qsTr("Change the selected category")
                onClicked: { menu.category = selected; menu.popup(); }
            }
        }
    }
}
