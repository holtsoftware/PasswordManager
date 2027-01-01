import QtQuick
import QtQuick.Controls as Controls
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

// Makes a category, or renames and moves one.
Kirigami.PromptDialog {
    id: dialog
    objectName: "categoryDialog"
    property string categoryId: "" // empty for a new one

    function add(parent) {
        categoryId = "";
        nameField.text = "";
        parentBox.categoryId = parent;
        open();
    }
    function edit(category) {
        categoryId = category.categoryId;
        nameField.text = category.name;
        parentBox.categoryId = category.parents[category.parents.length - 1] ?? "";
        open();
    }

    title: categoryId === "" ? qsTr("New category") : qsTr("Edit category")
    standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
    onOpened: nameField.forceActiveFocus()
    onAccepted: if (nameField.text.trim() !== "") Vault.saveCategory(categoryId, nameField.text, parentBox.categoryId)

    Kirigami.FormLayout {
        Controls.TextField {
            id: nameField
            objectName: "categoryName"
            Accessible.name: qsTr("Name")
            Kirigami.FormData.label: qsTr("Name:")
            onAccepted: dialog.accept()
        }
        CategoryBox {
            id: parentBox
            Accessible.name: qsTr("Inside of")
            Kirigami.FormData.label: qsTr("Inside of:")
            except: dialog.categoryId
        }
    }
}
