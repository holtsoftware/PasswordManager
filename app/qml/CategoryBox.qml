import QtQuick
import QtQuick.Controls as Controls
import io.github.holtsoftware.passwordmanager

Controls.ComboBox {
    property string categoryId: ""
    property string except: "" // leaves out this one and all inside of it
    signal chosen(id: string)

    textRole: "path"
    model: [{ categoryId: "", path: qsTr("None") }].concat(Vault.categories.filter(
        c => except === "" || (c.categoryId !== except && !c.parents.includes(except))))
    currentIndex: Math.max(0, model.findIndex(c => c.categoryId === categoryId))
    onActivated: index => {
        categoryId = model[index].categoryId;
        currentIndex = Qt.binding(() => Math.max(0, model.findIndex(c => c.categoryId === categoryId)));
        chosen(categoryId);
    }
}
