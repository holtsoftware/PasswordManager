import QtQuick
import QtQuick.Controls as Controls
import io.github.holtsoftware.passwordmanager

Controls.ComboBox {
    property string categoryId: ""
    property string vaultId: Vault.vaults.find(v => v.current)?.vaultId ?? ""
    property string except: "" // leaves out this one and all inside of it
    signal chosen(id: string)

    textRole: "path"
    model: [{ categoryId: "", path: qsTr("None") }].concat((Vault.categories, Vault.categoriesOf(vaultId)).filter( // again when any of them change
        c => except === "" || (c.categoryId !== except && !c.parents.includes(except))))
    // Not a binding: a ComboBox also changes this by itself, such as when its list changes.
    readonly property int wanted: Math.max(0, model.findIndex(c => c.categoryId === categoryId))
    function update() { currentIndex = wanted; }
    onWantedChanged: update()
    onModelChanged: Qt.callLater(update)
    Component.onCompleted: update()
    onActivated: index => {
        categoryId = model[index].categoryId;
        chosen(categoryId);
    }
}
