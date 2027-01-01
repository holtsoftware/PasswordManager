import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.ScrollablePage {
    id: page
    required property EntryEditor editor
    readonly property var categories: (Vault.categories, Vault.categoriesOf(editor.vaultId)) // again when any of them change
    objectName: "entryPage"
    // Entries open read-only, so that nothing is changed by accident.
    property bool editing: false
    function edit() {
        if (editor.reload())
            editing = true;
    }
    function cancel() {
        applicationWindow().leave(() => {
            if (editor.isNew)
                return pageStack.pop();
            editing = false;
            editor.reload();
        });
    }
    title: editor.isNew ? (editor.isTemplate ? qsTr("New template") : qsTr("New login")) : editor.title

    function label(field) {
        if (field.label !== "")
            return field.label;
        switch (field.kind) {
        case "password": return qsTr("Password");
        case "text": return qsTr("Text");
        case "note": return qsTr("Notes");
        case "passkey": return qsTr("Passkey");
        case "otp": return qsTr("2FA code");
        case "recovery_codes": return qsTr("Recovery codes");
        default: return field.kind;
        }
    }
    function lines(text) { return text.split("\n").map(s => s.trim()).filter(s => s !== ""); }
    function apply() {
        // Read everything first: each change below reloads all of the form.
        const title = titleField.text, usernames = lines(usernamesField.text), urls = lines(urlsField.text);
        const tags = tagsField.text.split(",").map(s => s.trim()).filter(s => s !== "");
        editor.title = title;
        editor.usernames = usernames;
        editor.urls = urls;
        editor.tags = tags;
    }
    // A new entry counts as untouched until it differs from how it started, or its generated password is used.
    property string initial: ""
    property bool used: false
    function snapshot() {
        return JSON.stringify([editor.title, editor.usernames, editor.urls, editor.tags, editor.category,
            editor.fields.map(f => [f.fieldId, f.label, editor.value(f.fieldId)])]);
    }
    function hasUnsavedChanges() {
        if (!editing)
            return false;
        apply();
        return editor.isNew ? used || snapshot() !== initial : editor.modified;
    }
    function save() {
        apply();
        if (!editor.save())
            return false;
        editing = false;
        applicationWindow().showPassiveNotification(qsTr("Saved."));
        return true;
    }
    Connections {
        target: Vault
        function onAboutToLock() {
            // Locking can happen while nobody is here to ask. The version before is kept in the history.
            if (!page.hasUnsavedChanges())
                return;
            if (page.editor.title === "")
                page.editor.title = page.editor.isTemplate ? qsTr("Unsaved template") : qsTr("Unsaved login");
            page.editor.save();
        }
    }
    onBackRequested: event => {
        event.accepted = true;
        applicationWindow().leave(() => pageStack.pop());
    }
    Component.onCompleted: {
        if (editor.isNew) {
            if (!editor.isTemplate && editor.fields.length === 0)
                editor.addField("password", Vault.generate(Vault.generatorOptions()).password, true);
            initial = snapshot();
            editing = true;
            titleField.forceActiveFocus();
        }
    }

    actions: [
        Kirigami.Action {
            icon.name: "document-edit"
            text: qsTr("Edit")
            visible: !page.editing
            shortcut: "Ctrl+E"
            onTriggered: page.edit()
        },
        Kirigami.Action {
            icon.name: "document-save"
            text: qsTr("Save")
            visible: page.editing
            shortcut: StandardKey.Save
            onTriggered: page.save()
        },
        Kirigami.Action {
            icon.name: "list-add"
            text: qsTr("Add field")
            visible: page.editing
            Kirigami.Action { text: qsTr("Text…"); icon.name: "edit-rename"; onTriggered: nameDialog.add("text", false) }
            Kirigami.Action { text: qsTr("Password…"); icon.name: "password-generate"; onTriggered: nameDialog.add("password", true) }
            Kirigami.Action { text: qsTr("2FA code…"); icon.name: "clock"; visible: !page.editor.isTemplate; onTriggered: otpDialog.open() }
            Kirigami.Action { text: qsTr("Notes"); icon.name: "note"; onTriggered: { page.apply(); page.editor.addField("note", "", false); } }
            Kirigami.Action { text: qsTr("Recovery codes"); icon.name: "view-list-text"; onTriggered: { page.apply(); page.editor.addField("recovery_codes", "", true); } }
        },
        Kirigami.Action {
            icon.name: "dialog-cancel"
            text: qsTr("Cancel")
            visible: page.editing
            onTriggered: page.cancel()
        },
        Kirigami.Action {
            icon.name: "document-new-from-template"
            text: qsTr("Save as template…")
            visible: !page.editing && !page.editor.isTemplate
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: page.saveAsTemplate()
        },
        Kirigami.Action {
            icon.name: "view-history"
            text: qsTr("History…")
            visible: page.editor.history.length > 0
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: historyDialog.open()
        },
        Kirigami.Action {
            icon.name: "edit-move"
            text: qsTr("Move to another vault…")
            visible: !page.editing && Vault.vaults.length > 1
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: moveDialog.open()
        },
        Kirigami.Action {
            icon.name: "user-trash"
            text: qsTr("Move to trash")
            visible: !page.editor.isNew
            displayHint: Kirigami.DisplayHint.AlwaysHide
            onTriggered: { Vault.trashEntry(page.editor.entryId); pageStack.pop(); }
        }
    ]

    function moveTo(vault) {
        moveDialog.close();
        if (!Vault.moveEntry(editor.entryId, vault.vaultId))
            return;
        applicationWindow().showPassiveNotification(qsTr("Moved to “%1”.").arg(vault.name));
        pageStack.pop();
    }
    Kirigami.Dialog {
        id: moveDialog
        objectName: "moveDialog"
        title: qsTr("Move to another vault")
        preferredWidth: Kirigami.Units.gridUnit * 20
        ColumnLayout {
            spacing: 0
            Repeater {
                model: Vault.vaults.filter(v => v.vaultId !== page.editor.vaultId)
                Controls.ItemDelegate {
                    required property var modelData
                    Layout.fillWidth: true
                    enabled: modelData.open
                    icon.name: modelData.open ? "folder" : "folder-locked"
                    text: modelData.open ? modelData.name : qsTr("%1 (locked)").arg(modelData.name)
                    onClicked: page.moveTo(modelData)
                }
            }
        }
    }

    // Names a new field, or renames one.
    Kirigami.PromptDialog {
        id: nameDialog
        objectName: "nameDialog"
        property string fieldId: "" // empty for a new field
        property string kind: ""
        property bool secret: false
        function add(kind, secret) {
            fieldId = "";
            nameDialog.kind = kind;
            nameDialog.secret = secret;
            show(kind, "");
        }
        function rename(field) {
            fieldId = field.fieldId;
            show(field.kind, field.label);
        }
        function show(kind, name) {
            nameField.placeholderText = page.label({kind: kind, label: ""});
            nameField.text = name;
            open();
        }
        title: fieldId === "" ? qsTr("Add a field") : qsTr("Rename field")
        standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
        onOpened: nameField.forceActiveFocus()
        onAccepted: {
            page.apply();
            if (fieldId === "")
                page.editor.addField(kind, "", secret, nameField.text.trim());
            else
                page.editor.setLabel(fieldId, nameField.text);
        }
        Controls.TextField {
            id: nameField
            objectName: "fieldName"
            Accessible.name: qsTr("Name")
            onAccepted: nameDialog.accept()
        }
    }
    GeneratorDialog {
        id: generatorDialog
        property string fieldId: ""
        onUsed: password => {
            page.editor.setValue(fieldId, password);
        }
    }
    function saveAsTemplate() {
        const made = Vault.templateFrom(editor);
        if (made)
            pageStack.replace(Qt.resolvedUrl("EntryPage.qml"), { editor: made, used: true });
    }
    // One for all fields: a change makes the form again, which would remove a menu inside of it.
    Controls.Menu {
        id: fieldMenu
        objectName: "fieldMenu"
        property var field: ({})
        property int index: 0
        function move(by) {
            page.apply();
            page.editor.moveField(field.fieldId, index + by);
        }
        Controls.MenuItem { objectName: "rename"; text: qsTr("Rename…"); icon.name: "edit-rename"; onTriggered: nameDialog.rename(fieldMenu.field) }
        Controls.MenuItem { objectName: "moveUp"; text: qsTr("Move up"); icon.name: "arrow-up"; enabled: fieldMenu.index > 0; onTriggered: fieldMenu.move(-1) }
        Controls.MenuItem {
            objectName: "moveDown"
            text: qsTr("Move down")
            icon.name: "arrow-down"
            enabled: fieldMenu.index < page.editor.fields.length - 1
            onTriggered: fieldMenu.move(1)
        }
        Controls.MenuSeparator {}
        Controls.MenuItem {
            objectName: "remove"
            text: qsTr("Remove")
            icon.name: "edit-delete-remove"
            onTriggered: { page.apply(); page.editor.removeField(fieldMenu.field.fieldId); }
        }
    }

    Kirigami.PromptDialog {
        id: otpDialog
        title: qsTr("Add a 2FA code")
        subtitle: qsTr("Paste the setup key or the otpauth:// link from the website.")
        standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
        onAccepted: {
            page.apply();
            if (!page.editor.addOtp(otpField.text))
                applicationWindow().showPassiveNotification(qsTr("That isn't a valid setup key or link."));
            otpField.text = "";
        }
        onRejected: otpField.text = ""
        Controls.TextField { id: otpField; objectName: "setupKey"; Accessible.name: qsTr("Setup key or link"); inputMethodHints: Qt.ImhSensitiveData }
    }
    Kirigami.Dialog {
        id: historyDialog
        title: qsTr("Older versions")
        preferredWidth: Kirigami.Units.gridUnit * 20
        ColumnLayout {
            spacing: 0
            Repeater {
                model: page.editor.history
                Controls.ItemDelegate {
                    required property var modelData
                    Layout.fillWidth: true
                    icon.name: "edit-undo"
                    text: modelData.modified.toLocaleString(Qt.locale(), Locale.ShortFormat)
                    onClicked: {
                        page.editing = true;
                        page.editor.restoreHistory(modelData.index);
                        historyDialog.close();
                        applicationWindow().showPassiveNotification(qsTr("Older version loaded. Save to keep it."));
                    }
                }
            }
        }
    }

    component ValueLabel: Kirigami.SelectableLabel {
        Layout.fillWidth: true
        Layout.alignment: Qt.AlignVCenter
        textFormat: TextEdit.PlainText // what is in an entry is never formatting
        wrapMode: TextEdit.Wrap
    }
    // One value that can be read and copied.
    component ReadOnlyRow: RowLayout {
        id: row
        required property string value
        property bool website: false
        property bool copyable: true
        visible: !page.editing && value !== ""
        Layout.fillWidth: true
        ValueLabel {
            objectName: "readOnlyValue"
            text: row.value
        }
        Controls.ToolButton {
            visible: row.website
            icon.name: "internet-services"
            display: Controls.AbstractButton.IconOnly
            text: qsTr("Open website")
            enabled: page.canOpen(row.value)
            onClicked: page.openWebsite(row.value)
        }
        Controls.ToolButton {
            visible: row.copyable
            icon.name: "edit-copy"
            display: Controls.AbstractButton.IconOnly
            objectName: "copyValue"
            text: qsTr("Copy")
            onClicked: Vault.copyText(row.value)
        }
    }
    function canOpen(url) { return url !== "" && (!url.includes("://") || /^https?:\/\//i.test(url)); }
    function openWebsite(url) { Qt.openUrlExternally(url.includes("://") ? url : "https://" + url); }

    Kirigami.FormLayout {
        ReadOnlyRow {
            Kirigami.FormData.label: page.editor.isTemplate ? qsTr("Template name:") : qsTr("Title:")
            value: page.editor.title
        }
        ReadOnlyRow {
            Kirigami.FormData.label: qsTr("Category:")
            value: page.categories.find(c => c.categoryId === page.editor.category)?.path ?? ""
        }
        ReadOnlyRow {
            visible: Vault.allVaults && !page.editing
            copyable: false
            Kirigami.FormData.label: qsTr("Vault:")
            value: page.editor.vaultName
        }
        // Each username and website has its own row, so that each can be copied.
        // They are in a column because the FormLayout puts rows that are added later below all others.
        ColumnLayout {
            visible: !page.editing && page.editor.usernames.length > 0
            Kirigami.FormData.label: qsTr("Username:")
            Layout.fillWidth: true
            Repeater {
                model: page.editor.usernames
                ReadOnlyRow {
                    required property string modelData
                    objectName: "usernameRow"
                    value: modelData
                }
            }
        }
        ColumnLayout {
            visible: !page.editing && page.editor.urls.length > 0
            Kirigami.FormData.label: qsTr("Website:")
            Layout.fillWidth: true
            Repeater {
                model: page.editor.urls
                ReadOnlyRow {
                    required property string modelData
                    objectName: "urlRow"
                    value: modelData
                    website: true
                }
            }
        }
        ReadOnlyRow {
            Kirigami.FormData.label: qsTr("Tags:")
            value: page.editor.tags.join(", ")
        }

        Controls.TextField {
            id: titleField
            visible: page.editing
            objectName: "title"
            Accessible.name: page.editor.isTemplate ? qsTr("Template name") : qsTr("Title") // without a name, iOS leaves it out
            Kirigami.FormData.label: page.editor.isTemplate ? qsTr("Template name:") : qsTr("Title:")
            Layout.fillWidth: true
            text: page.editor.title
        }
        CategoryBox {
            objectName: "category"
            Accessible.name: qsTr("Category")
            vaultId: page.editor.vaultId
            visible: page.editing && page.categories.length > 0
            Kirigami.FormData.label: qsTr("Category:")
            Layout.fillWidth: true
            categoryId: page.editor.category
            onChosen: id => {
                page.apply();
                page.editor.category = id;
                categoryId = Qt.binding(() => page.editor.category);
            }
        }
        RowLayout {
            visible: page.editing
            Kirigami.FormData.label: qsTr("Username:")
            Controls.TextArea {
                id: usernamesField
                objectName: "usernames"
                Accessible.name: qsTr("Username")
                inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                Layout.fillWidth: true
                text: page.editor.usernames.join("\n")
                KeyNavigation.priority: KeyNavigation.BeforeItem
                KeyNavigation.tab: urlsField
            }
            Controls.ToolButton {
                icon.name: "edit-copy"
                display: Controls.AbstractButton.IconOnly
                text: qsTr("Copy username")
                enabled: usernamesField.text !== ""
                onClicked: Vault.copyText(page.lines(usernamesField.text)[0])
            }
        }
        RowLayout {
            visible: page.editing
            Kirigami.FormData.label: qsTr("Website:")
            Controls.TextArea {
                id: urlsField
                objectName: "urls"
                Accessible.name: qsTr("Website")
                inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                Layout.fillWidth: true
                text: page.editor.urls.join("\n")
                KeyNavigation.priority: KeyNavigation.BeforeItem
                KeyNavigation.tab: tagsField
            }
            Controls.ToolButton {
                icon.name: "internet-services"
                display: Controls.AbstractButton.IconOnly
                text: qsTr("Open website")
                readonly property string first: page.lines(urlsField.text)[0] ?? ""
                enabled: page.canOpen(first)
                onClicked: page.openWebsite(first)
            }
        }
        Controls.TextField {
            id: tagsField
            Accessible.name: qsTr("Tags")
            visible: page.editing
            Kirigami.FormData.label: qsTr("Tags:")
            Layout.fillWidth: true
            placeholderText: qsTr("Separated by commas")
            text: page.editor.tags.join(", ")
        }

        Repeater {
            model: page.editor.fields
            RowLayout {
                id: field
                required property var modelData
                required property int index
                readonly property bool isPassword: modelData.kind === "password"
                readonly property bool isOtp: modelData.kind === "otp"
                readonly property bool isPasskey: modelData.kind === "passkey"
                property bool revealed: !modelData.secret || page.editor.value(modelData.fieldId) === "" // nothing to hide yet
                property int version: 0 // goes up to show a value that wasn't typed here
                function value() { return version >= 0 ? page.editor.value(modelData.fieldId) : ""; }
                Connections {
                    target: page.editor
                    function onValueChanged(fieldId) { if (fieldId === field.modelData.fieldId) ++field.version; }
                }
                Kirigami.FormData.label: page.label(modelData) + ":"
                Layout.fillWidth: true

                ValueLabel {
                    objectName: "fieldValue"
                    visible: !page.editing && !field.isOtp && !field.isPasskey
                    font.family: field.isPassword ? "monospace" : Kirigami.Theme.defaultFont.family
                    wrapMode: field.isPassword ? TextEdit.WrapAnywhere : TextEdit.Wrap
                    text: !visible ? "" : field.revealed ? field.value() : "••••••••••••"
                }
                Controls.TextField {
                    Layout.fillWidth: true
                    objectName: "password"
                    Accessible.name: page.label(field.modelData)
                    visible: field.isPassword && page.editing
                    readOnly: !field.revealed
                    font.family: "monospace"
                    // The real password only reaches the UI once it is revealed.
                    text: !field.isPassword ? "" : field.revealed ? field.value() : "••••••••••••"
                    inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                    onTextEdited: page.editor.setValue(field.modelData.fieldId, text)
                }
                Controls.TextArea {
                    Layout.fillWidth: true
                    Accessible.name: page.label(field.modelData)
                    visible: page.editing && !field.isPassword && !field.isOtp && !field.isPasskey
                    readOnly: !field.revealed
                    text: field.isPassword || field.isOtp || field.isPasskey ? "" : field.revealed ? field.value() : "••••••••••••"
                    wrapMode: TextEdit.Wrap
                    onTextChanged: if (page.editing && field.revealed && activeFocus) page.editor.setValue(field.modelData.fieldId, text)
                }
                Controls.Label {
                    id: codeLabel
                    property var code: ({})
                    function update() { code = page.editor.otpCode(field.modelData.fieldId); }
                    Layout.fillWidth: true
                    visible: field.isOtp
                    font.family: "monospace"
                    font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.4
                    text: code.code ? code.code.replace(/^(.{3})(.{3})$/, "$1 $2") + "  (" + code.secondsLeft + ")" : ""
                    Timer {
                        interval: 1000
                        repeat: true
                        triggeredOnStart: true
                        running: field.isOtp && Vault.status === Vault.Unlocked
                        onTriggered: codeLabel.update()
                    }
                }
                Controls.ToolButton {
                    visible: field.modelData.secret && !field.isOtp && !field.isPasskey
                    icon.name: field.revealed ? "view-hidden" : "view-visible"
                    display: Controls.AbstractButton.IconOnly
                    objectName: "reveal"
                    text: field.revealed ? qsTr("Hide") : qsTr("Show")
                    onClicked: field.revealed = !field.revealed
                }
                Controls.Label {
                    Layout.fillWidth: true
                    visible: field.isPasskey
                    text: qsTr("Saved. Used by your browser to sign in.")
                }
                Controls.ToolButton {
                    visible: !field.isPasskey
                    icon.name: "edit-copy"
                    display: Controls.AbstractButton.IconOnly
                    text: qsTr("Copy")
                    onClicked: {
                        page.used = true;
                        field.isOtp ? page.editor.copyOtp(field.modelData.fieldId) : page.editor.copyField(field.modelData.fieldId);
                    }
                }
                Controls.ToolButton {
                    visible: field.isPassword && page.editing
                    icon.name: "password-generate"
                    display: Controls.AbstractButton.IconOnly
                    objectName: "generate"
                    text: qsTr("Generate a new password…")
                    onClicked: {
                        generatorDialog.fieldId = field.modelData.fieldId;
                        generatorDialog.start();
                    }
                }
                Controls.ToolButton {
                    id: menuButton
                    visible: page.editing
                    icon.name: "overflow-menu"
                    display: Controls.AbstractButton.IconOnly
                    objectName: "fieldMenuButton"
                    text: qsTr("More options")
                    onClicked: {
                        fieldMenu.field = field.modelData;
                        fieldMenu.index = field.index;
                        fieldMenu.popup(menuButton, 0, menuButton.height);
                    }
                }
            }
        }
    }
}
