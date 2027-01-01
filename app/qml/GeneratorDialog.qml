import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

Kirigami.Dialog {
    id: dialog
    objectName: "generatorDialog"
    property string password: ""
    property int bits: 0
    property var options: ({})
    signal used(password: string)

    title: qsTr("Password generator")
    preferredWidth: Kirigami.Units.gridUnit * 24
    padding: Kirigami.Units.largeSpacing
    standardButtons: Kirigami.Dialog.Cancel
    customFooterActions: Kirigami.Action {
        icon.name: "dialog-ok-apply"
        text: qsTr("Use this password")
        onTriggered: dialog.use()
    }

    function start() {
        options = Vault.generatorOptions();
        regenerate();
        open();
    }
    function use() {
        Vault.setGeneratorOptions(options);
        used(password);
        close();
    }
    function regenerate() {
        const result = Vault.generate(options);
        password = result.password;
        bits = result.bits;
    }
    function change(name, value) {
        options = Object.assign({}, options, {[name]: value});
        regenerate();
    }
    onClosed: password = ""

    readonly property int kinds: ["lower", "upper", "digits", "symbols"].filter(k => options[k]).length
    readonly property int strength: bits < 50 ? 0 : bits < 70 ? 1 : bits < 100 ? 2 : 3

    component Option: Controls.Switch {
        required property string name
        Layout.fillWidth: true
        objectName: "option-" + name
        checked: dialog.options[name] ?? false
        onToggled: dialog.change(name, checked)
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Rectangle {
            Layout.fillWidth: true
            implicitHeight: result.implicitHeight + Kirigami.Units.largeSpacing * 2
            radius: Kirigami.Units.cornerRadius
            color: [Kirigami.Theme.negativeBackgroundColor, Kirigami.Theme.neutralBackgroundColor,
                Kirigami.Theme.positiveBackgroundColor, Kirigami.Theme.positiveBackgroundColor][dialog.strength]
            ColumnLayout {
                id: result
                anchors { left: parent.left; right: parent.right; top: parent.top; margins: Kirigami.Units.largeSpacing }
                Kirigami.SelectableLabel {
                    objectName: "generatedPassword"
                    Layout.fillWidth: true
                    text: dialog.password
                    textFormat: TextEdit.PlainText
                    wrapMode: TextEdit.WrapAnywhere
                    font.family: "monospace"
                    font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.2
                }
                RowLayout {
                    Controls.Label {
                        objectName: "strength"
                        Layout.fillWidth: true
                        font.bold: true
                        text: [qsTr("Weak"), qsTr("Fair"), qsTr("Good"), qsTr("Very strong")][dialog.strength]
                    }
                    Controls.Label { text: qsTr("Length: %1").arg(dialog.password.length) }
                }
            }
        }
        RowLayout {
            Layout.alignment: Qt.AlignRight
            Controls.Button {
                objectName: "regenerate"
                icon.name: "view-refresh"
                text: qsTr("Regenerate")
                onClicked: dialog.regenerate()
            }
            Controls.Button {
                icon.name: "edit-copy"
                text: qsTr("Copy")
                onClicked: { Vault.setGeneratorOptions(dialog.options); Vault.copySecret(dialog.password); }
            }
        }
        Kirigami.Separator { Layout.fillWidth: true }

        Option { name: "pronounceable"; text: qsTr("Pronounceable (made of words)") }
        RowLayout {
            id: size
            readonly property string name: dialog.options.pronounceable ? "words" : "length"
            Controls.Label { text: dialog.options.pronounceable ? qsTr("Words") : qsTr("Length") }
            Controls.Slider {
                objectName: "size"
                Accessible.name: dialog.options.pronounceable ? qsTr("Words") : qsTr("Length")
                Layout.fillWidth: true
                // Before the value, which would be cut off at the limits of the other kind.
                from: dialog.options.pronounceable ? 3 : 8
                to: dialog.options.pronounceable ? 12 : 64
                stepSize: 1
                value: dialog.options[size.name] ?? from
                onMoved: dialog.change(size.name, Math.round(value))
            }
            Controls.Label {
                Layout.minimumWidth: Kirigami.Units.gridUnit * 1.5
                horizontalAlignment: Text.AlignRight
                text: dialog.options[size.name] ?? ""
            }
        }

        ColumnLayout {
            visible: dialog.options.pronounceable ?? false
            Option { name: "wordUpper"; text: qsTr("Uppercase first letters") }
            Option { name: "wordDigits"; text: qsTr("Add a digit") }
            RowLayout {
                Controls.Label { Layout.fillWidth: true; text: qsTr("Separated by") }
                Controls.ComboBox {
                    objectName: "separator"
                    Accessible.name: qsTr("Separated by")
                    textRole: "text"
                    valueRole: "value"
                    model: [
                        { text: qsTr("Hyphen"), value: "-" }, { text: qsTr("Space"), value: " " }, { text: qsTr("Period"), value: "." },
                        { text: qsTr("Comma"), value: "," }, { text: qsTr("Underscore"), value: "_" }, { text: qsTr("Nothing"), value: "" }
                    ]
                    currentIndex: model.findIndex(s => s.value === dialog.options.separator)
                    onActivated: index => dialog.change("separator", model[index].value)
                }
            }
        }
        ColumnLayout {
            visible: !(dialog.options.pronounceable ?? false)
            // The last kind of character can't be switched off.
            Option { name: "lower"; text: qsTr("Lowercase"); enabled: !checked || dialog.kinds > 1 }
            Option { name: "upper"; text: qsTr("Uppercase"); enabled: !checked || dialog.kinds > 1 }
            Option { name: "digits"; text: qsTr("Digits"); enabled: !checked || dialog.kinds > 1 }
            Option { name: "symbols"; text: qsTr("Symbols"); enabled: !checked || dialog.kinds > 1 }
            Option { name: "avoidAmbiguous"; text: qsTr("Leave out characters that look alike") }
        }
    }
}
