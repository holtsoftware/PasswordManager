import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.holtsoftware.passwordmanager

// Shows whatever the browser is asking for.
Kirigami.PromptDialog {
    id: dialog
    readonly property var question: Browser.question
    readonly property bool asking: question.kind !== undefined
    property var shown: ({})
    property string entry: ""
    property bool answered: false

    onQuestionChanged: {
        if (asking) {
            shown = question;
            entry = question.kind === "get" ? question.entries[0].entry : "";
            answered = false;
            open();
        } else {
            answered = true;
            close();
        }
    }
    title: shown.kind === "connect" ? qsTr("Connect your browser?")
        : shown.kind === "create" ? qsTr("Save a passkey?") : qsTr("Sign in with a passkey?")
    subtitle: shown.kind === "connect"
        ? qsTr("A browser wants to use logins from this vault. Only allow this if you just used the browser extension, or a passkey on a website. It lasts until the vault locks.")
        : shown.kind === "create" ? qsTr("%1 wants to save a passkey for %2.").arg(shown.site).arg(shown.user || qsTr("your account"))
        : qsTr("%1 wants you to sign in.").arg(shown.site ?? "")
    closePolicy: Controls.Popup.CloseOnEscape
    standardButtons: Kirigami.Dialog.NoButton
    customFooterActions: [
        Kirigami.Action {
            text: qsTr("Allow")
            icon.name: "dialog-ok"
            enabled: dialog.shown.verify !== "password" || password.text !== ""
            onTriggered: {
                dialog.answered = true;
                Browser.allow(dialog.entry, password.text);
                password.text = "";
                dialog.close();
            }
        },
        Kirigami.Action {
            text: qsTr("Don't allow")
            icon.name: "dialog-cancel"
            onTriggered: dialog.close()
        }
    ]
    onClosed: {
        password.text = "";
        if (!answered)
            Browser.deny();
    }

    ColumnLayout {
        Controls.RadioButton {
            visible: dialog.shown.kind === "create" && (dialog.shown.entries ?? []).length > 0
            text: qsTr("As a new entry")
            checked: dialog.entry === ""
            onClicked: dialog.entry = ""
        }
        Repeater {
            model: dialog.shown.entries ?? []
            Controls.RadioButton {
                required property var modelData
                text: modelData.username ? modelData.title + " — " + modelData.username : modelData.title
                checked: dialog.entry === modelData.entry
                onClicked: dialog.entry = modelData.entry
            }
        }
        Kirigami.PasswordField {
            id: password
            Layout.fillWidth: true
            visible: dialog.shown.verify === "password"
            placeholderText: qsTr("Master password")
        }
    }
}
