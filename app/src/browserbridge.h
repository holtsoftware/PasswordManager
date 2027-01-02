#pragma once
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QPointer>
#include <QQmlEngine>
#include <QSet>
#include <QVariant>

class VaultController;

// Answers the browser extension. Asks the user before a browser gets any access, and again for every
// passkey. One question at a time.
class BrowserBridge : public QObject {
    Q_OBJECT
    QML_NAMED_ELEMENT(Browser)
    QML_SINGLETON
    // What to ask, or empty: {kind: "connect"|"create"|"get", site, user, entries: [{entry, title, username}],
    // verify: ""|"system"|"password"}
    Q_PROPERTY(QVariantMap question READ question NOTIFY questionChanged)
public:
    explicit BrowserBridge(VaultController* vault, QObject* parent = nullptr);
    ~BrowserBridge() override;
    static void setInstance(BrowserBridge* b) { instance_ = b; }
    static BrowserBridge* create(QQmlEngine*, QJSEngine*);

    bool listen(const QString& socketPath);
    static QString defaultSocketPath();
    QVariantMap question() const { return question_; }
    Q_INVOKABLE void allow(const QString& entry = {}, const QString& password = {});
    Q_INVOKABLE void deny();

Q_SIGNALS:
    void questionChanged();
    void showWindow();

private:
    void onConnection();
    void handle(QLocalSocket* socket, const QJsonObject& message);
    void answerPasskey(QLocalSocket* socket, const QJsonObject& message, const QString& entry, bool verified);
    void ask(QLocalSocket* socket, const QJsonObject& message, QVariantMap question);
    void closeQuestion();
    static void reply(QLocalSocket* socket, const QJsonObject& to, QJsonObject answer);
    static void fail(QLocalSocket* socket, const QJsonObject& to, const QString& error);

    static inline BrowserBridge* instance_ = nullptr;
    VaultController* vault_;
    QLocalServer server_;
    QSet<QLocalSocket*> allowed_;
    QVariantMap question_;
    QPointer<QLocalSocket> asking_; // who the question is for
    QJsonObject request_;
};
