#pragma once
#include <QByteArray>
#include <QList>
#include <QString>
#include <functional>

// Asks the app for a passkey, over the same connection as browsers. Windows' requests come in through this.

struct PasskeyAsk {
    bool creating = false;
    QString site; // such as "example.com"
    QByteArray clientDataHash; // 32 bytes, from Windows, which checked who asks
    QList<QByteArray> credentials; // allowed when signing in, excluded when creating
    bool mustVerify = false;
    // Only for creating.
    bool es256 = true; // the website accepts the only kind we have
    QByteArray userId;
    QString siteName, userName, displayName;
};

struct PasskeyAnswer {
    enum Result { Done, Denied, Exists, NotFound, Failed };
    Result result = Failed;
    QByteArray credentialId, authenticatorData;
    QByteArray signature, userId; // only when signing in
};

// Waits until the user has answered, and before that, until the vault is unlocked. Starts the app if it isn't running.
// `cancelled` is asked often. Once it says yes, the app stops asking too.
PasskeyAnswer askApp(const PasskeyAsk& ask, const QString& socketName, const std::function<void()>& startApp,
                     const std::function<bool()>& cancelled, int timeoutMs = 300000);
