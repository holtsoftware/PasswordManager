#pragma once
#include "pmcore.h"

#include <QMutex>
#include <QObject>
#include <QString>
#include <QUrl>
#include <atomic>
#include <functional>
#include <memory>

// Stores a vault in the app's own OneDrive folder, through Microsoft Graph. The permission it asks for
// (Files.ReadWrite.AppFolder) gives no access to the user's other files.
class OneDrive : public std::enable_shared_from_this<OneDrive> {
public:
    struct Settings {
        QString clientId;
        QUrl graph{QStringLiteral("https://graph.microsoft.com/v1.0")};
        QUrl login{QStringLiteral("https://login.microsoftonline.com/common/oauth2/v2.0")};
        QString folder = QStringLiteral("Vault"); // inside the app's folder
        int timeoutMs = 30000;
        int maxRetryWaitMs = 60000;
    };
    static constexpr auto scope = "Files.ReadWrite.AppFolder offline_access";

    // `tokenChanged` is called with each new refresh token, from any thread. Save it securely.
    OneDrive(Settings settings, std::function<void(QString)> tokenChanged);

    void setRefreshToken(const QString& token);
    bool signInNeeded() const { return signInNeeded_; } // the sign-in was missing, has expired or was withdrawn
    // For pm_vault_create and pm_vault_open. Its calls block, so use the vault in the background.
    pm_status createStorage(pm_storage** out);

private:
    struct Reply {
        int status = 0; // 0 if there was no answer
        QByteArray body;
        QUrl redirect;
        int retryAfterMs = 0;
    };
    Reply send(const QByteArray& method, const QUrl& url, const QByteArray& body, const QByteArray& contentType,
               const QString& token) const;
    Reply call(const QByteArray& method, const QUrl& url, const QByteArray& body = {});
    pm_status accessToken(QString& out, const QString& rejected = {});
    QUrl fileUrl(const QString& path, const QString& action = {}) const;
    static pm_status toStatus(int http);

    pm_status list(pm_sink* out);
    pm_status listFolder(const QString& folder, const QString& prefix, pm_sink* out);
    pm_status read(const QString& path, pm_sink* out);
    pm_status write(const QString& path, const QByteArray& data);
    pm_status remove(const QString& path);

    const Settings settings_;
    const std::function<void(QString)> tokenChanged_;
    QMutex mutex_; // guards the tokens
    QString refreshToken_, accessToken_;
    qint64 expires_ = 0;
    std::atomic<bool> signInNeeded_ = false;
};

// Opens the browser for the user to sign in. Calls `done` with a refresh token, or with an error.
void signInToOneDrive(QObject* context, const OneDrive::Settings& settings,
                      std::function<void(QString refreshToken, QString error)> done);
