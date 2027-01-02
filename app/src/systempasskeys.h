#pragma once
#include <QByteArray>
#include <QList>
#include <QString>
#include <QVariant>
#include <functional>

class QNetworkAccessManager;
class QUrl;
class VaultController;

// Passkeys for other apps and browsers on Android, which sends requests in the JSON form that websites use (WebAuthn).

// Who asks, as Android says. Never from the request itself.
struct PasskeyCaller {
    QString origin;             // a website's from a browser we trust, or appOrigin()
    bool appVerified = false;   // for an app: appMayGetLogins() said yes for the request's website
    QByteArray clientDataHash;  // from such a browser, or empty
};
QString appOrigin(const QByteArray& certificateSha256); // empty if that isn't a SHA-256 hash

// The website that a request is about. Empty if it isn't a valid request.
QString passkeySite(bool creating, const QByteArray& request);

struct PasskeyQuestion {
    enum Problem { None, Locked, Invalid, Exists, NotFound };
    Problem problem = None;
    QString site, user;    // `user` only when creating
    bool mustVerify = false; // the website insists on a fingerprint or similar
    // {entry, title, username} to sign in with. When creating: the login for this username, or nothing to make a new one.
    QVariantList entries;
};
PasskeyQuestion askPasskey(VaultController* vault, bool creating, const QByteArray& request, const PasskeyCaller& caller);

// The answer in JSON, or empty if that failed. Only after the user agreed. An empty entry makes a new login.
// `verified`: the system just checked that it's the user.
QByteArray answerPasskey(VaultController* vault, bool creating, const QByteArray& request, const PasskeyCaller& caller,
                         const QString& entry, bool verified);

// Whether this website's list of apps (Digital Asset Links) lets an app with one of these signing keys get its logins.
bool assetLinksAllow(const QByteArray& json, const QString& package, const QList<QByteArray>& certificateSha256);
QUrl assetLinksAddress(const QString& site); // empty if it can't have one
// Reads the list now, from `address`. `done` is called later. Anything that goes wrong means no.
void appMayGetLogins(QNetworkAccessManager* network, const QUrl& address, const QString& package,
                     const QList<QByteArray>& certificateSha256, std::function<void(bool)> done);
