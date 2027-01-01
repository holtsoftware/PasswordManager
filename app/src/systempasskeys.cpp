#include "systempasskeys.h"

#include "passkeyrequest.h"
#include "vaultcontroller.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QUrl>
#include <algorithm>
#include <memory>

using namespace Qt::StringLiterals;
using namespace pmx;

namespace {

constexpr qsizetype maxRequest = 1024 * 1024;
constexpr qint64 maxList = 1024 * 1024;

// The same form as the browser extension's requests. Empty if it isn't valid.
QJsonObject simplify(bool creating, const QByteArray& request, const PasskeyCaller& caller)
{
    if (request.size() > maxRequest)
        return {};
    const QJsonObject in = QJsonDocument::fromJson(request).object();
    const QJsonObject rp = in[u"rp"_s].toObject(), user = in[u"user"_s].toObject();
    QString site = creating ? rp[u"id"_s].toString() : in[u"rpId"_s].toString();
    if (site.isEmpty() && caller.origin.startsWith(u"https://"))
        site = QUrl(caller.origin).host(); // that's the default
    if (site.isEmpty() || in[u"challenge"_s].toString().isEmpty() || (creating && user[u"id"_s].toString().isEmpty()))
        return {};
    QJsonArray ids;
    const QJsonArray listed = in[creating ? u"excludeCredentials"_s : u"allowCredentials"_s].toArray();
    for (const auto& c : listed)
        ids << c.toObject()[u"id"_s];
    if (creating) { // ES256, the only one we have. An empty list means the usual ones, which include it.
        const QJsonArray kinds = in[u"pubKeyCredParams"_s].toArray();
        if (!kinds.isEmpty() && std::ranges::none_of(kinds, [](const QJsonValue& k) { return k.toObject()[u"alg"_s].toInt() == -7; }))
            return {};
    }
    return {{u"origin"_s, caller.origin}, {u"rpId"_s, site}, {u"challenge"_s, in[u"challenge"_s]}, {u"credentials"_s, ids},
            {u"rpName"_s, rp[u"name"_s]}, {u"userId"_s, user[u"id"_s]}, {u"userName"_s, user[u"name"_s]},
            {u"displayName"_s, user[u"displayName"_s]},
            {u"verification"_s, creating ? in[u"authenticatorSelection"_s].toObject()[u"userVerification"_s] : in[u"userVerification"_s]}};
}

void addCaller(PasskeyRequest& request, const PasskeyCaller& caller)
{
    request.clientDataHash = caller.clientDataHash;
    request.r.app_verified = caller.appVerified;
    request.r.client_data_hash = {reinterpret_cast<const uint8_t*>(request.clientDataHash.constData()), static_cast<size_t>(request.clientDataHash.size())};
}

}

QString appOrigin(const QByteArray& sha256)
{
    return sha256.size() != 32 ? QString()
        : u"android:apk-key-hash:"_s + QString::fromLatin1(sha256.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QString passkeySite(bool creating, const QByteArray& request) { return simplify(creating, request, {})[u"rpId"_s].toString(); }

PasskeyQuestion askPasskey(VaultController* vault, bool creating, const QByteArray& json, const PasskeyCaller& caller)
{
    PasskeyQuestion q;
    if (!vault || vault->status() != VaultController::Unlocked) {
        q.problem = PasskeyQuestion::Locked;
        return q;
    }
    const QJsonObject m = simplify(creating, json, caller);
    PasskeyRequest request(m, false);
    addCaller(request, caller);
    q.site = m[u"rpId"_s].toString();
    q.user = m[u"userName"_s].toString();
    q.mustVerify = m[u"verification"_s].toString() == u"required";
    if (m.isEmpty() || !request.valid || (q.site != u"localhost" && isSharedDomain(q.site))) {
        q.problem = PasskeyQuestion::Invalid;
        return q;
    }
    QVariantList sameUser;
    for (const auto& v : vault->openVaults()) {
        List list;
        if (pm_passkey_find(v.vault, &request.r, out(list)) != PM_OK) {
            q.problem = PasskeyQuestion::Invalid;
            return q;
        }
        if (!creating) {
            q.entries += passkeyEntries(v.id, list.get());
            continue;
        }
        // For creating, the listed credentials are ones that must not exist yet.
        if (request.r.credential_id_count > 0 && pm_list_count(list.get()) > 0) {
            q.problem = PasskeyQuestion::Exists;
            return q;
        }
        List matching;
        pm_vault_find_for_url(v.vault, Text(u"https://"_s + q.site), out(matching));
        for (const auto& e : passkeyEntries(v.id, matching.get()))
            if (!q.user.isEmpty() && e.toMap()[u"username"_s] == q.user)
                sameUser << e;
    }
    if (creating && sameUser.size() == 1) // with several, we can't know which one is meant
        q.entries = sameUser;
    if (!creating && q.entries.isEmpty())
        q.problem = PasskeyQuestion::NotFound;
    return q;
}

QByteArray answerPasskey(VaultController* vault, bool creating, const QByteArray& json, const PasskeyCaller& caller,
                         const QString& entry, bool verified)
{
    // Asked again, because the vault may have been locked or changed since then.
    const PasskeyQuestion q = askPasskey(vault, creating, json, caller);
    const bool offered = std::ranges::any_of(q.entries, [&](const QVariant& e) { return e.toMap()[u"entry"_s] == entry; });
    if (q.problem != PasskeyQuestion::None || (q.mustVerify && !verified) || (!offered && !(creating && entry.isEmpty())))
        return {};
    PasskeyRequest request(simplify(creating, json, caller), verified);
    addCaller(request, caller);
    const Ref ref = fromRef(entry);
    pm_vault* const where = entry.isEmpty() ? vault->shownVault().vault : vault->openVault(ref.vaultId);
    std::unique_ptr<pm_passkey_answer, Deleter<pm_passkey_answer_free>> answer;
    const pm_status status = creating ? pm_passkey_create(where, &request.r, entry.isEmpty() ? nullptr : &ref.id, out(answer))
                                      : pm_passkey_get(where, &request.r, &ref.id, out(answer));
    if (status != PM_OK) {
        vault->reportError(status);
        return {};
    }
    if (creating)
        vault->entriesChanged();
    const auto part = [&](pm_passkey_part p) { return passkeyPart(answer.get(), p); };
    // A browser that gave a hash puts its own client data here. It still has to be there, and be JSON.
    QJsonObject response{{u"clientDataJSON"_s, caller.clientDataHash.isEmpty() ? part(PM_PASSKEY_CLIENT_DATA_JSON) : u"e30"_s},
                         {u"authenticatorData"_s, part(PM_PASSKEY_AUTHENTICATOR_DATA)}};
    QJsonObject extensions;
    if (creating) {
        response[u"attestationObject"_s] = part(PM_PASSKEY_ATTESTATION_OBJECT);
        response[u"publicKey"_s] = part(PM_PASSKEY_PUBLIC_KEY);
        response[u"publicKeyAlgorithm"_s] = -7;
        response[u"transports"_s] = QJsonArray{u"internal"_s, u"hybrid"_s};
        if (QJsonDocument::fromJson(json).object()[u"extensions"_s].toObject()[u"credProps"_s].toBool())
            extensions[u"credProps"_s] = QJsonObject{{u"rk"_s, true}}; // can be found without the username
    } else {
        response[u"signature"_s] = part(PM_PASSKEY_SIGNATURE);
        response[u"userHandle"_s] = part(PM_PASSKEY_USER_ID);
    }
    const QString id = part(PM_PASSKEY_CREDENTIAL_ID);
    return QJsonDocument(QJsonObject{{u"id"_s, id}, {u"rawId"_s, id}, {u"type"_s, u"public-key"_s}, {u"authenticatorAttachment"_s, u"platform"_s},
                                     {u"response"_s, response}, {u"clientExtensionResults"_s, extensions}}).toJson(QJsonDocument::Compact);
}

bool assetLinksAllow(const QByteArray& json, const QString& package, const QList<QByteArray>& certificates)
{
    if (package.isEmpty())
        return false;
    const QJsonArray statements = QJsonDocument::fromJson(json).array();
    for (const auto& s : statements) {
        const QJsonObject statement = s.toObject(), target = statement[u"target"_s].toObject();
        if (!statement[u"relation"_s].toArray().contains(u"delegate_permission/common.get_login_creds"_s)
            || target[u"namespace"_s].toString() != u"android_app" || target[u"package_name"_s].toString() != package)
            continue;
        const QJsonArray allowed = target[u"sha256_cert_fingerprints"_s].toArray();
        for (const auto& a : allowed)
            for (const auto& c : certificates)
                if (c.size() == 32 && a.toString().compare(QString::fromLatin1(c.toHex(':')), Qt::CaseInsensitive) == 0)
                    return true;
    }
    return false;
}

QUrl assetLinksAddress(const QString& site)
{
    // The request names the site, so this must not turn into another host, a port or a path.
    const bool plain = site.contains(u'.') && !site.startsWith(u'.') && !site.endsWith(u'.')
        && std::ranges::all_of(site, [](QChar c) { return (c >= u'a' && c <= u'z') || (c >= u'0' && c <= u'9') || c == u'-' || c == u'.'; })
        && std::ranges::any_of(site.section(u'.', -1), [](QChar c) { return c >= u'a' && c <= u'z'; }); // not an IP address
    return plain ? QUrl(u"https://"_s + site + u"/.well-known/assetlinks.json"_s) : QUrl();
}

void appMayGetLogins(QNetworkAccessManager* network, const QUrl& address, const QString& package,
                     const QList<QByteArray>& certificates, std::function<void(bool)> done)
{
    QNetworkRequest request(address);
    // A redirect could lead to a page that someone else controls. The standard doesn't allow them either.
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    request.setTransferTimeout(10000);
    QNetworkReply* const reply = network->get(request);
    QObject::connect(reply, &QNetworkReply::readyRead, reply, [reply] {
        if (reply->bytesAvailable() > maxList)
            reply->abort();
    });
    QObject::connect(reply, &QNetworkReply::finished, reply, [reply, package, certificates, done = std::move(done)] {
        reply->deleteLater();
        done(reply->error() == QNetworkReply::NoError && reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt() == 200
             && reply->bytesAvailable() <= maxList && assetLinksAllow(reply->readAll(), package, certificates));
    });
}
