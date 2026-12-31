#include "browserbridge.h"
#include "pm.h"
#include "vaultcontroller.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QNetworkCookie>
#include <QNetworkCookieJar>
#include <QStandardPaths>
#include <QUrl>
#include <cstring>
#include <vector>

using namespace Qt::StringLiterals;
using namespace pmx;

namespace {

constexpr quint32 maxMessage = 1024 * 1024;

// Whether a domain is one that many owners share, such as "co.uk". Qt knows the public suffix list, but
// only offers it by refusing cookies for such domains.
bool isPublicSuffix(const QString& domain)
{
    struct Jar : QNetworkCookieJar {
        bool ok(const QString& domain) const
        {
            QNetworkCookie c("a", "b");
            c.setDomain(u'.' + domain);
            return validateCookie(c, QUrl(u"https://x."_s + domain));
        }
    };
    return !Jar().ok(domain);
}

std::optional<QByteArray> fromBase64(const QJsonValue& v)
{
    const auto r = QByteArray::fromBase64Encoding(v.toString().toLatin1(), QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    return r ? std::optional(*r) : std::nullopt;
}

pm_bytes bytes(const QByteArray& b) { return {reinterpret_cast<const uint8_t*>(b.constData()), static_cast<size_t>(b.size())}; }

// Keeps everything a pm_passkey_request points to alive.
struct Request {
    Text origin, rpId, rpName, userName, displayName;
    QByteArray challenge, userId;
    std::vector<QByteArray> ids;
    std::vector<pm_bytes> idViews;
    pm_passkey_request r{};
    bool valid = true;

    Request(const QJsonObject& m, bool verified)
        : origin(m[u"origin"_s].toString()), rpId(m[u"rpId"_s].toString()), rpName(m[u"rpName"_s].toString()),
          userName(m[u"userName"_s].toString()), displayName(m[u"displayName"_s].toString())
    {
        const auto c = fromBase64(m[u"challenge"_s]), u = fromBase64(m[u"userId"_s]);
        valid = c && u;
        challenge = c.value_or(QByteArray());
        userId = u.value_or(QByteArray());
        const QJsonArray list = m[u"credentials"_s].toArray();
        for (const auto& v : list)
            if (const auto id = fromBase64(v))
                ids.push_back(*id);
        for (const auto& id : ids)
            idViews.push_back(bytes(id));
        r.struct_size = sizeof r;
        r.origin = origin;
        r.rp_id = rpId;
        r.challenge = bytes(challenge);
        r.user_verified = verified;
        r.credential_ids = idViews.data();
        r.credential_id_count = idViews.size();
        r.rp_name = rpName;
        r.user_id = bytes(userId);
        r.user_name = userName;
        r.user_display_name = displayName;
    }
};

QVariantList toEntries(const pm_list* list)
{
    QVariantList out;
    pm_summary s;
    for (size_t i = 0; pm_list_get(list, i, &s) == PM_OK; ++i)
        out << QVariantMap{{u"entry"_s, toHex(s.id)}, {u"title"_s, toQString(s.title)}, {u"username"_s, toQString(s.username)}};
    return out;
}

}

BrowserBridge* BrowserBridge::create(QQmlEngine*, QJSEngine*)
{
    Q_ASSERT(instance_);
    QJSEngine::setObjectOwnership(instance_, QJSEngine::CppOwnership);
    return instance_;
}

BrowserBridge::BrowserBridge(VaultController* vault, QObject* parent) : QObject(parent), vault_(vault)
{
    server_.setSocketOptions(QLocalServer::UserAccessOption);
    connect(&server_, &QLocalServer::newConnection, this, &BrowserBridge::onConnection);
    connect(vault_, &VaultController::statusChanged, this, [this] {
        if (vault_->status() != VaultController::Unlocked) {
            allowed_.clear();
            deny();
        }
    });
}

BrowserBridge::~BrowserBridge()
{
    // The server closes its sockets as it goes, and by then the rest of this object is gone.
    for (auto* socket : server_.findChildren<QLocalSocket*>())
        disconnect(socket, nullptr, this, nullptr);
}

QString BrowserBridge::defaultSocketPath()
{
    return QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation) + u"/passwordmanager-browser"_s;
}

bool BrowserBridge::listen(const QString& path)
{
    QLocalSocket probe; // don't take over from another running copy of the app
    probe.connectToServer(path);
    if (probe.waitForConnected(500))
        return false;
    QLocalServer::removeServer(path);
    return server_.listen(path);
}

void BrowserBridge::onConnection()
{
    while (auto* socket = server_.nextPendingConnection()) {
        connect(socket, &QLocalSocket::disconnected, this, [this, socket] {
            allowed_.remove(socket);
            if (asking_ == socket)
                closeQuestion();
            socket->deleteLater();
        });
        connect(socket, &QLocalSocket::readyRead, this, [this, socket, data = QByteArray()]() mutable {
            data += socket->readAll();
            quint32 size = 0;
            while (data.size() >= 4) {
                std::memcpy(&size, data.constData(), 4);
                if (size > maxMessage)
                    return socket->abort();
                if (data.size() - 4 < static_cast<qsizetype>(size))
                    return;
                const QJsonObject message = QJsonDocument::fromJson(data.mid(4, size)).object();
                data.remove(0, 4 + static_cast<qsizetype>(size));
                handle(socket, message);
            }
        });
    }
}

void BrowserBridge::reply(QLocalSocket* socket, const QJsonObject& to, QJsonObject answer)
{
    if (!socket)
        return;
    answer[u"id"_s] = to[u"id"_s];
    const QByteArray json = QJsonDocument(answer).toJson(QJsonDocument::Compact);
    const auto size = static_cast<quint32>(json.size());
    socket->write(reinterpret_cast<const char*>(&size), 4);
    socket->write(json);
    socket->flush();
}

void BrowserBridge::fail(QLocalSocket* socket, const QJsonObject& to, const QString& error) { reply(socket, to, {{u"error"_s, error}}); }

void BrowserBridge::handle(QLocalSocket* socket, const QJsonObject& m)
{
    const QString action = m[u"action"_s].toString();
    if (action == u"show") {
        Q_EMIT showWindow();
        return reply(socket, m, {});
    }
    if (vault_->status() != VaultController::Unlocked)
        return fail(socket, m, u"locked"_s);
    if (!allowed_.contains(socket))
        return ask(socket, m, {{u"kind"_s, u"connect"_s}});

    pm_vault* vault = vault_->vault();
    if (action == u"logins" || action == u"fill") {
        List list;
        const pm_status status = pm_vault_find_for_url(vault, Text(m[u"origin"_s].toString()), out(list));
        if (status != PM_OK)
            return fail(socket, m, u"failed"_s);
        const QVariantList entries = toEntries(list.get());
        if (action == u"logins")
            return reply(socket, m, {{u"logins"_s, QJsonArray::fromVariantList(entries)}});
        // Only an entry that belongs to this site, whatever the extension asks for.
        const QString wanted = m[u"entry"_s].toString();
        for (const auto& e : entries) {
            if (e.toMap().value(u"entry"_s) != wanted)
                continue;
            const std::unique_ptr<EntryEditor> entry(vault_->openEntry(wanted));
            if (!entry)
                break;
            QJsonObject answer{{u"username"_s, entry->usernames().value(0)}};
            const QVariantList fields = entry->fields();
            for (const auto& f : fields) {
                const QString id = f.toMap().value(u"fieldId"_s).toString(), kind = f.toMap().value(u"kind"_s).toString();
                if (kind == u"password" && !answer.contains(u"password"_s))
                    answer[u"password"_s] = entry->value(id);
                else if (kind == u"otp" && !answer.contains(u"otp"_s))
                    answer[u"otp"_s] = entry->otpCode(id).value(u"code"_s).toString();
            }
            return reply(socket, m, answer);
        }
        return fail(socket, m, u"failed"_s);
    }

    const bool creating = action == u"passkeyCreate";
    if (!creating && action != u"passkeyGet")
        return fail(socket, m, u"unknown"_s);
    // "fallback" lets the browser try its own passkeys instead.
    const Request request(m, false);
    const QString rpId = m[u"rpId"_s].toString();
    if (!request.valid || (rpId != u"localhost" && isPublicSuffix(rpId)))
        return fail(socket, m, u"fallback"_s);
    if (creating && !m[u"algorithms"_s].toArray().contains(-7) && !m[u"algorithms"_s].toArray().isEmpty())
        return fail(socket, m, u"fallback"_s);
    List list;
    if (pm_passkey_find(vault, &request.r, out(list)) != PM_OK)
        return fail(socket, m, u"fallback"_s);
    QVariantList entries;
    if (creating) {
        // For creating, the listed credentials are ones that must not exist yet.
        if (request.r.credential_id_count > 0 && pm_list_count(list.get()) > 0)
            return fail(socket, m, u"exists"_s);
        List matching;
        pm_vault_find_for_url(vault, request.origin, out(matching));
        entries = toEntries(matching.get());
    } else {
        entries = toEntries(list.get());
        if (entries.isEmpty())
            return fail(socket, m, u"fallback"_s);
    }
    const QString wish = m[u"userVerification"_s].toString();
    const QString verify = wish == u"discouraged" ? QString()
        : vault_->systemUnlockEnabled() ? u"system"_s
        : wish == u"required" ? u"password"_s : QString();
    ask(socket, m, {{u"kind"_s, creating ? u"create"_s : u"get"_s}, {u"site"_s, rpId}, {u"user"_s, m[u"userName"_s].toString()},
                    {u"entries"_s, entries}, {u"verify"_s, verify}});
}

void BrowserBridge::ask(QLocalSocket* socket, const QJsonObject& message, QVariantMap question)
{
    if (!question_.isEmpty())
        return fail(socket, message, u"denied"_s); // one at a time
    asking_ = socket;
    request_ = message;
    question_ = std::move(question);
    Q_EMIT questionChanged();
    Q_EMIT showWindow();
}

void BrowserBridge::closeQuestion()
{
    question_.clear();
    asking_.clear();
    request_ = {};
    Q_EMIT questionChanged();
}

void BrowserBridge::deny()
{
    if (question_.isEmpty())
        return;
    fail(asking_, request_, u"denied"_s);
    closeQuestion();
}

void BrowserBridge::allow(const QString& entry, const QString& password)
{
    if (question_.isEmpty())
        return;
    const QVariantMap question = question_;
    const QJsonObject request = request_;
    const QPointer<QLocalSocket> socket = asking_;
    closeQuestion();
    if (!socket)
        return;
    if (question[u"kind"_s].toString() == u"connect") {
        allowed_.insert(socket);
        return handle(socket, request);
    }
    const auto finish = [=, this](bool verified) {
        if (!socket)
            return;
        if (!verified || vault_->status() != VaultController::Unlocked)
            return fail(socket, request, u"denied"_s);
        answerPasskey(socket, request, entry, true);
    };
    const QString verify = question[u"verify"_s].toString();
    if (verify == u"system")
        vault_->verifyWithSystem(this, finish);
    else if (verify == u"password")
        vault_->verifyPassword(password, this, finish);
    else
        answerPasskey(socket, request, entry, false);
}

void BrowserBridge::answerPasskey(QLocalSocket* socket, const QJsonObject& m, const QString& entry, bool verified)
{
    const bool creating = m[u"action"_s].toString() == u"passkeyCreate";
    const Request request(m, verified);
    const pm_id id = fromHex(entry);
    std::unique_ptr<pm_passkey_answer, Deleter<pm_passkey_answer_free>> answer;
    const pm_status status = creating
        ? pm_passkey_create(vault_->vault(), &request.r, entry.isEmpty() ? nullptr : &id, out(answer))
        : pm_passkey_get(vault_->vault(), &request.r, &id, out(answer));
    if (status != PM_OK) {
        vault_->reportError(status);
        return fail(socket, m, u"denied"_s);
    }
    if (creating)
        vault_->entriesChanged();
    const auto part = [&](pm_passkey_part p) {
        const pm_bytes b = pm_passkey_answer_part(answer.get(), p);
        return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(b.data), static_cast<qsizetype>(b.len))
                                       .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
    };
    reply(socket, m, {{u"credentialId"_s, part(PM_PASSKEY_CREDENTIAL_ID)}, {u"clientDataJSON"_s, part(PM_PASSKEY_CLIENT_DATA_JSON)},
                      {u"authenticatorData"_s, part(PM_PASSKEY_AUTHENTICATOR_DATA)}, {u"attestationObject"_s, part(PM_PASSKEY_ATTESTATION_OBJECT)},
                      {u"publicKey"_s, part(PM_PASSKEY_PUBLIC_KEY)}, {u"signature"_s, part(PM_PASSKEY_SIGNATURE)}, {u"userId"_s, part(PM_PASSKEY_USER_ID)}});
}
