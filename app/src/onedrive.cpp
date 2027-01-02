#include "onedrive.h"

#include <QDateTime>
#include <QDesktopServices>
#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QOAuth2AuthorizationCodeFlow>
#include <QOAuthHttpServerReplyHandler>
#include <QThread>
#include <QTimer>
#include <QUrlQuery>

using namespace Qt::StringLiterals;

namespace {

constexpr qint64 maxFile = 64 * 1024 * 1024;

QString str(pm_str s) { return QString::fromUtf8(s.data, static_cast<qsizetype>(s.len)); }

// The C callbacks get a pointer to this, which keeps the backend alive as long as the storage.
std::shared_ptr<OneDrive>& self(void* p) { return *static_cast<std::shared_ptr<OneDrive>*>(p); }

}

OneDrive::OneDrive(Settings settings, std::function<void(QString)> tokenChanged)
    : settings_(std::move(settings)), tokenChanged_(std::move(tokenChanged))
{
}

void OneDrive::setRefreshToken(const QString& token)
{
    const QMutexLocker lock(&mutex_);
    refreshToken_ = token;
    accessToken_.clear();
    signInNeeded_ = token.isEmpty();
}

pm_status OneDrive::createStorage(pm_storage** out)
{
    auto* p = new std::shared_ptr<OneDrive>(shared_from_this());
    pm_storage_callbacks c{};
    c.struct_size = sizeof c;
    c.user_data = p;
    c.list = [](void* u, pm_sink* s) { return self(u)->list(s); };
    c.read = [](void* u, pm_str path, pm_sink* s) { return self(u)->read(str(path), s); };
    c.write = [](void* u, pm_str path, pm_bytes d) {
        return self(u)->write(str(path), QByteArray(reinterpret_cast<const char*>(d.data), static_cast<qsizetype>(d.len)));
    };
    c.remove = [](void* u, pm_str path) { return self(u)->remove(str(path)); };
    c.destroy = [](void* u) { delete static_cast<std::shared_ptr<OneDrive>*>(u); };
    const pm_status status = pm_storage_create_custom(&c, out);
    if (status != PM_OK)
        delete p;
    return status;
}

// ---------- HTTP ----------

OneDrive::Reply OneDrive::send(const QByteArray& method, const QUrl& url, const QByteArray& body, const QByteArray& contentType,
                               const QString& token) const
{
    // Made here, as it has to live on the thread that uses it.
    QNetworkAccessManager network;
    QNetworkRequest request(url);
    // Redirects are followed by hand, so that the token never goes to another server.
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setTransferTimeout(settings_.timeoutMs);
    if (!contentType.isEmpty())
        request.setHeader(QNetworkRequest::ContentTypeHeader, contentType);
    if (!token.isEmpty())
        request.setRawHeader("Authorization", "Bearer " + token.toUtf8());
    const std::unique_ptr<QNetworkReply> reply(network.sendCustomRequest(request, method, body));
    QEventLoop loop;
    QObject::connect(reply.get(), &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(reply.get(), &QNetworkReply::downloadProgress, reply.get(), [&](qint64 received) {
        if (received > maxFile)
            reply->abort();
    });
    if (!reply->isFinished())
        loop.exec();

    Reply out;
    out.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    // A connection lost halfway has a status of 200 but isn't a complete answer.
    if (out.status >= 200 && out.status < 300 && reply->error() != QNetworkReply::NoError)
        out.status = 0;
    out.body = reply->readAll();
    if (const QUrl to = reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl(); !to.isEmpty())
        out.redirect = url.resolved(to);
    out.retryAfterMs = reply->rawHeader("Retry-After").toInt() * 1000;
    return out;
}

pm_status OneDrive::accessToken(QString& out, const QString& rejected)
{
    const QMutexLocker lock(&mutex_);
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    if (!accessToken_.isEmpty() && accessToken_ != rejected && now < expires_) {
        out = accessToken_;
        return PM_OK;
    }
    if (refreshToken_.isEmpty()) {
        signInNeeded_ = true;
        return PM_ERR_OFFLINE;
    }
    QUrlQuery form;
    const auto add = [&](const QString& key, const QString& value) {
        form.addQueryItem(key, QString::fromLatin1(QUrl::toPercentEncoding(value)));
    };
    add(u"client_id"_s, settings_.clientId);
    add(u"grant_type"_s, u"refresh_token"_s);
    add(u"refresh_token"_s, refreshToken_);
    add(u"scope"_s, QString::fromLatin1(scope));
    const Reply reply = send("POST", QUrl(settings_.login.toString() + u"/token"_s), form.toString(QUrl::FullyEncoded).toLatin1(),
                             "application/x-www-form-urlencoded", {});
    const QJsonObject json = QJsonDocument::fromJson(reply.body).object();
    const QString token = json[u"access_token"_s].toString();
    if (reply.status == 400 || reply.status == 401) {
        const QString error = json[u"error"_s].toString();
        signInNeeded_ = error == u"invalid_grant" || error == u"interaction_required";
        return signInNeeded_ ? PM_ERR_OFFLINE : PM_ERR_STORAGE;
    }
    if (reply.status != 200 || token.isEmpty())
        return toStatus(reply.status == 200 ? 0 : reply.status);
    accessToken_ = token;
    expires_ = now + json[u"expires_in"_s].toInt(3600) - 60;
    if (const QString next = json[u"refresh_token"_s].toString(); !next.isEmpty() && next != refreshToken_) {
        refreshToken_ = next;
        tokenChanged_(next);
    }
    out = accessToken_;
    return PM_OK;
}

// Sends a request, getting a new token or waiting and trying again when the server asks for it.
OneDrive::Reply OneDrive::call(const QByteArray& method, const QUrl& url, const QByteArray& body)
{
    QString token;
    if (accessToken(token) != PM_OK)
        return {};
    bool renewed = false;
    for (int attempt = 0;; ++attempt) {
        const Reply reply = send(method, url, body, QByteArray(body.isNull() ? "" : "application/octet-stream"), token);
        if (reply.status == 401 && !renewed) {
            renewed = true;
            if (accessToken(token, token) != PM_OK)
                return {};
            continue;
        }
        const bool busy = reply.status == 429 || reply.status == 502 || reply.status == 503 || reply.status == 504;
        if (!busy || attempt == 3)
            return reply;
        const int wait = reply.retryAfterMs > 0 ? reply.retryAfterMs : 1000 << attempt;
        if (wait > settings_.maxRetryWaitMs)
            return reply;
        QThread::msleep(static_cast<unsigned long>(wait));
    }
}

pm_status OneDrive::toStatus(int http)
{
    if (http >= 200 && http < 300)
        return PM_OK;
    if (http == 404)
        return PM_ERR_NOT_FOUND;
    if (http == 0 || http == 401 || http == 429 || http >= 500)
        return PM_ERR_OFFLINE;
    return PM_ERR_STORAGE; // such as 507, when the OneDrive is full
}

// Paths only have letters, digits, '.', '-' and '/', so they need no escaping.
QUrl OneDrive::fileUrl(const QString& path, const QString& action) const
{
    return QUrl(settings_.graph.toString() + u"/me/drive/special/approot:/"_s + settings_.folder
                + (path.isEmpty() ? QString() : u'/' + path) + (action.isEmpty() ? QString() : u":/"_s + action));
}

// ---------- Storage ----------

pm_status OneDrive::listFolder(const QString& folder, const QString& prefix, pm_sink* out)
{
    QUrl url = fileUrl(folder, u"children?$select=name,file,eTag&$top=1000"_s);
    while (!url.isEmpty()) {
        const Reply reply = call("GET", url);
        if (reply.status == 404)
            return PM_OK; // nothing uploaded yet
        if (const pm_status s = toStatus(reply.status); s != PM_OK)
            return s;
        QJsonParseError error;
        const QJsonObject json = QJsonDocument::fromJson(reply.body, &error).object();
        if (error.error != QJsonParseError::NoError || !json[u"value"_s].isArray())
            return PM_ERR_STORAGE; // never mistake a broken answer for an empty folder
        const QJsonArray files = json[u"value"_s].toArray();
        for (const auto& item : files) {
            const QJsonObject file = item.toObject();
            if (!file.contains(u"file"_s))
                continue;
            const QByteArray name = (prefix + file[u"name"_s].toString()).toUtf8(), tag = file[u"eTag"_s].toString().toUtf8();
            const pm_status s = pm_sink_add_file(out, {name.constData(), static_cast<size_t>(name.size())},
                                                 {tag.constData(), static_cast<size_t>(tag.size())});
            if (s != PM_OK)
                return s;
        }
        const QUrl next(json[u"@odata.nextLink"_s].toString());
        if (!next.isEmpty() && (next.scheme() != settings_.graph.scheme() || next.authority() != settings_.graph.authority()))
            return PM_ERR_STORAGE; // the token must not go to another server
        url = next;
    }
    return PM_OK;
}

pm_status OneDrive::list(pm_sink* out)
{
    const pm_status s = listFolder({}, {}, out);
    return s == PM_OK ? listFolder(u"entries"_s, u"entries/"_s, out) : s;
}

pm_status OneDrive::read(const QString& path, pm_sink* out)
{
    Reply reply = call("GET", fileUrl(path, u"content"_s));
    // The contents come from another server, at a temporary address that needs no token.
    for (int i = 0; i < 5 && reply.status >= 300 && reply.status < 400; ++i) {
        if (reply.redirect.scheme() != settings_.graph.scheme())
            return PM_ERR_STORAGE; // never from HTTPS to HTTP
        reply = send("GET", reply.redirect, {}, {}, {});
    }
    if (const pm_status s = toStatus(reply.status); s != PM_OK)
        return s;
    return pm_sink_write(out, {reinterpret_cast<const uint8_t*>(reply.body.constData()), static_cast<size_t>(reply.body.size())});
}

// Creates missing folders, and replaces an existing file in one step.
pm_status OneDrive::write(const QString& path, const QByteArray& data)
{
    return toStatus(call("PUT", fileUrl(path, u"content"_s), data).status);
}

pm_status OneDrive::remove(const QString& path)
{
    const pm_status s = toStatus(call("DELETE", fileUrl(path)).status);
    return s == PM_ERR_NOT_FOUND ? PM_OK : s;
}

// ---------- Signing in ----------

void signInToOneDrive(QObject* context, const OneDrive::Settings& settings, std::function<void(QString, QString)> done)
{
    auto* flow = new QOAuth2AuthorizationCodeFlow(new QNetworkAccessManager(context), context);
    flow->networkAccessManager()->setParent(flow);
    auto* handler = new QOAuthHttpServerReplyHandler(QHostAddress::LocalHost, 0, flow);
    handler->setCallbackHost(u"localhost"_s); // the address registered with Microsoft, which allows any port
    handler->setCallbackText(QObject::tr("You're signed in. You can close this page and go back to Password Manager."));
    flow->setReplyHandler(handler);
    flow->setAuthorizationUrl(QUrl(settings.login.toString() + u"/authorize"_s));
    flow->setTokenUrl(QUrl(settings.login.toString() + u"/token"_s));
    flow->setClientIdentifier(settings.clientId);
    flow->setRequestedScopeTokens({"Files.ReadWrite.AppFolder", "offline_access"});
    flow->setPkceMethod(QOAuth2AuthorizationCodeFlow::PkceMethod::S256);

    // Whichever comes first: signed in, refused, or given up.
    const auto finish = [flow, handler, done](const QString& token, const QString& error) {
        if (flow->property("finished").toBool())
            return;
        flow->setProperty("finished", true);
        handler->close();
        flow->deleteLater();
        done(token, error);
    };
    QObject::connect(flow, &QAbstractOAuth::authorizeWithBrowser, flow, [](const QUrl& url) { QDesktopServices::openUrl(url); });
    QObject::connect(flow, &QAbstractOAuth::granted, flow, [flow, finish] {
        finish(flow->refreshToken(), flow->refreshToken().isEmpty() ? QObject::tr("Microsoft didn't allow staying signed in.") : QString());
    });
    QObject::connect(flow, &QAbstractOAuth::requestFailed, flow, [finish](QAbstractOAuth::Error) {
        finish({}, QObject::tr("Signing in to OneDrive didn't work. Please try again."));
    });
    QTimer::singleShot(5 * 60 * 1000, flow, [finish] { finish({}, QObject::tr("Signing in to OneDrive took too long.")); });
    if (!handler->isListening())
        return finish({}, QObject::tr("Signing in isn't possible, as no local port is available."));
    flow->grant();
}
