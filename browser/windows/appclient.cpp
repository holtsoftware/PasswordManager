#include "appclient.h"

#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QThread>
#include <cstring>

using namespace Qt::StringLiterals;

namespace {

constexpr quint32 maxMessage = 1024 * 1024;
constexpr auto base64Url = QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals;

QString text(const QByteArray& b) { return QString::fromLatin1(b.toBase64(base64Url)); }
QByteArray bytes(const QJsonValue& v) { return QByteArray::fromBase64(v.toString().toLatin1(), base64Url); }

QJsonObject message(const PasskeyAsk& ask)
{
    QJsonArray ids;
    for (const auto& id : ask.credentials)
        ids << text(id);
    QJsonObject m{{u"action"_s, ask.creating ? u"passkeyCreate"_s : u"passkeyGet"_s},
                  {u"system"_s, true}, // the system asks, not a browser
                  {u"origin"_s, (ask.site == u"localhost" ? u"http://"_s : u"https://"_s) + ask.site},
                  {u"rpId"_s, ask.site}, {u"clientDataHash"_s, text(ask.clientDataHash)}, {u"credentials"_s, ids},
                  {u"userVerification"_s, ask.mustVerify ? u"required"_s : u"preferred"_s}};
    if (ask.creating) {
        m[u"algorithms"_s] = QJsonArray{-7};
        m[u"rpName"_s] = ask.siteName;
        m[u"userId"_s] = text(ask.userId);
        m[u"userName"_s] = ask.userName;
        m[u"displayName"_s] = ask.displayName;
    }
    return m;
}

class Connection {
public:
    Connection(const std::function<bool()>& cancelled, int timeoutMs) : cancelled_(cancelled), timeout_(timeoutMs) { clock_.start(); }
    bool over() const { return clock_.elapsed() > timeout_ || cancelled_(); }

    bool open(const QString& name, const std::function<void()>& startApp)
    {
        for (bool started = false; !over(); QThread::msleep(300)) {
            socket_.connectToServer(name);
            if (socket_.waitForConnected(1000))
                return true;
            socket_.abort();
            if (!std::exchange(started, true))
                startApp();
        }
        return false;
    }
    // Empty if there is none: cancelled, too late, or the app was closed.
    QJsonObject send(QJsonObject m)
    {
        m[u"id"_s] = ++id_;
        const QByteArray json = QJsonDocument(m).toJson(QJsonDocument::Compact);
        const auto size = static_cast<quint32>(json.size());
        socket_.write(reinterpret_cast<const char*>(&size), 4);
        socket_.write(json);
        socket_.flush();
        while (!over()) {
            quint32 length = 0;
            if (data_.size() >= 4)
                std::memcpy(&length, data_.constData(), 4);
            if (length > maxMessage)
                return {};
            if (data_.size() >= 4 && data_.size() - 4 >= static_cast<qsizetype>(length)) {
                const QJsonObject answer = QJsonDocument::fromJson(data_.mid(4, length)).object();
                data_.remove(0, 4 + static_cast<qsizetype>(length));
                if (answer[u"id"_s].toInt() == id_)
                    return answer;
                continue;
            }
            if (!socket_.waitForReadyRead(200) && socket_.state() != QLocalSocket::ConnectedState)
                return {};
            data_ += socket_.readAll();
        }
        return {};
    }

private:
    const std::function<bool()>& cancelled_;
    int timeout_;
    QElapsedTimer clock_;
    QLocalSocket socket_; // closing it also closes the app's question
    QByteArray data_;
    int id_ = 0;
};

}

PasskeyAnswer askApp(const PasskeyAsk& ask, const QString& socketName, const std::function<void()>& startApp,
                     const std::function<bool()>& cancelled, int timeoutMs)
{
    PasskeyAnswer out;
    if (ask.site.isEmpty() || ask.clientDataHash.size() != 32 || (ask.creating && (!ask.es256 || ask.userId.isEmpty())))
        return out;
    Connection app(cancelled, timeoutMs);
    if (!app.open(socketName, startApp))
        return out;
    const QJsonObject m = message(ask);
    QJsonObject answer = app.send(m);
    for (bool shown = false; answer[u"error"_s].toString() == u"locked" && !app.over(); answer = app.send(m)) {
        if (!std::exchange(shown, true))
            app.send({{u"action"_s, u"show"_s}});
        QThread::msleep(500);
    }
    const QString error = answer[u"error"_s].toString();
    if (answer.isEmpty() || !error.isEmpty()) {
        out.result = error == u"denied" ? PasskeyAnswer::Denied
            : error == u"exists" ? PasskeyAnswer::Exists
            : error == u"fallback" && !ask.creating ? PasskeyAnswer::NotFound : PasskeyAnswer::Failed;
        return out;
    }
    out.credentialId = bytes(answer[u"credentialId"_s]);
    out.authenticatorData = bytes(answer[u"authenticatorData"_s]);
    out.signature = bytes(answer[u"signature"_s]);
    out.userId = bytes(answer[u"userId"_s]);
    if (!out.credentialId.isEmpty() && !out.authenticatorData.isEmpty() && (ask.creating || !out.signature.isEmpty()))
        out.result = PasskeyAnswer::Done;
    return out;
}
