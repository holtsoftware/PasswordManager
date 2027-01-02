// Runs the OneDrive backend against a small server that answers like Microsoft Graph.
#include "onedrive.h"
#include "pm.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTest>
#include <QUrlQuery>
#include <QtConcurrentRun>

using namespace Qt::StringLiterals;
using namespace pmx;

class FakeGraph : public QTcpServer {
public:
    QMap<QString, QByteArray> files;
    QMap<QString, int> versions;
    QString validToken = u"token-1"_s, refreshToken = u"refresh-1"_s;
    int tokensGiven = 0, busyAnswers = 0, pageSize = 2, requests = 0;
    bool withdrawn = false, brokenList = false, foreignNextLink = false, tokenLeaked = false;

    FakeGraph()
    {
        listen(QHostAddress::LocalHost);
        connect(this, &QTcpServer::newConnection, this, [this] {
            auto* s = nextPendingConnection();
            connect(s, &QTcpSocket::disconnected, s, &QObject::deleteLater);
            connect(s, &QTcpSocket::readyRead, this, [this, s, data = QByteArray()]() mutable {
                data += s->readAll();
                const auto end = data.indexOf("\r\n\r\n");
                if (end < 0) return;
                const QByteArray head = data.left(end);
                qsizetype length = 0;
                QByteArray auth;
                for (const QByteArray& line : head.split('\n')) {
                    if (line.toLower().startsWith("content-length:")) length = line.mid(15).trimmed().toLongLong();
                    if (line.toLower().startsWith("authorization:")) auth = line.mid(14).trimmed();
                }
                if (data.size() < end + 4 + length) return;
                const auto first = head.split('\r').first().split(' ');
                s->write(answer(first[0], QUrl(QString::fromUtf8(first[1])), auth, data.mid(end + 4, length)));
                s->disconnectFromHost();
            });
        });
    }
    QString base() const { return u"http://127.0.0.1:%1"_s.arg(serverPort()); }

private:
    static QByteArray http(int status, const QByteArray& body = {}, const QByteArray& headers = {})
    {
        return "HTTP/1.1 " + QByteArray::number(status) + " x\r\nConnection: close\r\nContent-Length: " + QByteArray::number(body.size())
            + "\r\n" + headers + "\r\n" + body;
    }
    static QByteArray json(const QJsonObject& o) { return QJsonDocument(o).toJson(); }

    QByteArray answer(const QByteArray& method, const QUrl& url, const QByteArray& auth, const QByteArray& body)
    {
        ++requests;
        QString path = url.path();
        if (path == u"/login/token") {
            const QUrlQuery form(QString::fromUtf8(body));
            if (withdrawn || form.queryItemValue(u"refresh_token"_s) != refreshToken || form.queryItemValue(u"client_id"_s) != u"client")
                return http(400, json({{u"error"_s, u"invalid_grant"_s}}));
            validToken = u"token-%1"_s.arg(++tokensGiven + 1);
            refreshToken = u"refresh-%1"_s.arg(tokensGiven + 1);
            return http(200, json({{u"access_token"_s, validToken}, {u"refresh_token"_s, refreshToken}, {u"expires_in"_s, 3600}}));
        }
        if (path.startsWith(u"/download/")) {
            tokenLeaked = tokenLeaked || !auth.isEmpty();
            return http(200, files.value(path.mid(10)));
        }
        if (busyAnswers > 0) { --busyAnswers; return http(429, {}, "Retry-After: 1\r\n"); }
        if (auth != "Bearer " + validToken.toUtf8()) return http(401);
        const QString root = u"/graph/me/drive/special/approot:/Vault"_s;
        if (!path.startsWith(root)) return http(400);
        path = path.mid(root.size());
        if (path.endsWith(u":/children")) {
            if (brokenList) return http(200, "<html>captive portal</html>");
            QString folder = path.chopped(10).mid(1);
            if (!folder.isEmpty()) folder += u'/';
            QStringList names;
            bool subfolder = false;
            for (const auto& f : files.keys()) {
                if (!f.startsWith(folder)) continue;
                if (f.mid(folder.size()).contains(u'/')) subfolder = true;
                else names << f;
            }
            if (names.isEmpty() && !subfolder) return http(404);
            const int skip = QUrlQuery(url).queryItemValue(u"skip"_s).toInt();
            QJsonArray value;
            if (subfolder && skip == 0) value << QJsonObject{{u"name"_s, u"entries"_s}, {u"folder"_s, QJsonObject()}};
            for (const auto& n : names.mid(skip, pageSize))
                value << QJsonObject{{u"name"_s, n.mid(folder.size())}, {u"file"_s, QJsonObject()}, {u"eTag"_s, u"\"%1\""_s.arg(versions[n])}};
            QJsonObject o{{u"value"_s, value}};
            if (skip + pageSize < names.size())
                o[u"@odata.nextLink"_s] = (foreignNextLink ? u"http://127.0.0.1:1"_s : base()) + url.path() + u"?skip=%1"_s.arg(skip + pageSize);
            return http(200, json(o));
        }
        if (path.endsWith(u":/content")) {
            const QString name = path.chopped(9).mid(1);
            if (method == "PUT") { files[name] = body; ++versions[name]; return http(201, "{}"); }
            if (!files.contains(name)) return http(404);
            return http(302, {}, "Location: " + base().toUtf8() + "/download/" + name.toUtf8() + "\r\n");
        }
        if (method == "DELETE") return http(files.remove(path.mid(1)) ? 204 : 404);
        return http(400);
    }
};

class OneDriveTest : public QObject {
    Q_OBJECT
    // The backend blocks, so it runs on another thread while this one plays the server.
    template <class F>
    static auto background(F f)
    {
        auto future = QtConcurrent::run(f);
        while (!future.isFinished()) QTest::qWait(5);
        return future.result();
    }
    struct Device {
        std::shared_ptr<OneDrive> drive;
        QString saved;
        QTemporaryDir dir;
        Storage storage;
        Vault vault;
    };
    static std::unique_ptr<Device> device(FakeGraph& g)
    {
        auto d = std::make_unique<Device>();
        OneDrive::Settings s;
        s.clientId = u"client"_s;
        s.graph = QUrl(g.base() + u"/graph"_s);
        s.login = QUrl(g.base() + u"/login"_s);
        s.timeoutMs = 5000;
        d->drive = std::make_shared<OneDrive>(s, [p = d.get()](const QString& t) { p->saved = t; });
        d->drive->setRefreshToken(g.refreshToken);
        d->drive->createStorage(out(d->storage));
        return d;
    }
    static pm_status sync(Device& d, size_t* changes = nullptr)
    {
        return background([&] {
            Changes c;
            const pm_status s = pm_vault_sync(d.vault.get(), out(c));
            if (changes) *changes = pm_changes_count(c.get());
            return s;
        });
    }
    static void add(Device& d, const QString& title)
    {
        pmx::Entry e;
        QCOMPARE(pm_entry_new(d.vault.get(), Text(u"login"_s), out(e)), PM_OK);
        QCOMPARE(pm_entry_set_title(e.get(), Text(title)), PM_OK);
        QCOMPARE(pm_entry_save(e.get()), PM_OK);
    }
    static pm_status create(Device& d, Secret& key)
    {
        return background([&] {
            const Text dir(d.dir.path() + u"/data"_s);
            const pm_config c{sizeof c, dir, {nullptr, 0}};
            return pm_vault_create(&c, d.storage.get(), Text(u"V"_s), secret(u"password"_s).get(), out(key), out(d.vault));
        });
    }

private Q_SLOTS:
    void twoDevicesSync()
    {
        FakeGraph g;
        auto a = device(g);
        Secret key;
        QCOMPARE(create(*a, key), PM_OK);
        for (int i = 0; i < 5; ++i) add(*a, QString::number(i)); // more than one page of files
        QCOMPARE(sync(*a), PM_OK);
        QCOMPARE(g.files.size(), 6);
        QCOMPARE(a->saved, g.refreshToken); // the new token was handed over for saving

        auto b = device(g);
        size_t changes = 0;
        QCOMPARE(background([&] {
            const Text dir(b->dir.path() + u"/data"_s);
            const pm_config c{sizeof c, dir, {nullptr, 0}};
            const pm_status s = pm_vault_open(&c, b->storage.get(), out(b->vault));
            return s;
        }), PM_OK);
        QCOMPARE(background([&] { return pm_vault_unlock(b->vault.get(), secret(u"password"_s).get(), key.get()); }), PM_OK);
        QCOMPARE(sync(*b, &changes), PM_OK);
        QCOMPARE(changes, size_t(5));
        QVERIFY(!g.tokenLeaked);

        Secret second;
        auto c = device(g);
        QCOMPARE(create(*c, second), PM_ERR_CONFLICT); // never over an existing vault
    }

    void expiredTokenAndBusyServer()
    {
        FakeGraph g;
        auto a = device(g);
        Secret key;
        QCOMPARE(create(*a, key), PM_OK);
        g.validToken = u"changed"_s; // the server stops accepting our token early
        g.busyAnswers = 1;
        QCOMPARE(sync(*a), PM_OK);
        QCOMPARE(g.tokensGiven, 2);
    }

    void withdrawnSignIn()
    {
        FakeGraph g;
        auto a = device(g);
        Secret key;
        QCOMPARE(create(*a, key), PM_OK);
        g.withdrawn = true;
        g.validToken = u"changed"_s;
        QCOMPARE(sync(*a), PM_ERR_OFFLINE);
        QVERIFY(a->drive->signInNeeded());
        g.withdrawn = false;
        a->drive->setRefreshToken(g.refreshToken);
        QVERIFY(!a->drive->signInNeeded());
        QCOMPARE(sync(*a), PM_OK);
    }

    void badAnswers()
    {
        FakeGraph g;
        auto a = device(g);
        Secret key;
        QCOMPARE(create(*a, key), PM_OK);
        for (int i = 0; i < 3; ++i) add(*a, QString::number(i));
        QCOMPARE(sync(*a), PM_OK);
        g.brokenList = true; // must not look like every file was removed
        QCOMPARE(sync(*a), PM_ERR_STORAGE);
        g.brokenList = false;
        g.foreignNextLink = true;
        QCOMPARE(sync(*a), PM_ERR_STORAGE);
        g.foreignNextLink = false;
        QCOMPARE(sync(*a), PM_OK);
        g.close();
        QCOMPARE(sync(*a), PM_ERR_OFFLINE);
        QVERIFY(!a->drive->signInNeeded());
    }
};

QTEST_GUILESS_MAIN(OneDriveTest)
#include "onedrive_test.moc"
