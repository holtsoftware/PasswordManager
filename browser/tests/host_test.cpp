// The native messaging host, with this test as both the browser and the app.
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QProcess>
#include <QTemporaryDir>
#include <QTest>
#include <cstring>

using namespace Qt::StringLiterals;

class HostTest : public QObject {
    Q_OBJECT
    QTemporaryDir runtime_;
    static QByteArray frame(const QByteArray& json)
    {
        const auto size = static_cast<quint32>(json.size());
        return QByteArray(reinterpret_cast<const char*>(&size), 4) + json;
    }
    void start(QProcess& p)
    {
        auto env = QProcessEnvironment::systemEnvironment();
        env.insert(u"XDG_RUNTIME_DIR"_s, runtime_.path());
        p.setProcessEnvironment(env);
        p.start(QStringLiteral(PM_BROWSER_HOST_PATH), QStringList());
        QVERIFY(p.waitForStarted());
    }

private Q_SLOTS:
    void appNotRunning()
    {
        QProcess p;
        start(p);
        p.write(frame(R"({"id":7,"action":"logins"})"));
        QByteArray got;
        QTRY_VERIFY((got += p.readAllStandardOutput()).size() > 4);
        const auto o = QJsonDocument::fromJson(got.mid(4)).object();
        QCOMPARE(o[u"id"_s].toInt(), 7);
        QCOMPARE(o[u"error"_s].toString(), u"not_running"_s);
        p.closeWriteChannel(); // the browser closes
        QVERIFY(p.waitForFinished());
        QCOMPARE(p.exitCode(), 0);
    }

    void passesMessagesWhole()
    {
        QLocalServer app;
        QVERIFY(app.listen(runtime_.filePath(u"passwordmanager-browser"_s)));
        QProcess p;
        start(p);
        const QByteArray one = frame(R"({"id":1})"), two = frame("{\"id\":2,\"x\":\"" + QByteArray(200000, 'x') + "\"}");
        p.write(one.left(2)); // in pieces, and two at once
        QTest::qWait(50);
        p.write(one.mid(2) + two);
        QTRY_VERIFY(app.hasPendingConnections());
        QLocalSocket* s = app.nextPendingConnection();
        QByteArray got;
        QTRY_COMPARE((got += s->readAll()).size(), one.size() + two.size());
        QCOMPARE(got, one + two);

        s->write(two.left(100000));
        s->flush();
        QTest::qWait(50);
        QVERIFY(p.readAllStandardOutput().isEmpty()); // never half a message
        s->write(two.mid(100000) + one);
        QByteArray back;
        QTRY_COMPARE((back += p.readAllStandardOutput()).size(), one.size() + two.size());
        QCOMPARE(back, two + one);
        s->disconnectFromServer(); // the app closes, so the host does too
        QVERIFY(p.waitForFinished());
        QCOMPARE(p.exitStatus(), QProcess::NormalExit);
    }

    void refusesHugeMessages()
    {
        QProcess p;
        start(p);
        p.write(QByteArray("\xff\xff\xff\x7f", 4) + "x");
        QVERIFY(p.waitForFinished());
        QCOMPARE(p.exitCode(), 1);
        QVERIFY(p.readAllStandardOutput().isEmpty());
    }
};

QTEST_GUILESS_MAIN(HostTest)
#include "host_test.moc"
