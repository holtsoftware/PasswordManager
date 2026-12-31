// Native messaging host. Browsers and the app use the same framing (a 4-byte length, then JSON), so
// messages are passed on whole. Browsers only start this for our own extension.
#include "socketname.h"

#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <cstdio>
#include <cstring>
#include <thread>
#ifdef Q_OS_WIN
#include <fcntl.h>
#include <io.h>
#else
#include <unistd.h>
#endif

using namespace Qt::StringLiterals;

constexpr quint32 maxMessage = 1024 * 1024;

static QByteArray frame(const QByteArray& json)
{
    const auto size = static_cast<quint32>(json.size());
    return QByteArray(reinterpret_cast<const char*>(&size), 4) + json;
}

// Takes one whole message off the front of `data`. Returns false if there is none yet.
static bool take(QByteArray& data, QByteArray& message)
{
    quint32 size = 0;
    if (data.size() < 4)
        return false;
    std::memcpy(&size, data.constData(), 4);
    if (size > maxMessage)
        std::exit(1);
    if (data.size() - 4 < static_cast<qsizetype>(size))
        return false;
    message = data.mid(4, size);
    data.remove(0, 4 + static_cast<qsizetype>(size));
    return true;
}

static void toBrowser(const QByteArray& json)
{
    const QByteArray f = frame(json);
    std::fwrite(f.constData(), 1, static_cast<size_t>(f.size()), stdout);
    std::fflush(stdout);
}

// Waits for more from the browser. 0 when it has closed.
static qsizetype readInput(char* buffer, unsigned size)
{
#ifdef Q_OS_WIN
    return _read(0, buffer, size);
#else
    return ::read(STDIN_FILENO, buffer, size);
#endif
}

int main(int argc, char* argv[])
{
#ifdef Q_OS_WIN
    _setmode(0, _O_BINARY); // or line endings would be changed
    _setmode(1, _O_BINARY);
#endif
    QCoreApplication app(argc, argv);
    QLocalSocket socket;
    const QString name = browserSocketName();
    QByteArray fromBrowser, fromApp;

    QObject::connect(&socket, &QLocalSocket::readyRead, &app, [&] {
        fromApp += socket.readAll();
        for (QByteArray m; take(fromApp, m);)
            toBrowser(m);
    });
    // The app was closed: end too, so that the extension starts over next time.
    QObject::connect(&socket, &QLocalSocket::disconnected, &app, &QCoreApplication::quit);

    const auto received = [&](const QByteArray& data) {
        fromBrowser += data;
        for (QByteArray m; take(fromBrowser, m);) {
            if (socket.state() != QLocalSocket::ConnectedState) {
                socket.connectToServer(name);
                if (!socket.waitForConnected(2000)) {
                    const QJsonValue id = QJsonDocument::fromJson(m).object()[u"id"_s];
                    toBrowser(QJsonDocument(QJsonObject{{u"id"_s, id}, {u"error"_s, u"not_running"_s}}).toJson(QJsonDocument::Compact));
                    continue;
                }
            }
            socket.write(frame(m));
        }
    };
    // On its own thread, as Windows can't wait for this and the socket together.
    std::thread([&] {
        char buffer[65536];
        for (qsizetype n; (n = readInput(buffer, sizeof buffer)) > 0;)
            QMetaObject::invokeMethod(&app, [&received, data = QByteArray(buffer, n)] { received(data); }, Qt::QueuedConnection);
        QMetaObject::invokeMethod(&app, &QCoreApplication::quit, Qt::QueuedConnection); // the browser was closed
    }).detach();
    const int result = QCoreApplication::exec();
    std::fflush(stdout);
    std::_Exit(result); // the thread may still be waiting, and uses what is in here
}
