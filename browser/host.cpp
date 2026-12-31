// Native messaging host. Browsers and the app use the same framing (a 4-byte length, then JSON), so
// messages are passed on whole. Browsers only start this for our own extension.
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QSocketNotifier>
#include <QStandardPaths>
#include <cstdio>
#include <cstring>
#include <unistd.h>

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

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    QLocalSocket socket;
    const QString name = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation) + u"/passwordmanager-browser"_s;
    QByteArray fromBrowser, fromApp;

    QObject::connect(&socket, &QLocalSocket::readyRead, &app, [&] {
        fromApp += socket.readAll();
        for (QByteArray m; take(fromApp, m);)
            toBrowser(m);
    });
    // The app was closed: end too, so that the extension starts over next time.
    QObject::connect(&socket, &QLocalSocket::disconnected, &app, &QCoreApplication::quit);

    QSocketNotifier input(STDIN_FILENO, QSocketNotifier::Read);
    QObject::connect(&input, &QSocketNotifier::activated, &app, [&] {
        char buffer[65536];
        const ssize_t n = ::read(STDIN_FILENO, buffer, sizeof buffer);
        if (n <= 0)
            return QCoreApplication::quit(); // the browser was closed
        fromBrowser.append(buffer, n);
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
    });
    return QCoreApplication::exec();
}
