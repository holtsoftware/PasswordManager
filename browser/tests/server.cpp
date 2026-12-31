// For the browser test: the app's side of the browser connection, with a new temporary vault. Allows
// everything. Set XDG_DATA_HOME, XDG_CONFIG_HOME, XDG_CACHE_HOME and XDG_RUNTIME_DIR to a temporary folder.
#include "browserbridge.h"
#include "vaultcontroller.h"

#include <QGuiApplication>
#include <QTemporaryDir>
#include <QTimer>
#include <cstdio>

using namespace Qt::StringLiterals;

struct MemoryStore : SecretStore {
    QMap<QString, QByteArray> values;
    void write(const QString& n, const QByteArray& v, std::function<void(QString)> done) override
    {
        values[n] = v;
        QTimer::singleShot(0, [done] { done({}); });
    }
    void read(const QString& n, std::function<void(QByteArray, QString)> done) override
    {
        QTimer::singleShot(0, [done, v = values.value(n)] { done(v, {}); });
    }
};
struct NoAuth : SystemAuth {
    bool available() override { return false; }
    void authenticate(std::function<void(bool)> done) override { done(false); }
};

int main(int argc, char* argv[])
{
    QGuiApplication app(argc, argv);
    QTemporaryDir folder;
    VaultController vault(std::make_unique<MemoryStore>(), std::make_unique<NoAuth>());
    BrowserBridge bridge(&vault);
    const QString password = u"correct horse battery"_s, site = app.arguments().value(1);
    if (!bridge.listen(BrowserBridge::defaultSocketPath()))
        return 1;
    QObject::connect(&bridge, &BrowserBridge::questionChanged, &app, [&] {
        const QVariantMap q = bridge.question();
        if (q.isEmpty())
            return;
        std::printf("asked %s %s\n", qPrintable(q[u"kind"_s].toString()), qPrintable(q[u"site"_s].toString()));
        std::fflush(stdout);
        const QString entry = q[u"kind"_s] == u"get"_s ? q[u"entries"_s].toList().first().toMap()[u"entry"_s].toString() : QString();
        QTimer::singleShot(0, &app, [&bridge, entry, password] { bridge.allow(entry, password); });
    });
    QObject::connect(&vault, &VaultController::statusChanged, &app, [&] {
        if (vault.status() != VaultController::Unlocked)
            return;
        const std::unique_ptr<EntryEditor> e(vault.newEntry());
        e->setTitle(u"Test site"_s);
        e->setUsernames({u"adam"_s});
        e->setUrls({site});
        e->addField(u"password"_s, u"p\"w<1>"_s, true);
        if (!e->save())
            QCoreApplication::exit(1);
        std::printf("ready %s\n", qPrintable(e->entryId()));
        std::fflush(stdout);
    });
    vault.createVault(QUrl::fromLocalFile(folder.path()), u"Test"_s, password);
    return QGuiApplication::exec();
}
