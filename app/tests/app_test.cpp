#include "accessiblerefresh.h"
#include "appclient.h"
#include "browserbridge.h"
#include "clipboard.h"
#include "keyseal.h"
#include "systempasskeys.h"
#include "vaultcontroller.h"
#include "fillvaults.h"

#include <QAccessible>
#include <QClipboard>
#include <QCryptographicHash>
#include <QDataStream>
#include <QGuiApplication>
#include <QIcon>
#include <QImageReader>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMimeData>
#include <QNetworkAccessManager>
#include <QTcpServer>
#include <QTcpSocket>
#include <QQmlApplicationEngine>
#include <QQuickItem>
#include <QQuickWindow>
#include <QQmlListReference>
#include <QRegularExpression>
#include <QApplication>
#include <QPrintDialog>
#include <QPrinter>
#include <QDirIterator>
#include <QSettings>
#include <QTextDocument>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>
#include <atomic>
#include <thread>

using namespace Qt::StringLiterals;

namespace {

QMap<QString, QByteArray> wallet;
bool walletWorks = true;
bool approve = true;
bool hasFinger = true;

struct TestStore : SecretStore {
    void write(const QString& n, const QByteArray& v, std::function<void(QString)> done) override
    {
        if (walletWorks) wallet[n] = v;
        QTimer::singleShot(0, [done] { done(walletWorks ? QString() : u"no wallet"_s); });
    }
    void read(const QString& n, std::function<void(QByteArray, QString)> done) override
    {
        QTimer::singleShot(0, [=] { done(wallet.value(n), wallet.contains(n) ? QString() : u"no key"_s); });
    }
    void remove(const QString& n) override { wallet.remove(n); }
};
struct TestAuth : SystemAuth {
    bool available() override { return hasFinger; }
    void authenticate(std::function<void(bool)> done) override { QTimer::singleShot(0, [done] { done(approve); }); }
};
// Like Windows Hello: signs with a key that stays in the device.
QByteArray deviceKey = "device";
int prompts = 0;
bool answer = true; // false: the prompt stays open
std::function<void()> pending;
struct SigningAuth;
SigningAuth* signingAuth = nullptr; // the newest one
struct SigningAuth : TestAuth {
    SigningAuth() { signingAuth = this; }
    bool canSign() override { return true; }
    void signature(const QByteArray& challenge, bool, std::function<void(QByteArray)> done) override
    {
        ++prompts;
        const auto reply = [=] { done(approve ? QCryptographicHash::hash(deviceKey + challenge, QCryptographicHash::Sha512) : QByteArray()); };
        if (answer)
            QTimer::singleShot(0, reply);
        else
            pending = reply;
    }
};
std::unique_ptr<VaultController> makeSigning() { return std::make_unique<VaultController>(std::make_unique<TestStore>(), std::make_unique<SigningAuth>()); }
QStringList sealedKeys() { return wallet.keys().filter(u"unlock-key-"_s); }
std::unique_ptr<VaultController> make() { return std::make_unique<VaultController>(std::make_unique<TestStore>(), std::make_unique<TestAuth>()); }

const QString password = u"correct horse battery"_s;

// What Android's picker gives access to.
struct TestDocuments : DocumentTree {
    struct File { QString folder, name; bool isFolder; QByteArray data; qint64 modified; };
    QMap<QString, File> files;
    bool reachable = true, entriesReachable = true, hasTimes = true, renames = false;
    int writesUntilCut = -1; // that write stops halfway, as if the app was ended
    int next = 0, writes = 0;

    QString add(const QString& folder, const QString& name, bool isFolder, const QByteArray& data = {})
    {
        const QString id = u"id%1"_s.arg(++next);
        files.insert(id, {folder, name, isFolder, data, next});
        return id;
    }
    void copyFrom(const QDir& dir, const QString& folder = {})
    {
        for (const auto& i : dir.entryInfoList(QDir::AllEntries | QDir::NoDotAndDotDot)) {
            QFile f(i.filePath());
            const QString id = add(folder, i.fileName(), i.isDir(), !i.isDir() && f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray());
            if (i.isDir())
                copyFrom(QDir(i.filePath()), id);
        }
    }
    QString find(const QString& name) const
    {
        for (auto it = files.begin(); it != files.end(); ++it)
            if (it->name == name) return it.key();
        return {};
    }
    std::optional<QList<Item>> list(const QString& folder) override
    {
        if (!reachable || (!entriesReachable && !folder.isEmpty())) return {};
        QList<Item> out;
        for (auto it = files.begin(); it != files.end(); ++it)
            if (it->folder == folder) out << Item{it.key(), it->name, it->isFolder, it->data.size(), hasTimes ? it->modified : 0};
        return out;
    }
    std::optional<QByteArray> read(const QString& id) override
    {
        return reachable && files.contains(id) ? std::optional(files[id].data) : std::nullopt;
    }
    bool write(const QString& id, const QByteArray& data) override
    {
        if (!reachable || !files.contains(id) || writesUntilCut == 0) return false;
        ++writes;
        const bool cut = writesUntilCut > 0 && --writesUntilCut == 0;
        files[id].data = cut ? data.first(data.size() / 2) : data;
        files[id].modified = ++next;
        return !cut;
    }
    QString create(const QString& folder, const QString& name, bool isFolder) override
    {
        return !reachable || writesUntilCut == 0 ? QString() : add(folder, renames ? name + u" (1)"_s : name, isFolder);
    }
    bool remove(const QString& id) override { return writesUntilCut != 0 && files.remove(id) > 0; }
};
pm_str str(const QByteArray& s) { return {s.constData(), static_cast<size_t>(s.size())}; }

}

class AppTest : public QObject {
    Q_OBJECT
    static QString home() { return VaultController::vaultsFolder() + u"/Home"_s; }
    QString key_;

    static void idle(VaultController& c) { QTRY_VERIFY_WITH_TIMEOUT(!c.isBusy() && !c.isSyncing(), 20000); }
    void shoot(QQuickWindow* w, const QString& name)
    {
        const QString dir = qEnvironmentVariable("PM_SCREENSHOTS");
        QTest::qWait(700);
        if (!dir.isEmpty())
            QVERIFY(w->grabWindow().save(dir + u'/' + name + u".png"_s));
    }

private Q_SLOTS:
    void initTestCase()
    {
        QStandardPaths::setTestModeEnabled(true);
        QCoreApplication::setOrganizationName(u"pmtest"_s);
        QCoreApplication::setApplicationName(u"pmtest-%1"_s.arg(QCoreApplication::applicationPid()));
        QSettings().clear();
    }
    void cleanupTestCase()
    {
        QSettings().clear();
        QFile::remove(QSettings().fileName());
        QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).removeRecursively();
        QDir(QStandardPaths::writableLocation(QStandardPaths::CacheLocation)).removeRecursively();
    }

    // Qt ignores the names of password fields, so those need a description, which is more than just "Password".
    // Comes first, because it needs the setup page.
    void setupFieldsHaveNames()
    {
        QAccessible::setActive(true); // as with a screen reader: without one, placeholders aren't descriptions
        auto c = make();
        QCOMPARE(c->status(), VaultController::Setup);
        VaultController::setInstance(c.get());
        BrowserBridge bridge(c.get());
        BrowserBridge::setInstance(&bridge);
        QQmlApplicationEngine engine;
        engine.loadFromModule("io.github.holtsoftware.passwordmanager", "Main");
        auto* w = qobject_cast<QQuickWindow*>(engine.rootObjects().value(0));
        QVERIFY(w);
        QStringList names;
        const std::function<void(QQuickItem*)> look = [&](QQuickItem* i) {
            if (!i->isVisible())
                return;
            auto* a = QAccessible::queryAccessibleInterface(i);
            if (a && a->role() == QAccessible::EditableText && !i->property("readOnly").toBool())
                names += a->state().passwordEdit ? a->text(QAccessible::Description) : a->text(QAccessible::Name);
            for (auto* child : i->childItems())
                look(child);
        };
        QTRY_VERIFY((names.clear(), look(w->contentItem()), names.size() >= 2));
        QVERIFY2(names.contains(u"Master password"_s) && names.contains(u"Repeat the master password"_s), qPrintable(names.join(u", "_s)));
        QVERIFY2(!names.contains(QString()) && !names.contains(u"Password"_s), qPrintable(names.join(u", "_s)));
    }

    void setupMistakes()
    {
        auto c = make();
        QCOMPARE(c->status(), VaultController::Setup);
        c->createVault(u"V"_s, u"short"_s);
        QVERIFY(!c->error().isEmpty());
        c->createVault(u"  "_s, password);
        QVERIFY(c->error().contains(u"name"));
        QVERIFY(!QDir(VaultController::vaultsFolder()).exists()); // nothing left behind
        c->addExistingVault(QUrl::fromLocalFile(u"/nowhere"_s), password, u"x"_s);
        QVERIFY(c->error().contains(u"folder"));
        c->addExistingVault(QUrl::fromLocalFile(QDir::tempPath()), password, u"PM1-nope"_s);
        QVERIFY(c->error().contains(u"typing mistake"));
        QCOMPARE(c->status(), VaultController::Setup);
    }

    void recoverySheet()
    {
        const QString key = u"PM1-AAAAAAA-BBBBBBB-CCCCCCC-DDDDDDD-EEEEEEE-FFFFFFF-GGGGGGG-HHHHHHH"_s;
        const RecoverySheet sheet{u"<b>Me & you</b>"_s, u"0123abcd"_s, key};
        QVERIFY(sheet.text().contains(key));
        const auto doc = sheet.document();
        QString text = doc->toPlainText();
        QVERIFY(text.contains(u"<b>Me & you</b>"_s)); // shown as it is, not as formatting
        QVERIFY(text.contains(u"0123abcd"_s));
        QVERIFY(text.remove(u'\n').remove(QChar::LineSeparator).contains(key)); // complete, though in two lines
        const QByteArray pdf = sheet.pdf();
        QVERIFY(pdf.startsWith("%PDF-") && pdf.size() > 1000);
        QCOMPARE(pdf.count("/Type /Page\n"), 1);
    }

    void generatorOptions()
    {
        auto c = make();
        QSettings().remove(u"generator"_s);
        const auto password = [&](const QVariantMap& o) { return c->generate(o)[u"password"_s].toString(); };
        auto o = c->generatorOptions();
        QCOMPARE(password(o).size(), 20);
        QVERIFY(c->generate(o)[u"bits"_s].toInt() > 120);
        o[u"length"_s] = 30;
        o[u"symbols"_s] = o[u"upper"_s] = o[u"lower"_s] = false;
        static const QRegularExpression digits(u"^[0-9]{30}$"_s);
        QVERIFY(digits.match(password(o)).hasMatch());
        c->setGeneratorOptions(o);
        QCOMPARE(make()->generatorOptions(), o);
        // Broken settings still give a usable password.
        QSettings().setValue(u"generator/length"_s, u"-5"_s);
        QSettings().setValue(u"generator/digits"_s, false);
        QCOMPARE(password(c->generatorOptions()).size(), 8);
        QSettings().remove(u"generator"_s);
    }

    void categoriesAndTemplates()
    {
        auto c = make();
        c->createVault(u"Tree"_s, password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        const auto tree = [&] {
            QStringList out;
            for (const auto& v : c->categories())
                out << v.toMap()[u"path"_s].toString() + u':' + v.toMap()[u"count"_s].toString();
            return out.join(u',');
        };
        const auto idOf = [&](const QString& path) {
            for (const auto& v : c->categories())
                if (v.toMap()[u"path"_s] == path)
                    return v.toMap()[u"categoryId"_s].toString();
            return QString();
        };
        QVERIFY(c->saveCategory({}, u" Work "_s, {}));
        QVERIFY(c->saveCategory({}, u"Home"_s, {}));
        QVERIFY(c->saveCategory({}, u"Servers"_s, idOf(u"Work"_s)));
        QCOMPARE(tree(), u"Home:0,Work:0,Work / Servers:0"_s);

        // A new item starts in the category that is shown.
        c->setCategory(idOf(u"Work / Servers"_s));
        std::unique_ptr<EntryEditor> e(c->newEntry());
        QCOMPARE(e->category(), c->category());
        e->setTitle(u"Router"_s);
        e->addField(u"text"_s, u"10.0.0.1"_s, false, u"Address"_s);
        e->addField(u"password"_s, u"secret"_s, true);
        QVERIFY(e->save());
        std::unique_ptr<EntryEditor> loose(c->newEntry());
        loose->setCategory({});
        loose->setTitle(u"Loose"_s);
        QVERIFY(loose->save());
        QCOMPARE(tree(), u"Home:0,Work:1,Work / Servers:1"_s);
        QCOMPARE(c->categoryTotals()[u"all"_s].toInt(), 2);
        QCOMPARE(c->categoryTotals()[u"none"_s].toInt(), 1);

        const auto shown = [&] {
            QStringList out;
            for (int i = 0; i < c->entries()->rowCount(); ++i)
                out << c->entries()->index(i).data(EntryModel::TitleRole).toString();
            return out.join(u',');
        };
        c->setCategory(idOf(u"Work"_s)); // with what is in the categories inside
        QCOMPARE(shown(), u"Router"_s);
        c->setSearchText(u"loose"_s); // a search looks everywhere
        QCOMPARE(shown(), u"Loose"_s);
        c->setSearchText({});
        c->setCategory(u"none"_s);
        QCOMPARE(shown(), u"Loose"_s);
        c->setCategory(idOf(u"Home"_s));
        QCOMPARE(shown(), QString());

        // Renaming and moving a category doesn't touch what is in it.
        QVERIFY(c->saveCategory(idOf(u"Work / Servers"_s), u"Machines"_s, idOf(u"Home"_s)));
        QCOMPARE(tree(), u"Home:1,Home / Machines:1,Work:0"_s);
        QVERIFY(!c->saveCategory(idOf(u"Home"_s), u"Home"_s, idOf(u"Home / Machines"_s)));
        QVERIFY(!c->error().isEmpty());
        c->clearError();
        c->setCategory(idOf(u"Home / Machines"_s));
        c->removeCategory(c->category());
        QCOMPARE(c->category(), QString()); // the one that was shown is gone
        QCOMPARE(tree(), u"Home:1,Work:0"_s);

        // Templates.
        std::unique_ptr<EntryEditor> t(c->templateFrom(std::unique_ptr<EntryEditor>(c->openEntry(e->entryId())).get()));
        QVERIFY(t->isTemplate() && t->isNew());
        QCOMPARE(t->fields().size(), 2);
        for (const auto& f : t->fields())
            QCOMPARE(t->value(f.toMap()[u"fieldId"_s].toString()), QString());
        QVERIFY(t->save());
        QCOMPARE(c->templates().size(), 1);
        QCOMPARE(shown(), u"Loose,Router"_s); // it isn't an item
        std::unique_ptr<EntryEditor> made(c->newFromTemplate(t->entryId()));
        QVERIFY(!made->isTemplate());
        QCOMPARE(made->category(), idOf(u"Home"_s));
        QCOMPARE(made->fields().at(0).toMap()[u"label"_s].toString(), u"Address"_s);
        c->trashEntry(t->entryId());
        QVERIFY(c->templates().isEmpty());

        c->lock();
        QVERIFY(c->categories().isEmpty() && c->category().isEmpty());
        e.reset(), loose.reset(), t.reset(), made.reset(), c.reset(); // they keep its files in use
        cleanupTestCase(); // the other tests start without a vault
    }

    void createEditAndLock()
    {
        auto c = make();
        c->createVault(u"Home"_s, password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        QVERIFY(QFile::exists(home() + u"/vault.meta"_s));
#ifndef Q_OS_WIN // there, the folder is already private to the user
        QCOMPARE(QFile::permissions(VaultController::vaultsFolder()) & (QFile::ReadGroup | QFile::ReadOther), QFile::Permissions());
#endif
        key_ = c->recoveryKey();
        QCOMPARE(key_.size(), 67);
        QVERIFY(!c->saveRecoverySheet(QUrl::fromLocalFile(home() + u"/sheet.txt"_s))); // not next to the vault
        QTemporaryDir other;
        QVERIFY(c->saveRecoverySheet(QUrl::fromLocalFile(other.filePath(u"sheet.txt"_s))));
#ifdef Q_OS_LINUX // on Windows, the print window belongs to the system
        QSignalSpy printed(c.get(), &VaultController::recoverySheetPrinted);
        const auto printWindow = [] { return qobject_cast<QPrintDialog*>(QApplication::activeModalWidget()); };
        c->printRecoverySheet();
        QTRY_VERIFY(printWindow());
        printWindow()->reject();
        QTRY_VERIFY(!printWindow());
        QCOMPARE(printed.size(), 0);
        c->printRecoverySheet();
        QTRY_VERIFY(printWindow());
        const QString pdf = other.filePath(u"sheet.pdf"_s);
        printWindow()->printer()->setOutputFormat(QPrinter::PdfFormat);
        printWindow()->printer()->setOutputFileName(pdf);
        printWindow()->done(QDialog::Accepted); // not accept(), which would take the printer chosen in the window
        QTRY_COMPARE(printed.size(), 1);
        QVERIFY(QFileInfo(pdf).size() > 1000);
        QVERIFY(c->error().isEmpty());
#endif
        c->closeRecoveryKey();
        QVERIFY(c->recoveryKey().isEmpty());
        c->printRecoverySheet(); // there is nothing to print anymore
        QVERIFY(!QApplication::activeModalWidget());

        std::unique_ptr<EntryEditor> e(c->newEntry());
        e->setTitle(u"GitHub"_s);
        e->setUsernames({u"adam"_s, u" "_s});
        e->addField(u"password"_s, u"first"_s, true);
        QVERIFY(!e->addOtp(u"not valid!"_s));
        QVERIFY(e->addOtp(u"GEZDGNBVGY3TQOJQ"_s));
        QVERIFY(e->isModified());
        QVERIFY(e->save());
        QVERIFY(!e->isModified());
        QCOMPARE(e->usernames(), QStringList{u"adam"_s});
        QCOMPARE(c->entries()->rowCount(), 1);
        const QString field = e->fields().at(0).toMap().value(u"fieldId"_s).toString();
        QCOMPARE(e->value(field), u"first"_s);
        QCOMPARE(e->otpCode(e->fields().at(1).toMap().value(u"fieldId"_s).toString()).value(u"code"_s).toString().size(), 6);
        e->setValue(field, u"second"_s);
        QVERIFY(e->save());
        QCOMPARE(e->history().size(), 1);

        e->copyField(field);
        QCOMPARE(QGuiApplication::clipboard()->text(), u"second"_s);
        QCOMPARE(QGuiApplication::clipboard()->mimeData()->data(u"x-kde-passwordManagerHint"_s), QByteArray("secret"));
        c->setSearchText(u"gihtub"_s);
        QCOMPARE(c->entries()->rowCount(), 1);
        c->setSearchText(u"amazon"_s);
        QCOMPARE(c->entries()->rowCount(), 0);
        c->setSearchText({});

        c->trashEntry(e->entryId());
        QCOMPARE(c->entries()->rowCount(), 0);
        QCOMPARE(c->trash()->rowCount(), 1);
        c->restoreEntry(e->entryId());
        QCOMPARE(c->entries()->rowCount(), 1);

        c->lock();
        QCOMPARE(c->status(), VaultController::Locked);
        QCOMPARE(c->entries()->rowCount(), 0);
        QVERIFY(QGuiApplication::clipboard()->text().isEmpty());
        QVERIFY(e->value(field).isEmpty());
        QVERIFY(!c->systemUnlockReady()); // off by default
    }

    void unlockAgain()
    {
        auto c = make();
        QCOMPARE(c->status(), VaultController::Locked);
        QCOMPARE(c->name(), u"Home"_s); // shown before unlocking
        c->unlock(u"wrong password"_s);
        QTRY_VERIFY_WITH_TIMEOUT(!c->error().isEmpty(), 20000);
        QCOMPARE(c->status(), VaultController::Locked);
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        QCOMPARE(c->name(), u"Home"_s);
        QCOMPARE(c->entries()->rowCount(), 1);
        idle(*c);
        QVERIFY(c->error().isEmpty());
        QVERIFY(c->warnings().isEmpty());
    }

    void systemUnlock()
    {
        auto c = make();
        c->setSystemUnlockEnabled(true);
        QVERIFY(!c->systemUnlockReady()); // the master password comes first after a start
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        c->lock();
        QVERIFY(c->systemUnlockReady());
        c->unlockWithSystem();
        QTRY_COMPARE(c->status(), VaultController::Unlocked);
        c->lock();
        approve = false;
        for (int i = 0; i < 5; ++i) {
            QVERIFY(c->systemUnlockReady());
            c->unlockWithSystem();
            QTRY_VERIFY(!c->isBusy());
            QCOMPARE(c->status(), VaultController::Locked);
        }
        QVERIFY(!c->systemUnlockReady()); // too many failures
        approve = true;
        c->setSystemUnlockEnabled(false);
    }

    void fillingLogins()
    {
        auto c = make();
        QVERIFY(!c->loginsFor(u"https://github.com"_s)); // locked
        QVERIFY(c->searchLogins(u"github"_s).isEmpty());
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        std::unique_ptr<EntryEditor> e(c->newEntry());
        e->setTitle(u"Fill me"_s);
        e->setUsernames({u"eve"_s});
        e->setUrls({u"https://fill.example.com"_s});
        e->addField(u"password"_s, u"pass"_s, true);
        QVERIFY(e->save());
        const QString id = e->entryId();

        const auto found = c->loginsFor(u"https://fill.example.com"_s);
        QVERIFY(found);
        QCOMPARE(found->size(), 1);
        QCOMPARE(found->at(0).toMap().value(u"entry"_s).toString(), id);
        QCOMPARE(found->at(0).toMap().value(u"username"_s).toString(), u"eve"_s);
        QVERIFY(!found->at(0).toMap().contains(u"password"_s));
        QVERIFY(c->loginsFor(u"https://example.org"_s).value_or(QVariantList()).isEmpty());
        QVERIFY(c->loginsFor(u"https://evilfill.example.com"_s).value_or(QVariantList()).isEmpty());
        QVERIFY(c->loginsFor({}).value_or(QVariantList()).isEmpty());
        QCOMPARE(c->searchLogins(u"fill me"_s).value(0).toMap().value(u"entry"_s).toString(), id);
        QVERIFY(c->searchLogins(u" "_s).isEmpty()); // not everything
        QCOMPARE(c->loginValues(id), (QVariantMap{{u"username"_s, u"eve"_s}, {u"password"_s, u"pass"_s}}));
        QVERIFY(c->loginValues(u"nonsense"_s).isEmpty());
        c->trashEntry(id);
        QVERIFY(c->loginsFor(u"https://fill.example.com"_s).value_or(QVariantList()).isEmpty());
        c->emptyTrash();
        idle(*c);
        c->lock();
        QVERIFY(c->loginValues(id).isEmpty());
    }

    void typedLogins()
    {
        auto c = make();
        const QString site = u"https://www.typed.example.com"_s;
        QVERIFY(c->compareLogin(site, {}, u"eve"_s, u"one"_s).isEmpty()); // locked
        QVERIFY(!c->saveLogin(site, {}, u"eve"_s, u"one"_s, {}));
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        const auto state = [&](const QString& origin, const QString& name, const QString& user, const QString& pass) {
            return c->compareLogin(origin, name, user, pass).value(u"state"_s).toString();
        };
        QCOMPARE(state(site, {}, u"eve"_s, {}), QString()); // no password
        QCOMPARE(state({}, {}, u"eve"_s, u"one"_s), QString()); // from nowhere

        QCOMPARE(state(site, {}, u"eve"_s, u"one"_s), u"new"_s);
        QVERIFY(c->saveLogin(site, {}, u" eve "_s, u"one"_s, {}));
        QVERIFY(!c->saveLogin(site, {}, u"eve"_s, u"one"_s, {})); // not twice
        auto found = c->loginsFor(site).value_or(QVariantList());
        QCOMPARE(found.size(), 1);
        const QString id = found[0].toMap().value(u"entry"_s).toString();
        QCOMPARE(found[0].toMap().value(u"title"_s).toString(), u"typed.example.com"_s);
        QCOMPARE(c->loginValues(id), (QVariantMap{{u"username"_s, u"eve"_s}, {u"password"_s, u"one"_s}}));

        QCOMPARE(state(site, {}, u"EVE"_s, u"one"_s), u"known"_s);
        QCOMPARE(state(site, {}, {}, u"one"_s), u"known"_s); // the page didn't have the username
        QCOMPARE(state(site, {}, {}, u"two"_s), u"changed"_s); // it can only be that one
        QCOMPARE(state(u"https://other.example.org"_s, {}, u"eve"_s, u"one"_s), u"new"_s);

        // Another password: only changed if that is what the user agreed to.
        QCOMPARE(c->compareLogin(site, {}, u"eve"_s, u"two"_s).value(u"entry"_s).toString(), id);
        QVERIFY(!c->saveLogin(site, {}, u"eve"_s, u"two"_s, {}));
        QVERIFY(!c->saveLogin(site, {}, u"eve"_s, u"two"_s, u"nonsense"_s));
        QVERIFY(!c->saveLogin(u"https://other.example.org"_s, {}, u"eve"_s, u"two"_s, id)); // another website
        QCOMPARE(c->loginValues(id).value(u"password"_s).toString(), u"one"_s);
        QVERIFY(c->saveLogin(site, {}, u"eve"_s, u"two"_s, id));
        QCOMPARE(c->loginValues(id).value(u"password"_s).toString(), u"two"_s);
        std::unique_ptr<EntryEditor> e(c->openEntry(id));
        QCOMPARE(e->history().size(), 1); // and the old one isn't lost

        // Another user, after which a password without a name could be for either.
        QCOMPARE(state(site, {}, u"bob"_s, u"two"_s), u"new"_s);
        QVERIFY(c->saveLogin(site, {}, u"bob"_s, u"three"_s, {}));
        QCOMPARE(state(site, {}, {}, u"four"_s), u"new"_s);

        // Any app can have any name, so it never gets to change a login.
        QVERIFY(c->saveLogin({}, u"My app"_s, u"eve"_s, u"five"_s, {}));
        QCOMPARE(state({}, u"My app"_s, u"eve"_s, u"five"_s), u"known"_s);
        QCOMPARE(state({}, u"My app"_s, u"eve"_s, u"six"_s), u"new"_s);
        QCOMPARE(state({}, u"typed.example.com"_s, u"eve"_s, u"six"_s), u"new"_s);

        for (const auto& text : {u"typed.example.com"_s, u"My app"_s})
            for (const auto& f : c->searchLogins(text))
                c->trashEntry(f.toMap().value(u"entry"_s).toString());
        c->emptyTrash();
        idle(*c);
    }

    void fillSettingsPage()
    {
        auto c = make();
        c->setFillSettings({});
        QVERIFY(!c->fillSettingsSupported());
        c->openFillSettings(); // nothing to open, and no crash
        int opened = 0;
        c->setFillSettings([&] { ++opened; });
        QVERIFY(c->fillSettingsSupported());
        c->openFillSettings();
        QCOMPARE(opened, 1);
    }

    void fingerprintAddedLater()
    {
        hasFinger = false;
        auto c = make();
        QVERIFY(!c->systemUnlockSupported());
        QSignalSpy changed(c.get(), &VaultController::systemUnlockChanged);
        hasFinger = true; // in the system's settings, while the app is open
        Q_EMIT qGuiApp->applicationStateChanged(Qt::ApplicationInactive);
        QCOMPARE(changed.size(), 0);
        Q_EMIT qGuiApp->applicationStateChanged(Qt::ApplicationActive);
        QCOMPARE(changed.size(), 1);
        QVERIFY(c->systemUnlockSupported());
        const QMetaObject* m = c->metaObject(); // so that pages notice
        QVERIFY(m->property(m->indexOfProperty("systemUnlockSupported")).hasNotifySignal());
    }

    void sealing()
    {
        const QByteArray value(32, 'v'), sealed = sealKey(value, "secret", "vault");
        QVERIFY(!sealed.isEmpty() && !sealed.contains(value));
        QVERIFY(sealed != sealKey(value, "secret", "vault"));
        QCOMPARE(openSealedKey(sealed, "secret", "vault"), value);
        QVERIFY(openSealedKey(sealed, "other", "vault").isEmpty());
        QVERIFY(openSealedKey(sealed, "secret", "another vault").isEmpty());
        QVERIFY(openSealedKey(sealed, {}, "vault").isEmpty());
        QVERIFY(sealKey(value, {}, "vault").isEmpty()); // never with an empty secret
        for (qsizetype i = 0; i < sealed.size(); ++i) {
            QByteArray bad = sealed;
            bad[i] = static_cast<char>(bad[i] ^ 1);
            QVERIFY(openSealedKey(bad, "secret", "vault").isEmpty());
            QVERIFY(openSealedKey(sealed.first(i), "secret", "vault").isEmpty());
        }
    }

    void signedUnlock()
    {
        const auto unlockWithPassword = [](VaultController& c) {
            c.unlock(password);
            QTRY_COMPARE_WITH_TIMEOUT(c.status(), VaultController::Unlocked, 20000);
        };
        auto c = makeSigning();
        unlockWithPassword(*c);
        QVERIFY(sealedKeys().isEmpty()); // off by default
        c->setSystemUnlockEnabled(true);
        QTRY_COMPARE(sealedKeys().size(), 1);
        const QString name = sealedKeys().first();
        idle(*c);
        c.reset();

        c = makeSigning(); // works right after a start
        QTRY_VERIFY(c->systemUnlockReady());
        c->unlockWithSystem();
        QTRY_COMPARE(c->status(), VaultController::Unlocked);
        QCOMPARE(c->entries()->rowCount(), 1);
        idle(*c);
        c->lock();
        QVERIFY(c->systemUnlockReady());

        // The system may take a while to say that it's available. The app doesn't wait, and catches up later.
        c.reset();
        hasFinger = false;
        c = makeSigning();
        QTest::qWait(50);
        QCOMPARE(c->status(), VaultController::Locked);
        QVERIFY(!c->systemUnlockSupported() && !c->systemUnlockReady());
        QSignalSpy changed(c.get(), &VaultController::systemUnlockChanged);
        hasFinger = true;
        signingAuth->changed();
        QVERIFY(!changed.isEmpty() && c->systemUnlockSupported());
        QTRY_VERIFY(c->systemUnlockReady());
        c->unlockWithSystem();
        QTRY_COMPARE(c->status(), VaultController::Unlocked);
        idle(*c);

        // Too long since the master password, or a clock that went backwards.
        const QByteArray saved = wallet[name];
        const auto withAge = [&](int days) {
            QDataStream in(saved);
            quint32 version;
            qint64 time;
            QByteArray challenge, sealed, changed;
            in >> version >> time >> challenge >> sealed;
            QDataStream(&changed, QIODevice::WriteOnly) << version << time - days * qint64(86400) << challenge << sealed;
            return changed;
        };
        for (const auto& [days, ready] : {std::pair{13, true}, {14, false}, {-2, false}}) {
            c.reset();
            wallet[name] = withAge(days);
            c = makeSigning();
            QTest::qWait(50);
            QCOMPARE(c->systemUnlockReady(), ready);
        }
        c.reset();
        wallet[name] = "damaged";
        c = makeSigning();
        QTest::qWait(50);
        QVERIFY(!c->systemUnlockReady());

        // The master password makes a new one, and later only updates its time.
        unlockWithPassword(*c);
        QTRY_VERIFY(wallet[name] != "damaged");
        idle(*c);
        c->lock();
        const int before = prompts;
        unlockWithPassword(*c);
        idle(*c);
        c->lock();
        QCOMPARE(prompts, before);

        // The system's key was replaced.
        deviceKey = "new device";
        c->unlockWithSystem();
        QTRY_VERIFY(!c->isBusy());
        QCOMPARE(c->status(), VaultController::Locked);
        QVERIFY(!c->error().isEmpty());
        QVERIFY(!c->systemUnlockReady() && sealedKeys().isEmpty());

        // Refusing five times deletes it.
        unlockWithPassword(*c);
        QTRY_COMPARE(sealedKeys().size(), 1);
        idle(*c);
        c->lock();
        approve = false;
        for (int i = 0; i < 5; ++i) {
            QVERIFY(c->systemUnlockReady());
            c->unlockWithSystem();
            QTRY_VERIFY(!c->isBusy());
            QCOMPARE(c->status(), VaultController::Locked);
        }
        approve = true;
        QVERIFY(!c->systemUnlockReady() && sealedKeys().isEmpty());

        // A prompt that nobody answers doesn't stop the vault from locking, and a late answer does nothing.
        answer = false;
        unlockWithPassword(*c);
        idle(*c);
        c->lock();
        QCOMPARE(c->status(), VaultController::Locked);
        QVERIFY(pending);
        std::exchange(pending, {})();
        QVERIFY(sealedKeys().isEmpty());
        answer = true;

        // Another vault leaves it alone. Turning it off deletes it.
        unlockWithPassword(*c);
        QTRY_COMPARE(sealedKeys().size(), 1);
        idle(*c);
        c->lock();
        c->addAnother();
        QCOMPARE(c->status(), VaultController::Setup);
        QCOMPARE(sealedKeys().size(), 1);
        c.reset();
        c = makeSigning();
        QTRY_VERIFY(c->systemUnlockReady());
        c->setSystemUnlockEnabled(false);
        QVERIFY(!c->systemUnlockReady() && sealedKeys().isEmpty());
    }

    // What autofill on an iPhone does, next to the app.
    void fillFromAnotherProgram()
    {
        auto c = makeSigning();
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        std::unique_ptr<EntryEditor> e(c->newEntry());
        e->setTitle(u"Giraffe"_s);
        e->setUsernames({u"eve"_s});
        e->setUrls({u"https://giraffe.example"_s});
        e->addField(u"password"_s, u"long neck"_s, true);
        QVERIFY(e->addOtp(u"JBSWY3DPEHPK3PXP"_s));
        QVERIFY(e->save());
        const QString ref = e->entryId();
        c->setSystemUnlockEnabled(true);
        QTRY_COMPARE(sealedKeys().size(), 1);
        c->sync();
        idle(*c);
        const auto files = [] {
            QStringList out;
            QDirIterator i(home(), QDir::Files, QDirIterator::Subdirectories);
            while (i.hasNext())
                out << i.next() + QString::number(i.fileInfo().size()) + i.fileInfo().lastModified().toString(Qt::ISODateWithMs);
            out.sort();
            return out;
        };
        const QStringList before = files();

        const QTemporaryDir dir;
        const QByteArray list = VaultController::fillList();
        FillVaults f(list, VaultController::vaultsFolder(), dir.path());
        QCOMPARE(f.name(), u"Home"_s);
        const QByteArray secretKey = wallet.value(f.secretKeyName()), sealed = wallet.value(f.sealedKeyName());
        QVERIFY(!secretKey.isEmpty() && !sealed.isEmpty());
        QVERIFY(f.search(u"giraffe"_s).isEmpty() && !f.values(ref)); // locked
        QCOMPARE(f.unlock(u"wrong password"_s, secretKey), PM_ERR_WRONG_CREDENTIALS);
        QVERIFY(f.search(u"giraffe"_s).isEmpty() && f.all().isEmpty());
        QCOMPARE(f.unlock(password, secretKey), PM_OK); // though the app has it open
        QCOMPARE(c->status(), VaultController::Unlocked);

        const auto found = f.find(u"https://www.giraffe.example/login"_s);
        QCOMPARE(found.size(), 1);
        QCOMPARE(found[0].title + found[0].username + found[0].vaultName, u"GiraffeeveHome"_s);
        QVERIFY(f.find(u"https://giraffe.example.evil.test"_s).isEmpty() && f.find({}).isEmpty());
        QCOMPARE(f.search(u"giraf"_s).size(), 1);
        const auto all = f.all();
        QVERIFY(std::ranges::any_of(all, [&](const FillVaults::Login& l) { return l.ref == f.search(u"giraf"_s)[0].ref; }));
        QVERIFY(std::ranges::is_sorted(all, [](const auto& a, const auto& b) { return a.title.compare(b.title, Qt::CaseInsensitive) < 0; }));
        const auto values = f.values(found[0].ref);
        QVERIFY(values);
        QCOMPARE(values->username + values->password, u"evelong neck"_s);
        QCOMPARE(values->otp.size(), 6);
        QCOMPARE(files(), before); // it changes nothing
        f.lock();
        QVERIFY(!f.values(ref));

        // With a face or fingerprint. It gets what has changed in the meantime.
        e->setTitle(u"Okapi"_s);
        QVERIFY(e->save());
        c->sync();
        idle(*c);
        const auto challenge = SealedKey::fromBytes(sealed)->challenge;
        QCOMPARE(f.unlockWithSignature(sealed, "another face"), PM_ERR_WRONG_CREDENTIALS);
        QCOMPARE(f.unlockWithSignature("damaged", "x"), PM_ERR_NOT_FOUND);
        const QByteArray signature = QCryptographicHash::hash(deviceKey + challenge, QCryptographicHash::Sha512);
        QCOMPARE(f.unlockWithSignature(sealed, signature), PM_OK);
        QCOMPARE(f.search(u"okapi"_s).size(), 1);
        f.lock();

        // After the password was changed in the app.
        QSignalSpy changed(c.get(), &VaultController::passwordChanged);
        c->changePassword(password, password + u"2"_s);
        QTRY_COMPARE_WITH_TIMEOUT(changed.count(), 1, 20000);
        idle(*c);
        c->sync();
        idle(*c);
        QCOMPARE(f.unlock(password + u"2"_s, secretKey), PM_OK);
        f.lock();
        QCOMPARE(f.unlock(password, secretKey), PM_ERR_WRONG_CREDENTIALS);
        c->changePassword(password + u"2"_s, password);
        QTRY_COMPARE_WITH_TIMEOUT(changed.count(), 2, 20000);

        // A list can't lead out of the vaults' folder.
        QVERIFY(FillVaults(R"([{"data":"../x","name":"a","folder":"Home"},{"data":"x","name":"a","folder":".."}])",
                           VaultController::vaultsFolder(), dir.path()).isEmpty());
        QVERIFY(FillVaults("nonsense", VaultController::vaultsFolder(), dir.path()).isEmpty());

        c->trashEntry(ref);
        c->emptyTrash();
        c->setSystemUnlockEnabled(false);
        idle(*c);
    }

    // Passkeys through autofill on an iPhone, which has to get new ones to the app.
    void passkeysFromAnotherProgram()
    {
        auto c = make();
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        c->sync();
        idle(*c);
        const QTemporaryDir dir;
        FillVaults f(VaultController::fillList(), VaultController::vaultsFolder(), dir.path());
        const QByteArray secretKey = wallet.value(f.secretKeyName()), hash(32, 'h');
        const FillVaults::PasskeyAsk create{u"heron.example"_s, hash, {}, "user-1", u"eve"_s};
        FillVaults::PasskeyAsk get{u"heron.example"_s, hash, {}, {}, {}};
        FillVaults::PasskeyAnswer made, other;
        QVERIFY(f.createPasskey(create, {}, made) != PM_OK); // locked
        QVERIFY(f.findPasskeys(get).isEmpty());
        QCOMPARE(f.unlock(password, secretKey), PM_OK);
        QVERIFY(f.findPasskeys(get).isEmpty());

        QCOMPARE(f.createPasskey(create, {}, made), PM_OK);
        QVERIFY(!made.credentialId.isEmpty() && !made.attestation.isEmpty() && !made.authenticatorData.isEmpty());
        const auto found = f.findPasskeys(get);
        QCOMPARE(found.size(), 1);
        QCOMPARE(found[0].username, u"eve"_s);
        const auto login = f.signIn(get, found[0].ref);
        QVERIFY(login);
        QVERIFY(login->credentialId == made.credentialId && login->userId == "user-1" && !login->signature.isEmpty());
        QVERIFY(login->authenticatorData.startsWith(QCryptographicHash::hash("heron.example", QCryptographicHash::Sha256)));
        QCOMPARE(login->authenticatorData[32] & 5, 5); // present, and verified

        // Only what was asked for, and never for another site.
        get.credentials = {"another"};
        QVERIFY(f.findPasskeys(get).isEmpty() && !f.signIn(get, found[0].ref));
        get.credentials = {"another", made.credentialId};
        QVERIFY(f.signIn(get, found[0].ref));
        for (const QString& site : {u"example"_s, u"evil.example"_s, u"login.heron.example"_s, QString(), u"heron.example/"_s}) {
            const FillVaults::PasskeyAsk wrong{site, hash, {}, {}, {}};
            QVERIFY(f.findPasskeys(wrong).isEmpty() && !f.signIn(wrong, found[0].ref));
        }
        get.credentials.clear();
        get.clientDataHash = "short";
        QVERIFY(f.findPasskeys(get).isEmpty() && !f.signIn(get, found[0].ref));
        QVERIFY(!f.signIn({u"heron.example"_s, hash, {}, {}, {}}, u"nonsense"_s));

        auto again = create;
        again.credentials = {made.credentialId};
        QCOMPARE(f.createPasskey(again, {}, other), PM_ERR_CONFLICT);
        again = create;
        again.clientDataHash.clear();
        QCOMPARE(f.createPasskey(again, {}, other), PM_ERR_INVALID_ARG);
        QCOMPARE(f.createPasskey(create, u"nonsense"_s, other), PM_ERR_NOT_FOUND);

        // The app has it after its next sync, and can use it.
        c->sync();
        idle(*c);
        const PasskeyCaller browser{u"https://heron.example"_s};
        const QByteArray ask = R"({"rpId":"heron.example","challenge":"AAEC","allowCredentials":[]})";
        const auto q = askPasskey(c.get(), false, ask, browser);
        QCOMPARE(q.problem, PasskeyQuestion::None);
        QCOMPARE(q.entries.size(), 1);
        const QString entry = q.entries[0].toMap()[u"entry"_s].toString();
        const auto answer = QJsonDocument::fromJson(answerPasskey(c.get(), false, ask, browser, entry, true)).object();
        QCOMPARE(answer[u"id"_s].toString().toLatin1(), made.credentialId.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));

        // In a login that is there already.
        std::unique_ptr<EntryEditor> e(c->newEntry());
        e->setTitle(u"Stork"_s);
        e->setUrls({u"https://stork.example"_s});
        QVERIFY(e->save());
        c->sync();
        idle(*c);
        QCOMPARE(f.unlock(password, secretKey), PM_OK);
        const auto stork = f.find(u"https://stork.example"_s);
        QCOMPARE(stork.size(), 1);
        QCOMPARE(f.createPasskey({u"stork.example"_s, hash, {}, "user-2", u"eve"_s}, stork[0].ref, other), PM_OK);
        QCOMPARE(f.findPasskeys({u"stork.example"_s, hash, {}, {}, {}}).value(0).ref, stork[0].ref);

        // Not handed out if it can't be stored where the app finds it.
        const QString folder = VaultController::vaultsFolder(), away = folder + u"-away"_s;
        QVERIFY(QDir().rename(folder, away));
        QFile inTheWay(folder);
        QVERIFY(inTheWay.open(QIODevice::WriteOnly));
        inTheWay.close();
        FillVaults::PasskeyAnswer lost;
        const pm_status status = f.createPasskey({u"crane.example"_s, hash, {}, "user-3", u"eve"_s}, {}, lost);
        QVERIFY(inTheWay.remove() && QDir().rename(away, folder)); // before anything can fail, for the other tests
        QVERIFY(status != PM_OK);
        QVERIFY(lost.credentialId.isEmpty());
        f.lock();
        QVERIFY(f.findPasskeys({u"stork.example"_s, hash, {}, {}, {}}).isEmpty());

        for (const auto& l : c->searchLogins(u"example"_s) + c->searchLogins(u"stork"_s))
            c->trashEntry(l.toMap()[u"entry"_s].toString());
        c->emptyTrash();
        idle(*c);
    }

    void passwordAndSecretKey()
    {
        auto c = make();
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        c->showRecoveryKey(u"wrong password"_s);
        QTRY_VERIFY_WITH_TIMEOUT(!c->error().isEmpty(), 20000);
        QVERIFY(c->recoveryKey().isEmpty());
        c->showRecoveryKey(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->recoveryKey(), key_, 20000);
        c->closeRecoveryKey();
        QSignalSpy changed(c.get(), &VaultController::passwordChanged);
        c->changePassword(password, password + u"2"_s);
        QTRY_COMPARE_WITH_TIMEOUT(changed.count(), 1, 20000);
        c->changePassword(password + u"2"_s, password);
        QTRY_COMPARE_WITH_TIMEOUT(changed.count(), 2, 20000);
        idle(*c);
        c->sync();
        idle(*c);
        c->showRecoveryKey(password);
        c->lock(); // such as from the screen locking, while the above is still running
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Locked, 20000);
        QVERIFY(c->recoveryKey().isEmpty());
    }

    void secondDevice()
    {
        QSettings().clear(); // as if on another computer
        wallet.clear();
        auto c = make();
        QCOMPARE(c->status(), VaultController::Setup);
        QCOMPARE(c->foundVaults().size(), 1); // it is in the usual place
        const QUrl found = c->foundVaults().at(0).toMap().value(u"folder"_s).toUrl();
        QCOMPARE(found.toLocalFile(), home());
        c->addExistingVault(found, u"wrong password"_s, key_);
        QTRY_VERIFY_WITH_TIMEOUT(!c->isBusy() && !c->error().isEmpty(), 20000);
        QCOMPARE(c->status(), VaultController::Setup);
        c->addExistingVault(found, password, key_.toLower());
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        QTRY_COMPARE_WITH_TIMEOUT(c->entries()->rowCount(), 1, 20000);
        QVERIFY(c->recoveryKey().isEmpty());
        QVERIFY(QFile::exists(home() + u"/vault.meta"_s)); // the failed attempt removed nothing
        QVERIFY(c->foundVaults().isEmpty());
        QCOMPARE(c->vaults().at(0).toMap().value(u"name"_s).toString(), u"Home"_s);
    }

    // A vault in a folder that Android only gives access to as documents.
    void documentFolder()
    {
        const auto settings = [] {
            QVariantMap all;
            QSettings s;
            for (const QString& k : s.allKeys()) all.insert(k, s.value(k));
            return all;
        }();
        const auto secrets = wallet;
        QSettings().clear();
        wallet.clear();
        auto docs = std::make_shared<TestDocuments>();
        docs->copyFrom(QDir(home()));
        const QString address = u"content://files/tree/primary%3ADocuments%2FHome"_s;
        VaultController::openDocuments = [&](const QString& a) { return a == address ? docs : nullptr; };
        VaultController::keepDocuments = [](const QString&) { return QString(); };
        const auto entries = [&] {
            int n = 0;
            for (const auto& f : std::as_const(docs->files)) n += !f.isFolder && !f.folder.isEmpty();
            return n;
        };
        {
            auto c = make();
            c->addExistingVault(QUrl(address), password, key_);
            QVERIFY(!c->error().isEmpty() && !c->isBusy()); // without permission to write
            VaultController::keepDocuments = [](const QString& a) { return a; };
            c->addExistingVault(QUrl(address), password, key_);
            QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
            QTRY_COMPARE_WITH_TIMEOUT(c->entries()->rowCount(), 1, 20000);
            idle(*c);
            const int before = entries();
            std::unique_ptr<EntryEditor> e(c->newEntry());
            e->setTitle(u"From the phone"_s);
            QVERIFY(e->save());
            QTRY_COMPARE_WITH_TIMEOUT(entries(), before + 1, 20000);
            idle(*c);
        }
        QVERIFY(!VaultController::fillList().contains("content:"));
        // After a restart, and with another device's change.
        {
            auto c = make();
            QCOMPARE(c->status(), VaultController::Locked);
            c->unlock(password);
            QTRY_COMPARE_WITH_TIMEOUT(c->entries()->rowCount(), 2, 20000);
            idle(*c);
            docs->reachable = false;
            c->sync();
            QTRY_VERIFY_WITH_TIMEOUT(!c->error().isEmpty(), 20000);
            QCOMPARE(c->entries()->rowCount(), 2); // the copy on this device still works
            docs->reachable = true;
            idle(*c);
        }
        VaultController::openDocuments = nullptr;
        VaultController::keepDocuments = nullptr;
        QSettings s;
        s.clear();
        for (auto it = settings.begin(); it != settings.end(); ++it) s.setValue(it.key(), it.value());
        wallet = secrets;
    }

    // The same through the library's own functions, to look at each failure.
    void documentFailures()
    {
        QTemporaryDir dir;
        auto docs = std::make_shared<TestDocuments>();
        pmx::Storage storage;
        QCOMPARE(createDocumentStorage(nullptr, pmx::out(storage)), PM_ERR_STORAGE);
        QCOMPARE(createDocumentStorage(docs, pmx::out(storage)), PM_OK);
        const auto config = [&](const QByteArray& data) { return pm_config{sizeof(pm_config), str(data), {nullptr, 0}}; };
        const QByteArray one = dir.filePath(u"one"_s).toUtf8(), two = dir.filePath(u"two"_s).toUtf8();
        pmx::Secret pw, key;
        const QByteArray text = "a test password";
        QCOMPARE(pm_secret_create({reinterpret_cast<const uint8_t*>(text.constData()), size_t(text.size())}, pmx::out(pw)), PM_OK);
        pmx::Vault vault, other;
        const pm_config first = config(one), second = config(two);
        docs->renames = true; // "vault.meta (1)" would never be found again
        QVERIFY(pm_vault_create(&first, storage.get(), str("Docs"), pw.get(), pmx::out(key), pmx::out(vault)) != PM_OK);
        QVERIFY(docs->files.isEmpty());
        docs->renames = false;
        QVERIFY(QDir(QString::fromUtf8(one)).removeRecursively());
        QCOMPARE(pm_vault_open(&second, storage.get(), pmx::out(other)), PM_ERR_NOT_FOUND);
        QCOMPARE(pm_vault_create(&first, storage.get(), str("Docs"), pw.get(), pmx::out(key), pmx::out(vault)), PM_OK);
        QCOMPARE(pm_vault_open(&second, storage.get(), pmx::out(other)), PM_OK);
        QCOMPARE(pm_vault_unlock(other.get(), pw.get(), key.get()), PM_OK);
        const auto sync = [](pmx::Vault& v, size_t* warnings = nullptr) {
            pm_changes* changes = nullptr;
            const pm_status status = pm_vault_sync(v.get(), &changes);
            if (warnings) *warnings = changes ? pm_changes_warning_count(changes) : 0;
            pm_changes_free(changes);
            return status;
        };
        const auto name = [](pmx::Vault& v) {
            pmx::Secret s;
            pm_vault_get_name(v.get(), pmx::out(s));
            return pmx::toQString(s.get());
        };

        // vault.meta is always whole, or can be repaired, wherever a write is cut off.
        for (int cut = 1; cut <= 2; ++cut) {
            const QByteArray wanted = "Name " + QByteArray::number(cut);
            QCOMPARE(pm_vault_set_name(vault.get(), str(wanted)), PM_OK);
            docs->writesUntilCut = cut; // the copy, and then the file itself
            QVERIFY(sync(vault) != PM_OK);
            docs->writesUntilCut = -1;
            QCOMPARE(sync(other), PM_OK);
            if (cut == 2)
                QCOMPARE(name(other), QString::fromUtf8(wanted)); // from the copy
            QCOMPARE(sync(vault), PM_OK);
            QCOMPARE(sync(other), PM_OK);
            QCOMPARE(name(other), QString::fromUtf8(wanted));
            QVERIFY(docs->find(u"vault.meta.new"_s).isEmpty());
        }

        pmx::Entry e;
        QCOMPARE(pm_entry_new(vault.get(), str("login"), pmx::out(e)), PM_OK);
        QCOMPARE(pm_entry_set_title(e.get(), str("Zebra")), PM_OK);
        QCOMPARE(pm_entry_save(e.get()), PM_OK);
        docs->writesUntilCut = 1;
        QVERIFY(sync(vault) != PM_OK);
        docs->writesUntilCut = -1;
        QCOMPARE(sync(vault), PM_OK);
        QCOMPARE(sync(other), PM_OK);

        // A folder that can't be listed right now isn't an empty one.
        size_t warnings = 0;
        docs->entriesReachable = false;
        QCOMPARE(sync(other), PM_ERR_OFFLINE);
        docs->entriesReachable = true;
        const int writes = docs->writes;
        QCOMPARE(sync(other, &warnings), PM_OK);
        QCOMPARE(warnings, size_t(0));
        QCOMPARE(docs->writes, writes);

        // Without times, changes of the same size are still noticed.
        docs->hasTimes = false;
        QCOMPARE(pm_entry_set_title(e.get(), str("Horse")), PM_OK);
        QCOMPARE(pm_entry_save(e.get()), PM_OK);
        QCOMPARE(sync(vault), PM_OK);
        QCOMPARE(sync(other), PM_OK);
        pmx::List list;
        QCOMPARE(pm_vault_list(other.get(), pmx::out(list)), PM_OK);
        pm_summary summary{};
        QCOMPARE(pm_list_count(list.get()), size_t(1));
        QCOMPARE(pm_list_get(list.get(), 0, &summary), PM_OK);
        QCOMPARE(pmx::toQString(summary.title), u"Horse"_s);
    }

    void savedFolders()
    {
        const auto savedFolder = [](const QString& replacement = {}) {
            QSettings s;
            const int count = s.beginReadArray(u"vaults"_s);
            s.setArrayIndex(0);
            const QString folder = s.value(u"folder"_s).toString();
            s.endArray();
            if (!replacement.isEmpty())
                s.setValue(u"vaults/1/folder"_s, replacement);
            return count > 0 ? folder : QString();
        };
        QCOMPARE(savedFolder(home()), u"Home"_s); // not the full path, which changes when iOS updates the app
        for (int i = 0; i < 2; ++i) { // first with the full path of an older version, then with the name
            auto c = make();
            QCOMPARE(c->status(), VaultController::Locked);
            c->unlock(password);
            QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
            QCOMPARE(c->entries()->rowCount(), 1);
            QVERIFY(c->foundVaults().isEmpty()); // it's known, however it was saved
            idle(*c);
            savedFolder(u"Home"_s);
        }
    }

    void severalVaults()
    {
        auto c = make();
        const auto id = [&](int i) { return c->vaults().at(i).toMap().value(u"vaultId"_s).toString(); };
        const auto is = [&](int i, const QString& what) { return c->vaults().at(i).toMap().value(what).toBool(); };
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        QVERIFY(is(0, u"main"_s) && is(0, u"open"_s) && is(0, u"current"_s));
        QCOMPARE(c->name(), u"Home"_s);

        // Adding one keeps the others open.
        c->addAnother();
        QVERIFY(c->isAdding());
        QCOMPARE(c->status(), VaultController::Unlocked);
        c->cancelAdding();
        QVERIFY(!c->isAdding());
        c->addAnother();
        c->addExistingVault(QUrl::fromLocalFile(home()), password, key_);
        QVERIFY(c->error().contains(u"already"));
        const QString otherPassword = u"a different password"_s;
        c->createVault(u"Home"_s, otherPassword); // the same name gets its own folder
        QTRY_VERIFY_WITH_TIMEOUT(!c->isAdding(), 20000);
        c->closeRecoveryKey();
        QVERIFY(QFile::exists(home() + u" 2/vault.meta"_s));
        QVERIFY(is(1, u"current"_s) && is(1, u"open"_s) && !is(1, u"main"_s));
        QCOMPARE(c->entries()->rowCount(), 0);
        c->addAnother();
        c->createVault(u"../a/b: *\u00e9?"_s, otherPassword); // can't escape the folder
        QTRY_VERIFY_WITH_TIMEOUT(!c->isAdding(), 20000);
        c->closeRecoveryKey();
        QCOMPARE(c->name(), u"../a/b: *\u00e9?"_s);
        QVERIFY(QFile::exists(VaultController::vaultsFolder() + u"/___a_b_ _\u00e9_/vault.meta"_s));
        c->addAnother();
        c->createVault(u"con"_s, otherPassword); // a name that Windows doesn't allow
        QTRY_VERIFY_WITH_TIMEOUT(!c->isAdding(), 20000);
        c->closeRecoveryKey();
        QVERIFY(QDir(VaultController::vaultsFolder() + u"/Vault con"_s).exists());
        QCOMPARE(c->vaults().size(), 4);
        idle(*c);

        // Items from all of them, with the vault each is from. Categories with the same name are shown as one.
        QCOMPARE(c->name(), u"con"_s);
        QVERIFY(c->saveCategory({}, u"Work"_s, {}));
        c->setCategory(c->categories().at(0).toMap()[u"categoryId"_s].toString());
        std::unique_ptr<EntryEditor> e(c->newEntry());
        e->setTitle(u"Zebra con"_s);
        e->setUrls({u"https://zebra.example"_s});
        e->addField(u"password"_s, u"from con"_s, true);
        QVERIFY(e->save());
        const QString inCon = e->entryId();
        c->selectVault(id(0));
        QCOMPARE(c->name(), u"Home"_s);
        QVERIFY(c->category().isEmpty());
        QVERIFY(c->saveCategory({}, u"work"_s, {}));
        c->setCategory(c->categories().at(0).toMap()[u"categoryId"_s].toString());
        e.reset(c->newEntry());
        e->setTitle(u"Zebra home"_s);
        QVERIFY(e->save());
        const QString inHome = e->entryId();
        const int atHome = c->entries()->rowCount();
        QCOMPARE(atHome, 1);
        c->selectVault(u"all"_s);
        QVERIFY(c->allVaults());
        QCOMPARE(c->categories().size(), 1);
        QCOMPARE(c->categories().at(0).toMap()[u"count"_s].toInt(), 2);
        c->setCategory(c->categories().at(0).toMap()[u"categoryId"_s].toString());
        const auto shown = [&] {
            QStringList out;
            for (int i = 0; i < c->entries()->rowCount(); ++i)
                out << c->entries()->index(i).data(EntryModel::TitleRole).toString() + u'@' + c->entries()->index(i).data(EntryModel::VaultRole).toString();
            return out.join(u',');
        };
        QCOMPARE(shown(), u"Zebra con@con,Zebra home@Home"_s);
        QVERIFY(!c->saveCategory({}, u"x"_s, {})); // which vault would it be for?
        e.reset(c->newEntry(id(3))); // gets the category that this vault has under that name
        QCOMPARE(e->vaultName(), u"con"_s);
        QCOMPARE(e->category(), c->categoriesOf(id(3)).at(0).toMap()[u"categoryId"_s].toString());
        c->setCategory({});
        c->setSearchText(u"zebra"_s);
        QCOMPARE(c->entries()->rowCount(), 2);
        c->setSearchText({});
        e.reset(c->openEntry(inCon));
        QVERIFY(e && e->vaultName() == u"con");
        // Moving one to another vault, and back.
        const int inAll = c->entries()->rowCount();
        QVERIFY(!c->moveEntry(inCon, id(3))); // it is there already
        c->clearError();
        QVERIFY(c->moveEntry(inCon, id(0)));
        QVERIFY(!c->openEntry(inCon));
        c->clearError();
        const QString moved = id(0) + u'/' + inCon.section(u'/', 1);
        e.reset(c->openEntry(moved));
        QVERIFY(e && e->vaultName() == u"Home");
        QCOMPARE(e->category(), c->categoriesOf(id(0)).at(0).toMap()[u"categoryId"_s].toString());
        QCOMPARE(c->entries()->rowCount(), inAll);
        QVERIFY(c->moveEntry(moved, id(3)));
        QCOMPARE(c->entries()->rowCount(), inAll);
        e.reset(c->openEntry(inCon));
        QVERIFY(e && c->error().isEmpty());
        // Filling in works from every open vault, whichever is shown.
        c->selectVault(id(0));
        const auto found = c->loginsFor(u"https://zebra.example"_s);
        QVERIFY(found && found->size() == 1);
        QCOMPARE(c->loginValues(found->at(0).toMap()[u"entry"_s].toString())[u"password"_s].toString(), u"from con"_s);
        QCOMPARE(c->searchLogins(u"zebra"_s).size(), 2);

        // The main vault's password opens them all, though theirs is another.
        c->selectVault(u"all"_s);
        idle(*c);
        c->lock();
        QCOMPARE(c->status(), VaultController::Locked);
        QCOMPARE(c->name(), u"Home"_s);
        QVERIFY(!is(0, u"open"_s) && !is(3, u"open"_s) && !c->openEntry(inCon));
        QVERIFY(!e->save());
        c->clearError();
        e.reset();
        c.reset();
        c = make();
        c->unlock(otherPassword);
        idle(*c);
        QCOMPARE(c->status(), VaultController::Locked);
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        idle(*c);
        for (int i = 0; i < 4; ++i)
            QVERIFY(is(i, u"open"_s));
        QVERIFY(c->allVaults()); // what was shown is remembered
        QVERIFY(c->error().isEmpty());

        // And so does autofill on an iPhone.
        c->sync();
        idle(*c);
        const QTemporaryDir fillDir;
        FillVaults fill(VaultController::fillList(), VaultController::vaultsFolder(), fillDir.path());
        QCOMPARE(fill.unlock(password, wallet.value(fill.secretKeyName())), PM_OK);
        QCOMPARE(fill.find(u"https://zebra.example"_s).value(0).vaultName, u"con"_s);

        // So does a fingerprint.
        c->setSystemUnlockEnabled(true);
        c->lock();
        QVERIFY(c->systemUnlockReady());
        c->unlockWithSystem();
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        idle(*c);
        QVERIFY(is(1, u"open"_s) && is(2, u"open"_s) && is(3, u"open"_s));
        c->setSystemUnlockEnabled(false);

        // Another main vault: it can open the others now, and the old one can't.
        c->setMainVault(id(1));
        idle(*c);
        QVERIFY(is(1, u"main"_s) && !is(0, u"main"_s));
        c->lock();
        QCOMPARE(c->name(), u"Home"_s);
        QVERIFY(is(1, u"current"_s));
        QSignalSpy needsPassword(c.get(), &VaultController::vaultLocked);
        c->selectVault(id(0)); // while locked, one can be unlocked on its own
        QVERIFY(is(0, u"current"_s));
        QVERIFY(needsPassword.isEmpty());
        c->setSystemUnlockEnabled(true);
        QVERIFY(!c->systemUnlockReady()); // a fingerprint never opens a different vault
        c->setSystemUnlockEnabled(false);
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        idle(*c);
        QVERIFY(is(0, u"open"_s) && !is(1, u"open"_s) && !is(2, u"open"_s));
        c->selectVault(id(1));
        QCOMPARE(needsPassword.size(), 1);
        QVERIFY(is(0, u"current"_s)); // nothing changes until it is unlocked
        c->unlockVault(id(1), u"wrong password!"_s);
        idle(*c);
        QVERIFY(!c->error().isEmpty() && !is(1, u"open"_s));
        c->unlockVault(id(1), otherPassword);
        QTRY_VERIFY_WITH_TIMEOUT(is(1, u"open"_s), 20000);
        idle(*c);
        QVERIFY(is(2, u"open"_s) && is(3, u"open"_s)); // it was the main vault, so the rest came with it
        QVERIFY(c->error().isEmpty());

        // At most ten.
        while (c->vaults().size() < VaultController::maxVaults) {
            c->addAnother();
            c->createVault(u"More"_s, otherPassword);
            QTRY_VERIFY_WITH_TIMEOUT(!c->isAdding(), 20000);
            c->closeRecoveryKey();
        }
        QVERIFY(!c->canAddVault());
        c->addAnother();
        QVERIFY(!c->isAdding() && c->error().contains(u"10"));
        c->clearError();
        c->setMainVault(id(0));
        c->selectVault(id(0));
        for (const auto& ref : {inHome})
            c->trashEntry(ref);
        c->emptyTrash();
        c->removeCategory(c->categories().at(0).toMap()[u"categoryId"_s].toString());
        idle(*c);
    }

    void importEnpass()
    {
        auto c = make();
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        QTemporaryDir dir;
        const QUrl url = QUrl::fromLocalFile(dir.filePath(u"export.json"_s));
        const auto put = [&](const QByteArray& json) {
            QFile f(url.toLocalFile());
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write(json);
        };
        QSignalSpy ready(c.get(), &VaultController::importReady), done(c.get(), &VaultController::importDone);
        put("not json");
        c->readImport(url);
        QVERIFY(c->error().contains(u"Enpass"));
        put(R"({"items":[{"title":"Shop","fields":[{"type":"username","value":"me"},{"type":"password","value":"pw"}]},
                         {"title":"Old","trashed":1,"fields":[]}]})");
        c->readImport(url);
        QCOMPARE(ready.count(), 1);
        QCOMPARE(ready.first().first().toMap().value(u"trashed"_s).toInt(), 1);
        const int before = c->entries()->rowCount();
        c->runImport(false, false);
        QTRY_COMPARE_WITH_TIMEOUT(done.count(), 1, 20000);
        QCOMPARE(c->entries()->rowCount(), before + 1);
        c->readImport(url); // a second time: recognized
        QCOMPARE(ready.last().first().toMap().value(u"duplicates"_s).toInt(), 1);
        c->runImport(false, false);
        QTRY_COMPARE_WITH_TIMEOUT(done.count(), 2, 20000);
        QCOMPARE(c->entries()->rowCount(), before + 1);
        QVERIFY(c->deleteImportFile());
        QVERIFY(!QFile::exists(url.toLocalFile()));
        for (int i = c->entries()->rowCount() - 1; i >= 0; --i)
            if (c->entries()->index(i).data(EntryModel::TitleRole) == u"Shop"_s)
                c->trashEntry(c->entries()->index(i).data(EntryModel::IdRole).toString());
        idle(*c);
    }

    void browser()
    {
        auto c = make();
        BrowserBridge bridge(c.get());
        QTemporaryDir dir;
        const QString path = dir.filePath(u"socket"_s);
        QVERIFY(bridge.listen(path));
        BrowserBridge second(c.get());
        QVERIFY(!second.listen(path)); // never takes over from a running app
        QLocalSocket socket;
        socket.connectToServer(path);
        QVERIFY(socket.waitForConnected());
        QByteArray data;
        int id = 0;
        const auto send = [&](QJsonObject m) {
            m[u"id"_s] = ++id;
            const QByteArray json = QJsonDocument(m).toJson();
            const auto size = static_cast<quint32>(json.size());
            socket.write(reinterpret_cast<const char*>(&size), 4);
            socket.write(json);
            socket.flush();
        };
        const auto receive = [&] {
            quint32 size = 0;
            for (int i = 0; i < 2000; ++i) {
                QTest::qWait(5);
                data += socket.readAll();
                if (data.size() >= 4) std::memcpy(&size, data.constData(), 4);
                if (size > 0 && data.size() >= 4 + static_cast<qsizetype>(size)) break;
            }
            const QJsonObject o = QJsonDocument::fromJson(data.mid(4, size)).object();
            data.remove(0, 4 + static_cast<qsizetype>(size));
            return o;
        };
        const auto kind = [&] { return bridge.question().value(u"kind"_s).toString(); };
        const QString site = u"https://shop.example"_s;
        const QJsonObject logins{{u"action"_s, u"logins"_s}, {u"origin"_s, site}};
        send(logins);
        QCOMPARE(receive()[u"error"_s].toString(), u"locked"_s);
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        std::unique_ptr<EntryEditor> e(c->newEntry());
        e->setTitle(u"Shop"_s); e->setUsernames({u"me"_s}); e->setUrls({site}); e->addField(u"password"_s, u"pw"_s, true);
        QVERIFY(e->save());

        send(logins);
        QTRY_COMPARE(kind(), u"connect"_s);
        bridge.deny();
        QCOMPARE(receive()[u"error"_s].toString(), u"denied"_s);
        send(logins);
        QTRY_COMPARE(kind(), u"connect"_s);
        bridge.allow();
        QCOMPARE(receive()[u"logins"_s].toArray().size(), 1);
        send({{u"action"_s, u"fill"_s}, {u"origin"_s, site}, {u"entry"_s, e->entryId()}});
        QCOMPARE(receive()[u"password"_s].toString(), u"pw"_s);
        send({{u"action"_s, u"fill"_s}, {u"origin"_s, u"https://evil.example"_s}, {u"entry"_s, e->entryId()}});
        QVERIFY(!receive().contains(u"password"_s));

        QJsonObject create{{u"action"_s, u"passkeyCreate"_s}, {u"origin"_s, site}, {u"rpId"_s, u"shop.example"_s}, {u"challenge"_s, u"AAEC"_s},
                           {u"userId"_s, u"BQ"_s}, {u"userName"_s, u"me"_s}, {u"algorithms"_s, QJsonArray{-257}}, {u"userVerification"_s, u"required"_s}};
        send(create);
        QCOMPARE(receive()[u"error"_s].toString(), u"fallback"_s); // an algorithm we don't have
        create[u"algorithms"_s] = QJsonArray{-257, -7};
        send(create);
        QTRY_COMPARE(kind(), u"create"_s);
        QCOMPARE(bridge.question().value(u"verify"_s).toString(), u"password"_s);
        bridge.allow(e->entryId(), u"wrong"_s);
        QCOMPARE(receive()[u"error"_s].toString(), u"denied"_s);
        send(create);
        QTRY_COMPARE(kind(), u"create"_s);
        bridge.allow(e->entryId(), password);
        const QJsonObject made = receive();
        QVERIFY(!made[u"attestationObject"_s].toString().isEmpty());
        QJsonObject get{{u"action"_s, u"passkeyGet"_s}, {u"origin"_s, site}, {u"rpId"_s, u"shop.example"_s}, {u"challenge"_s, u"AAEC"_s},
                        {u"credentials"_s, QJsonArray{made[u"credentialId"_s]}}, {u"userVerification"_s, u"discouraged"_s}};
        send(get);
        QTRY_COMPARE(kind(), u"get"_s);
        bridge.allow(bridge.question().value(u"entries"_s).toList().first().toMap().value(u"entry"_s).toString());
        const QJsonObject login = receive();
        QVERIFY(!login[u"signature"_s].toString().isEmpty());
        QCOMPARE(login[u"userId"_s].toString(), u"BQ"_s);
        create[u"credentials"_s] = QJsonArray{made[u"credentialId"_s]};
        send(create);
        QCOMPARE(receive()[u"error"_s].toString(), u"exists"_s);
        create[u"credentials"_s] = QJsonArray{};
        create[u"origin"_s] = u"https://shop.co.uk"_s;
        create[u"rpId"_s] = u"co.uk"_s; // shared by many owners
        send(create);
        QCOMPARE(receive()[u"error"_s].toString(), u"fallback"_s);

        c->trashEntry(e->entryId());
        c->lock(); // ends the permission too
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        send(logins);
        QTRY_COMPARE(kind(), u"connect"_s);
        idle(*c);
    }

    // Passkeys for other apps on Android. The requests are as websites make them.
    void systemPasskeys()
    {
        auto c = make();
        const QByteArray create = R"({"rp":{"id":"bank.example","name":"Bank"},"user":{"id":"BQ","name":"me","displayName":"Me"},
            "challenge":"AAEC","pubKeyCredParams":[{"type":"public-key","alg":-257},{"type":"public-key","alg":-7}],
            "authenticatorSelection":{"userVerification":"required"},"extensions":{"credProps":true}})";
        const QByteArray get = R"({"rpId":"bank.example","challenge":"AAEC","allowCredentials":[],"userVerification":"preferred"})";
        const PasskeyCaller browser{u"https://login.bank.example"_s};
        using Q = PasskeyQuestion;
        const auto problem = [&](bool creating, const QByteArray& r, const PasskeyCaller& who) { return askPasskey(c.get(), creating, r, who).problem; };
        QCOMPARE(problem(true, create, browser), Q::Locked);
        QVERIFY(answerPasskey(c.get(), true, create, browser, {}, true).isEmpty());
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        const int before = c->entries()->rowCount();

        QCOMPARE(passkeySite(true, create), u"bank.example"_s);
        QCOMPARE(passkeySite(false, get), u"bank.example"_s);
        const auto q = askPasskey(c.get(), true, create, browser);
        QCOMPARE(q.problem, Q::None);
        QVERIFY(q.site == u"bank.example" && q.user == u"me" && q.mustVerify && q.entries.isEmpty());
        QCOMPARE(problem(false, get, browser), Q::NotFound);
        QVERIFY(answerPasskey(c.get(), true, create, browser, {}, false).isEmpty()); // the website wanted a fingerprint
        QCOMPARE(problem(true, create, {u"https://bank.example.evil.net"_s}), Q::Invalid);
        QCOMPARE(problem(true, QByteArray(create).replace("-7", "-8"), browser), Q::Invalid);
        QCOMPARE(problem(true, QByteArray(create).replace("bank.example", "co.uk"), {u"https://bank.co.uk"_s}), Q::Invalid);
        for (const QByteArray bad : {"", "[]", "{}", "{\"rpId\":\"bank.example\"}", "nonsense"})
            QCOMPARE(problem(false, bad, browser), Q::Invalid);

        const auto parse = [](const QByteArray& json) { return QJsonDocument::fromJson(json).object(); };
        const QJsonObject made = parse(answerPasskey(c.get(), true, create, browser, {}, true));
        const QString id = made[u"id"_s].toString();
        QVERIFY(!id.isEmpty() && made[u"rawId"_s] == id && made[u"type"_s] == u"public-key"_s);
        QVERIFY(made[u"clientExtensionResults"_s][u"credProps"_s][u"rk"_s].toBool());
        for (const auto& part : {u"clientDataJSON"_s, u"attestationObject"_s, u"publicKey"_s, u"authenticatorData"_s})
            QVERIFY(!made[u"response"_s][part].toString().isEmpty());
        QCOMPARE(c->entries()->rowCount(), before + 1);

        // The same user again: it belongs with the login that is there now.
        const auto again = askPasskey(c.get(), true, create, browser);
        QCOMPARE(again.entries.size(), 1);
        const QString entry = again.entries.first().toMap()[u"entry"_s].toString();
        QByteArray excluding = create;
        excluding.replace("\"challenge\"", "\"excludeCredentials\":[{\"type\":\"public-key\",\"id\":\"" + id.toLatin1() + "\"}],\"challenge\"");
        QCOMPARE(problem(true, excluding, browser), Q::Exists);
        const auto named = [&](const QByteArray& wanted) { return QByteArray(get).replace("[]", "[{\"type\":\"public-key\",\"id\":\"" + wanted + "\"}]"); };
        QCOMPARE(problem(false, named("AAAA"), browser), Q::NotFound);
        QCOMPARE(problem(false, named("!!"), browser), Q::Invalid); // and not "any passkey"

        const auto clientData = [](const QJsonObject& o) { return QByteArray::fromBase64(o[u"response"_s][u"clientDataJSON"_s].toString().toLatin1(), QByteArray::Base64UrlEncoding); };
        const QJsonObject login = parse(answerPasskey(c.get(), false, named(id.toLatin1()), browser, entry, false));
        QVERIFY(login[u"id"_s] == id && login[u"response"_s][u"userHandle"_s] == u"BQ"_s && !login[u"response"_s][u"signature"_s].toString().isEmpty());
        QVERIFY(clientData(login).contains("\"origin\":\"https://login.bank.example\""));
        QVERIFY(answerPasskey(c.get(), false, get, browser, {}, true).isEmpty());
        QVERIFY(answerPasskey(c.get(), false, get, browser, entry + u'0', true).isEmpty()); // one that wasn't offered
        QCOMPARE(clientData(parse(answerPasskey(c.get(), false, get, {browser.origin, false, QByteArray(32, 'h')}, entry, true))), "{}");
        QVERIFY(answerPasskey(c.get(), false, get, {browser.origin, false, QByteArray(31, 'h')}, entry, true).isEmpty());

        // An app, which the website has to allow.
        const QString app = appOrigin(QByteArray(32, '\xff'));
        QCOMPARE(app, u"android:apk-key-hash:"_s + QString(42, u'_') + u'8');
        QVERIFY(appOrigin("short").isEmpty());
        QCOMPARE(problem(false, get, {app}), Q::Invalid);
        QVERIFY(answerPasskey(c.get(), false, get, {app}, entry, true).isEmpty());
        QVERIFY(clientData(parse(answerPasskey(c.get(), false, get, {app, true}, entry, true))).contains(app.toUtf8()));
        QCOMPARE(problem(false, get, {{}, true}), Q::Invalid);

        c->trashEntry(entry);
        QCOMPARE(problem(false, get, browser), Q::NotFound);
        idle(*c);
    }

    void appsNeedTheWebsite()
    {
        const QByteArray cert(32, '\xab'), other(32, '\x01');
        const QString package = u"example.bank.app"_s;
        const QByteArray prints = QByteArray("AB:").repeated(31) + "AB";
        const QByteArray good = QByteArray(R"([{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"web","site":"x.example"}},
            {"relation":["delegate_permission/common.handle_all_urls","delegate_permission/common.get_login_creds"],
             "target":{"namespace":"android_app","package_name":"example.bank.app","sha256_cert_fingerprints":["PRINTS"]}}])").replace("PRINTS", prints);
        QVERIFY(assetLinksAllow(good, package, {cert}));
        QVERIFY(assetLinksAllow(good, package, {other, cert}));
        QVERIFY(!assetLinksAllow(good, package, {other}));
        QVERIFY(!assetLinksAllow(good, package, {}));
        QVERIFY(!assetLinksAllow(good, package, {cert.first(31)}));
        QVERIFY(!assetLinksAllow(good, u"example.bank"_s, {cert}));
        QVERIFY(!assetLinksAllow(good, {}, {cert}));
        QVERIFY(!assetLinksAllow(QByteArray(good).replace("get_login_creds", "something_else"), package, {cert}));
        QVERIFY(!assetLinksAllow(QByteArray(good).replace("android_app", "web"), package, {cert}));
        QVERIFY(!assetLinksAllow(good.first(good.size() - 1), package, {cert}));
        QVERIFY(!assetLinksAllow("", package, {cert}));

        QCOMPARE(assetLinksAddress(u"bank.example"_s), QUrl(u"https://bank.example/.well-known/assetlinks.json"_s));
        for (const auto& bad : {u""_s, u"localhost"_s, u"127.0.0.1"_s, u"bank.example:80"_s, u"bank.example/x"_s, u"a@bank.example"_s,
                                u"bank.example#"_s, u".example"_s, u"example."_s, u"BANK.example"_s})
            QVERIFY2(assetLinksAddress(bad).isEmpty(), qPrintable(bad));

        QByteArray reply;
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost));
        connect(&server, &QTcpServer::newConnection, this, [&] {
            auto* s = server.nextPendingConnection();
            connect(s, &QTcpSocket::disconnected, s, &QObject::deleteLater);
            connect(s, &QTcpSocket::readyRead, s, [&, s] { s->readAll(); s->write(reply); s->disconnectFromHost(); });
        });
        QNetworkAccessManager network;
        const QUrl address(u"http://127.0.0.1:%1/list"_s.arg(server.serverPort()));
        const auto allowed = [&](const QUrl& from) {
            int result = -1;
            appMayGetLogins(&network, from, package, {cert}, [&](bool ok) { result = ok; });
            if (result != -1) return -2; // must be later
            for (int i = 0; i < 1000 && result == -1; ++i) QTest::qWait(10);
            return result;
        };
        const auto http = [](const QByteArray& status, const QByteArray& body, const QByteArray& more = {}) {
            return "HTTP/1.1 " + status + "\r\nConnection: close\r\n" + more + "Content-Length: " + QByteArray::number(body.size()) + "\r\n\r\n" + body;
        };
        reply = http("200 OK", good);
        QCOMPARE(allowed(address), 1);
        reply = http("404 Not Found", good);
        QCOMPARE(allowed(address), 0);
        reply = http("302 Found", good, "Location: /elsewhere\r\n");
        QCOMPARE(allowed(address), 0);
        reply = http("200 OK", good + QByteArray(2 * 1024 * 1024, ' ')); // far too big
        QCOMPARE(allowed(address), 0);
        server.close();
        QCOMPARE(allowed(address), 0);
        QCOMPARE(allowed(QUrl()), 0);
    }

    void editHistoryAndTrash()
    {
        auto c = make();
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        const int before = c->entries()->rowCount();
        std::unique_ptr<EntryEditor> e(c->newEntry());
        QVERIFY(e->isNew() && !e->isModified());
        e->setTitle(u"First"_s);
        QVERIFY(e->isModified());
        e->setTags({u"work"_s});
        e->addField(u"password"_s, u"old"_s, true);
        e->addField(u"note"_s, u"text"_s, false);
        QVERIFY(!e->addOtp(u"not a key!"_s));
        QVERIFY(e->save());
        QVERIFY(!e->isNew() && !e->isModified());
        const QString id = e->entryId();
        const auto field = [&](int i) { return e->fields().at(i).toMap().value(u"fieldId"_s).toString(); };
        const auto note = field(1);
        e->setTitle(u"Second"_s);
        e->setValue(field(0), u"new"_s);
        e->removeField(note);
        QVERIFY(e->save());

        e.reset(c->openEntry(id));
        QVERIFY(e);
        QCOMPARE(e->title(), u"Second"_s);
        QCOMPARE(e->tags(), QStringList{u"work"_s});
        QCOMPARE(e->fields().size(), 1);
        QCOMPARE(e->value(field(0)), u"new"_s);
        QCOMPARE(e->history().size(), 1);
        e->restoreHistory(0);
        QCOMPARE(e->title(), u"First"_s);
        QCOMPARE(e->value(field(0)), u"old"_s);
        QCOMPARE(e->fields().size(), 2);
        QVERIFY(e->save());
        QCOMPARE(c->entries()->rowCount(), before + 1);

        c->trashEntry(id);
        QCOMPARE(c->entries()->rowCount(), before);
        c->restoreEntry(id);
        QCOMPARE(c->entries()->rowCount(), before + 1);
        c->trashEntry(id);
        c->emptyTrash();
        c->restoreEntry(id); // too late
        QCOMPARE(c->entries()->rowCount(), before);
        c->clearError();
        QVERIFY(c->error().isEmpty());
        QVERIFY(!c->openEntry(u"00000000000000000000000000000000"_s));
        idle(*c);
    }

    // Reads the names from the QML files, so that new ones are checked too.
    void icons()
    {
        static const QRegularExpression icon(u"(?:icon\\.name|source): ([^\\n;]*)"_s), name(u"\"([a-z]+(?:-[a-z]+)*)\""_s);
        QSet<QString> names;
        const auto files = QDir(QStringLiteral(PM_QML_DIR)).entryInfoList({u"*.qml"_s});
        for (const auto& info : files) {
            QFile f(info.filePath());
            QVERIFY(f.open(QIODevice::ReadOnly));
            const QString text = QString::fromUtf8(f.readAll());
            for (auto line = icon.globalMatch(text); line.hasNext();)
                for (auto n = name.globalMatch(line.next().captured(1)); n.hasNext();)
                    names << n.next().captured(1);
        }
        QVERIFY(names.size() > 20);
#ifdef Q_OS_LINUX // there, icons come from the desktop, which isn't running in tests
        const QString root = u"/usr/share/icons"_s;
        if (!QFile::exists(root + u"/breeze/index.theme"_s))
            QSKIP("The Breeze icons aren't installed");
        QIcon::setThemeSearchPaths({root});
        QIcon::setFallbackThemeName(u"breeze"_s);
#endif
        QStringList missing;
        for (const QString& n : std::as_const(names))
            if (QIcon::fromTheme(n).pixmap(22, 22).isNull())
                missing << n;
        QVERIFY2(missing.isEmpty(), qPrintable(u"theme '%1', fallback '%2', in %3, formats %4: "_s
            .arg(QIcon::themeName(), QIcon::fallbackThemeName(), QIcon::themeSearchPaths().join(u','),
                 QString::fromLatin1(QImageReader::supportedImageFormats().join(','))) + missing.join(u' ')));
    }

    void clipboard()
    {
        auto* board = QGuiApplication::clipboard();
        {
            Clipboard c;
            c.copySecret(u"hunter2"_s);
            QCOMPARE(board->text(), u"hunter2"_s);
            // Asks KDE's clipboard history not to keep it.
            QCOMPARE(board->mimeData()->data(u"x-kde-passwordManagerHint"_s), QByteArray("secret"));
            c.clearSecret();
            QVERIFY(board->text().isEmpty());
            c.copySecret(u"hunter2"_s);
            board->setText(u"something else"_s);
            c.clearSecret(); // the user copied something since: leave it
            QCOMPARE(board->text(), u"something else"_s);
            c.copy(u"adam"_s);
            c.clearSecret();
            QCOMPARE(board->text(), u"adam"_s);
            c.copySecret(u"hunter2"_s);
        }
        QVERIFY(board->text() != u"hunter2"_s); // not left behind when the app closes
    }

    void generators()
    {
        auto c = make();
        const QString plain = c->generate({{u"length"_s, 24}, {u"lower"_s, true}, {u"upper"_s, true}, {u"digits"_s, true}, {u"symbols"_s, false}})[u"password"_s].toString();
        QCOMPARE(plain.size(), 24);
        QVERIFY(std::all_of(plain.begin(), plain.end(), [](QChar x) { return x.isLetterOrNumber(); }));
        QCOMPARE(c->generate({{u"length"_s, 40}, {u"lower"_s, true}, {u"upper"_s, true}, {u"digits"_s, true}, {u"symbols"_s, true}})[u"password"_s].toString().size(), 40);
        QVERIFY(c->generate({{u"length"_s, 24}, {u"lower"_s, true}, {u"upper"_s, true}, {u"digits"_s, true}, {u"symbols"_s, true}})[u"password"_s].toString() != c->generate({{u"length"_s, 24}, {u"lower"_s, true}, {u"upper"_s, true}, {u"digits"_s, true}, {u"symbols"_s, true}})[u"password"_s].toString());
        QVERIFY(!c->generatePassphrase(6).isEmpty());
    }

#ifdef Q_OS_WIN
    void windowsStore()
    {
        const auto store = createSecretStore();
        QString error = u"-"_s;
        QByteArray value;
        const QByteArray secret("a\0b", 3);
        store->write(u"test"_s, secret, [&](const QString& e) { error = e; });
        QTRY_COMPARE(error, QString());
        store->read(u"test"_s, [&](const QByteArray& v, const QString& e) { value = v; error = e; });
        QTRY_COMPARE(value, secret);
        const QDir dir(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + u"/secrets"_s);
        QFile file(dir.filePath(u"test"_s));
        QVERIFY(file.open(QIODevice::ReadOnly));
        QVERIFY(!file.readAll().contains(secret));
        file.close();
        QVERIFY(QFile::copy(dir.filePath(u"test"_s), dir.filePath(u"other"_s)));
        store->read(u"other"_s, [&](const QByteArray& v, const QString& e) { value = v; error = e; });
        QTRY_VERIFY(!error.isEmpty()); // swapped files don't open
        QVERIFY(value.isEmpty());
        store->read(u"missing"_s, [&](const QByteArray&, const QString& e) { error = e + u"!"_s; });
        QTRY_VERIFY(error.size() > 1 && error.endsWith(u'!'));
        store->remove(u"test"_s);
        QVERIFY(!QFile::exists(dir.filePath(u"test"_s)));
        createSystemAuth()->canSign(); // whatever the answer, asking has to work
    }
#endif

    // Requests from Windows, which come in through a program of ours.
    void passkeysFromWindows()
    {
        auto c = make();
        BrowserBridge bridge(c.get());
        const QTemporaryDir dir;
        const QString path = dir.filePath(u"socket"_s);
        std::atomic<bool> cancel = false;
        std::atomic<int> starts = 0;
        // On its own thread, as in that program. `meanwhile` is what the user does.
        const auto run = [&](const PasskeyAsk& ask, const std::function<void()>& meanwhile, int timeout = 60000) {
            PasskeyAnswer answer;
            std::atomic<bool> done = false;
            std::thread t([&] {
                answer = askApp(ask, path, [&] {
                    ++starts;
                    QMetaObject::invokeMethod(&bridge, [&] { bridge.listen(path); }, Qt::QueuedConnection);
                }, [&] { return cancel.load(); }, timeout);
                done = true;
            });
            meanwhile();
            for (int i = 0; i < 12000 && !done; ++i)
                QTest::qWait(5);
            if (!done)
                cancel = true; // or it would wait on
            t.join();
            return answer;
        };
        const auto kind = [&] { return bridge.question().value(u"kind"_s).toString(); };
        const auto entry = [&] { return bridge.question().value(u"entries"_s).toList().value(0).toMap().value(u"entry"_s).toString(); };
        const QByteArray hash(32, 'h');
        PasskeyAsk create;
        create.creating = true;
        create.site = u"ibis.example"_s;
        create.clientDataHash = hash;
        create.userId = "user-1";
        create.userName = u"eve"_s;

        // The app isn't running yet, and then the vault is locked.
        int shown = 0;
        connect(&bridge, &BrowserBridge::showWindow, this, [&] { ++shown; });
        const auto made = run(create, [&] {
            QTRY_VERIFY_WITH_TIMEOUT(shown > 0, 20000);
            QVERIFY(bridge.question().isEmpty());
            c->unlock(password);
            QTRY_COMPARE_WITH_TIMEOUT(kind(), u"create"_s, 30000); // not "connect": no browser asks
            QCOMPARE(bridge.question().value(u"site"_s).toString(), u"ibis.example"_s);
            QCOMPARE(bridge.question().value(u"user"_s).toString(), u"eve"_s);
            bridge.allow();
        });
        QCOMPARE(starts.load(), 1);
        QCOMPARE(made.result, PasskeyAnswer::Done);
        QVERIFY(made.authenticatorData.contains(made.credentialId));

        PasskeyAsk get;
        get.site = create.site;
        get.clientDataHash = hash;
        get.mustVerify = true;
        const auto login = run(get, [&] {
            QTRY_COMPARE_WITH_TIMEOUT(kind(), u"get"_s, 20000);
            QCOMPARE(bridge.question().value(u"verify"_s).toString(), u"password"_s);
            bridge.allow(entry(), password);
        });
        QCOMPARE(login.result, PasskeyAnswer::Done);
        QVERIFY(login.credentialId == made.credentialId && login.userId == "user-1" && !login.signature.isEmpty());
        QCOMPARE(login.authenticatorData[32] & 5, 5); // present, and verified

        const auto refuse = [&] { QTRY_VERIFY_WITH_TIMEOUT(!kind().isEmpty(), 20000); bridge.deny(); };
        QCOMPARE(run(get, refuse).result, PasskeyAnswer::Denied);
        QCOMPARE(run(create, refuse).result, PasskeyAnswer::Denied);
        create.credentials = {made.credentialId};
        QCOMPARE(run(create, [] {}).result, PasskeyAnswer::Exists);
        get.credentials = {"another"};
        QCOMPARE(run(get, [] {}).result, PasskeyAnswer::NotFound);
        get.credentials.clear();

        // Windows gives up: the app stops asking.
        const auto stopped = run(get, [&] { QTRY_COMPARE_WITH_TIMEOUT(kind(), u"get"_s, 20000); cancel = true; });
        QCOMPARE(stopped.result, PasskeyAnswer::Failed);
        QTRY_VERIFY(bridge.question().isEmpty());
        cancel = false;

        // Nothing of this gets to the user.
        for (int i = 0; i < 5; ++i) {
            PasskeyAsk bad = i < 3 ? get : create;
            if (i == 0) bad.site.clear();
            if (i == 1) bad.clientDataHash = "short";
            if (i == 2) bad.site = u"co.uk"_s;
            if (i == 3) bad.es256 = false;
            if (i == 4) bad.userId.clear();
            const auto result = run(bad, [] {}).result;
            QVERIFY(result == PasskeyAnswer::Failed || result == PasskeyAnswer::NotFound);
            QVERIFY(bridge.question().isEmpty());
        }
        // The same without our checks, and that this way in is only for passkeys.
        QLocalSocket socket;
        socket.connectToServer(path);
        QVERIFY(socket.waitForConnected());
        const auto send = [&](const QJsonObject& m) {
            const QByteArray json = QJsonDocument(m).toJson();
            const auto size = static_cast<quint32>(json.size());
            socket.write(reinterpret_cast<const char*>(&size), 4);
            socket.write(json);
            socket.flush();
        };
        send({{u"id"_s, 1}, {u"system"_s, true}, {u"action"_s, u"passkeyGet"_s}, {u"origin"_s, u"https://ibis.example"_s},
              {u"rpId"_s, u"ibis.example"_s}, {u"clientDataHash"_s, u"AAEC"_s}});
        QTRY_VERIFY(socket.bytesAvailable() > 4);
        QVERIFY(socket.readAll().contains("fallback"));
        send({{u"id"_s, 2}, {u"system"_s, true}, {u"action"_s, u"logins"_s}, {u"origin"_s, u"https://ibis.example"_s}});
        QTRY_COMPARE(kind(), u"connect"_s);
        bridge.deny();
    }

    // Requests that a broken or hostile program could send.
    void browserMisuse()
    {
        auto c = make();
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        BrowserBridge bridge(c.get());
        QTemporaryDir dir;
        const QString path = dir.filePath(u"socket"_s);
        QVERIFY(bridge.listen(path));
#ifndef Q_OS_WIN
        const auto info = QFile::permissions(path);
        QVERIFY(!(info & (QFile::ReadGroup | QFile::WriteGroup | QFile::ReadOther | QFile::WriteOther)));
#endif
        const auto send = [](QLocalSocket& s, QByteArray json) {
            json.replace('\'', '"');
            const auto size = static_cast<quint32>(json.size());
            s.write(reinterpret_cast<const char*>(&size), 4);
            s.write(json);
            s.flush();
        };
        const auto error = [](QLocalSocket& s) {
            QByteArray data;
            for (int i = 0; i < 1000 && data.size() < 5; ++i) { QTest::qWait(5); data += s.readAll(); }
            return QJsonDocument::fromJson(data.mid(4)).object()[u"error"_s].toString();
        };
        const QByteArray logins = "{'id':1,'action':'logins','origin':'https://a.example'}";
        QLocalSocket one, two;
        one.connectToServer(path);
        two.connectToServer(path);
        QVERIFY(one.waitForConnected() && two.waitForConnected());

        send(one, logins);
        QTRY_VERIFY(!bridge.question().isEmpty());
        send(two, logins); // only one question at a time, and it can't replace the first
        QCOMPARE(error(two), u"denied"_s);
        QVERIFY(!bridge.question().isEmpty());
        one.disconnectFromServer(); // gone while the question is open
        QTRY_VERIFY(bridge.question().isEmpty());
        bridge.allow(); // a late click must not allow anyone else
        send(two, logins);
        QTRY_COMPARE(bridge.question().value(u"kind"_s).toString(), u"connect"_s);
        bridge.allow();
        QCOMPARE(error(two), QString());

        send(two, "{'id':2,'action':'nonsense'}");
        QCOMPARE(error(two), u"unknown"_s);
        send(two, "{'id':3,'action':'passkeyGet','origin':'https://a.example','rpId':'a.example','challenge':'!!'}");
        QCOMPARE(error(two), u"fallback"_s);
        send(two, "{'id':4,'action':'passkeyGet','origin':'https://a.example','rpId':'b.example','challenge':'AAEC'}");
        QCOMPARE(error(two), u"fallback"_s);

        send(two, logins); // allowed until now, but not after locking
        QCOMPARE(error(two), QString());
        c->lock();
        send(two, logins);
        QCOMPARE(error(two), u"locked"_s);
        two.write("\xff\xff\xff\x7f", 4); // claims to be 2 GB
        two.flush();
        QTRY_COMPARE(two.state(), QLocalSocket::UnconnectedState);
    }

    // A page that was read while it was being built must be read again.
    void accessibleListIsRefreshed()
    {
        QAccessible::setActive(true);
        QList<std::pair<QObject*, int>> events;
        refreshAccessibleList([&](QAccessibleEvent* e) { events.append({e->object(), int(e->type())}); });
        const auto restore = qScopeGuard([] { refreshAccessibleList([](QAccessibleEvent*) {}); QAccessible::installUpdateHandler(nullptr); });
        QObject first;
        auto last = std::make_unique<QObject>();
        const auto send = [](QObject* o, QAccessible::Event type) { QAccessibleEvent e(o, type); QAccessible::updateAccessibility(&e); };
        const std::pair<QObject*, int> shown(last.get(), QAccessible::ObjectShow);
        send(&first, QAccessible::ObjectShow);
        send(last.get(), QAccessible::ObjectCreated);
        QCOMPARE(events.size(), 2); // passed on at once
        QTRY_COMPARE(events.size(), 3);
        QCOMPARE(events.last(), shown);
        QTest::qWait(1000);
        QCOMPARE(events.size(), 3); // only once
        send(&first, QAccessible::Focus); // nothing new to read
        QTest::qWait(1000);
        QCOMPARE(events.size(), 4);
        send(last.get(), QAccessible::ObjectShow);
        last.reset(); // gone before it's time
        QTest::qWait(1000);
        QCOMPARE(events.size(), 5);
    }

    // Types into the real page, as a user would.
    void typing()
    {
        auto c = make();
        VaultController::setInstance(c.get());
        BrowserBridge bridge(c.get());
        BrowserBridge::setInstance(&bridge);
        QQmlApplicationEngine engine;
        engine.loadFromModule("io.github.holtsoftware.passwordmanager", "Main");
        auto* w = qobject_cast<QQuickWindow*>(engine.rootObjects().value(0));
        QVERIFY(w);
        w->requestActivate();
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        auto* settings = w->findChild<QObject*>(u"fillSettings"_s);
        QVERIFY(settings);
        QVERIFY(!settings->property("visible").toBool()); // Linux has no such page
        int opened = 0;
        c->setFillSettings([&] { ++opened; });
        QVERIFY(QMetaObject::invokeMethod(settings, "trigger"));
        QCOMPARE(opened, 1);
        std::unique_ptr<EntryEditor> e(c->newEntry());
        e->setTitle(u"Typing"_s);
        e->setUsernames({u"before"_s});
        e->addField(u"password"_s, u"old"_s, true);
        QVERIFY(e->save());
        const QString id = e->entryId();
        const auto open = [&] {
            auto* list = w->findChild<QQuickItem*>(u"entryList"_s);
            for (int i = 0; list && i < c->entries()->rowCount(); ++i)
                if (c->entries()->index(i).data(EntryModel::IdRole) == id)
                    QMetaObject::invokeMethod(list, "openRow", Q_ARG(QVariant, i));
        };
        const auto item = [&](const char* name) -> QQuickItem* {
            // Only what is on screen: replaced pages can linger for a moment.
            std::function<QQuickItem*(QQuickItem*)> find = [&](QQuickItem* i) -> QQuickItem* {
                if (i->objectName() == QLatin1StringView(name) && i->isVisible()) return i;
                for (auto* child : i->childItems())
                    if (auto* found = find(child)) return found;
                return nullptr;
            };
            return find(w->contentItem());
        };
        const auto type = [&](const char* name, const QString& text) {
            QTRY_VERIFY(item(name));
            item(name)->forceActiveFocus();
            QTest::keyClick(w, Qt::Key_A, Qt::ControlModifier);
            for (const QChar ch : text)
                QTest::keyClick(w, ch.toLatin1());
        };
        QTRY_VERIFY(w->findChild<QQuickItem*>(u"entryList"_s));
        open();
        QTRY_VERIFY(item("reveal"));
        const auto edit = [&] { QMetaObject::invokeMethod(item("entryPage"), "edit"); };
        const auto editing = [&] { return item("entryPage")->property("editing").toBool(); };
        // Entries open read-only, but everything can be copied.
        QVERIFY(!editing());
        for (const char* hidden : {"title", "usernames", "password", "generate", "fieldMenuButton"})
            QVERIFY(!item(hidden));
        QCOMPARE(item("readOnlyValue")->property("text").toString(), u"Typing"_s);
        QVERIFY(item("readOnlyValue")->property("readOnly").toBool());
        QMetaObject::invokeMethod(item("copyValue"), "clicked");
        QCOMPARE(QGuiApplication::clipboard()->text(), u"Typing"_s);
        QVERIFY(!item("fieldValue")->property("text").toString().contains(u"old"_s)); // hidden at first
        QMetaObject::invokeMethod(item("reveal"), "clicked");
        QTRY_COMPARE(item("fieldValue")->property("text").toString(), u"old"_s);
        QMetaObject::invokeMethod(item("reveal"), "clicked");
        item("fieldValue")->forceActiveFocus();
        QTest::keyClick(w, Qt::Key_X);
        QTest::keyClick(w, Qt::Key_S, Qt::ControlModifier); // does nothing here
        QVERIFY(!item("entryPage")->property("editor").value<EntryEditor*>()->isModified());
        shoot(w, u"view"_s);
        QTest::keyClick(w, Qt::Key_E, Qt::ControlModifier);
        QTRY_VERIFY(editing());
        QTRY_VERIFY(item("title") && item("generate") && item("fieldMenuButton"));
        shoot(w, u"edit"_s);
        // Screen readers need a name for every field, and on iOS an empty one without a name doesn't exist for them.
        int fields = 0;
        QStringList nameless;
        const std::function<void(QQuickItem*)> check = [&](QQuickItem* i) {
            if (!i->isVisible())
                return;
            auto* a = QAccessible::queryAccessibleInterface(i);
            if (a && (a->role() == QAccessible::EditableText || a->role() == QAccessible::ComboBox)) {
                ++fields;
                if (a->text(QAccessible::Name).isEmpty())
                    nameless += QString::fromLatin1(i->metaObject()->className()) + u" "_s + i->objectName();
            }
            for (auto* child : i->childItems())
                check(child);
        };
        check(item("entryPage"));
        QVERIFY2(fields >= 5, qPrintable(QString::number(fields))); // title, username, website, tags and password
        QVERIFY2(nameless.isEmpty(), qPrintable(nameless.join(u", "_s)));
        // The keyboard of an iPhone doesn't cover the buttons.
        const qreal height = item("entryPage")->height();
        w->setProperty("keyboardSpace", 200);
        QTRY_COMPARE(item("entryPage")->height(), height - 200);
        w->setProperty("keyboardSpace", 0);
        QTRY_COMPARE(item("entryPage")->height(), height);
        QMetaObject::invokeMethod(item("reveal"), "clicked");
        QTRY_COMPARE(item("password")->property("text").toString(), u"old"_s);
        QMetaObject::invokeMethod(item("generate"), "clicked");
        auto* generator = w->findChild<QObject*>(u"generatorDialog"_s);
        QTRY_VERIFY(generator && generator->property("opened").toBool());
        const auto generated = [&] { return generator->property("password").toString(); };
        const auto change = [&](const QString& name, const QVariant& value) {
            QMetaObject::invokeMethod(generator, "change", Q_ARG(QVariant, name), Q_ARG(QVariant, value));
        };
        QCOMPARE(generated().size(), 20);
        shoot(w, u"generator"_s);
        QCOMPARE(item("password")->property("text").toString(), u"old"_s); // not before it is chosen
        const QString before = generated();
        QTRY_VERIFY(item("regenerate"));
        QMetaObject::invokeMethod(item("regenerate"), "clicked");
        QVERIFY(generated() != before);
        change(u"length"_s, 12);
        QCOMPARE(generated().size(), 12);
        change(u"pronounceable"_s, true);
        change(u"separator"_s, u"_"_s);
        change(u"wordDigits"_s, true);
        QCOMPARE(generated().count(u'_'), 5);
        QTRY_COMPARE(item("strength")->property("text").toString(), u"Good"_s);
        QCOMPARE(item("size")->property("value").toInt(), 6);
        shoot(w, u"generator-words"_s);
        const QString chosen = generated();
        QMetaObject::invokeMethod(generator, "use");
        QTRY_VERIFY(!generator->property("visible").toBool());
        QCOMPARE(item("password")->property("text").toString(), chosen); // shown right away
        QVERIFY(generated().isEmpty());
        QCOMPARE(c->generatorOptions()[u"separator"_s], QVariant(u"_"_s)); // and the options are kept
        type("title", u"Changed"_s);
        type("password", u"newpass"_s);
        QCOMPARE(item("password")->property("text").toString(), u"newpass"_s);
        QCOMPARE(item("title")->property("text").toString(), u"Changed"_s);
        type("usernames", u"after"_s);
        QTest::keyClick(w, Qt::Key_S, Qt::ControlModifier);
        const auto saved = [&] {
            const std::unique_ptr<EntryEditor> s(c->openEntry(id));
            return QStringList{s->title(), s->usernames().join(u','), s->value(s->fields().at(0).toMap().value(u"fieldId"_s).toString())};
        };
        QTRY_COMPARE(saved(), (QStringList{u"Changed"_s, u"after"_s, u"newpass"_s}));

        QTRY_VERIFY(!editing()); // done, once it is saved
        // The changed username is still above the password.
        QTRY_VERIFY(item("usernameRow") && item("fieldValue"));
        const auto top = [&](const char* name) { return item(name)->mapToScene(QPointF()).y(); };
        QTRY_VERIFY(top("readOnlyValue") < top("usernameRow") && top("usernameRow") < top("fieldValue"));
        // It is now called "Changed", which comes first. The list still highlights it.
        auto* list = w->findChild<QQuickItem*>(u"entryList"_s);
        QCOMPARE(c->entries()->rowOf(u"nothing"_s), -1);
        QTRY_COMPARE(list->property("currentIndex").toInt(), c->entries()->rowOf(id));
        QVERIFY(c->entries()->rowOf(id) >= 0);
        shoot(w, u"view-saved"_s);
        edit();

        // Fields can be added, named, moved and removed.
        auto* name = w->findChild<QObject*>(u"nameDialog"_s);
        auto* menu = w->findChild<QObject*>(u"fieldMenu"_s);
        QVERIFY(name && menu);
        const auto labels = [&] {
            QStringList out;
            for (const auto& f : item("entryPage")->property("editor").value<EntryEditor*>()->fields())
                out << f.toMap()[u"kind"_s].toString() + u':' + f.toMap()[u"label"_s].toString();
            return out.join(u' ');
        };
        const auto answer = [&](const QString& text) {
            QTRY_VERIFY(name->property("opened").toBool());
            type("fieldName", text);
            QTest::keyClick(w, Qt::Key_Return);
            QTRY_VERIFY(!name->property("visible").toBool());
        };
        const auto choose = [&](int index, const QString& action) {
            const auto fields = item("entryPage")->property("editor").value<EntryEditor*>()->fields();
            menu->setProperty("field", fields.at(index));
            menu->setProperty("index", index);
            auto* menuItem = menu->findChild<QObject*>(action);
            QVERIFY(menuItem && menuItem->property("enabled").toBool());
            QMetaObject::invokeMethod(menuItem, "triggered");
        };
        QMetaObject::invokeMethod(name, "add", Q_ARG(QVariant, u"text"_s), Q_ARG(QVariant, false));
        answer(u"Account"_s);
        QMetaObject::invokeMethod(name, "add", Q_ARG(QVariant, u"password"_s), Q_ARG(QVariant, true));
        answer(u"Wifi"_s);
        QCOMPARE(labels(), u"password: text:Account password:Wifi"_s);
        shoot(w, u"fields"_s);
        choose(2, u"moveUp"_s);
        QCOMPARE(labels(), u"password: password:Wifi text:Account"_s);
        choose(0, u"moveDown"_s);
        QCOMPARE(labels(), u"password:Wifi password: text:Account"_s);
        choose(1, u"rename"_s);
        answer(u"Login"_s);
        QCOMPARE(labels(), u"password:Wifi password:Login text:Account"_s);
        choose(0, u"remove"_s);
        QCOMPARE(labels(), u"password:Login text:Account"_s);
        QMetaObject::invokeMethod(item("entryPage"), "save");
        {
            const std::unique_ptr<EntryEditor> s(c->openEntry(id));
            QCOMPARE(s->fields().size(), 2);
            QCOMPARE(s->fields().at(1).toMap()[u"label"_s].toString(), u"Account"_s);
            QCOMPARE(s->value(s->fields().at(0).toMap()[u"fieldId"_s].toString()), u"newpass"_s);
        }

        // Leaving with unsaved changes asks first.
        auto* dialog = w->findChild<QObject*>(u"unsavedDialog"_s);
        QVERIFY(dialog);
        const auto asking = [&] { return dialog->property("visible").toBool(); };
        open(); // nothing changed: no question
        QVERIFY(!asking());
        edit();
        QMetaObject::invokeMethod(item("entryPage"), "cancel"); // nothing changed here either
        QVERIFY(!asking() && !editing());
        edit();
        type("title", u"Cancelled"_s);
        QMetaObject::invokeMethod(item("entryPage"), "cancel");
        QTRY_VERIFY(asking());
        QMetaObject::invokeMethod(dialog, "finish");
        QTRY_VERIFY(!asking() && !editing());
        QCOMPARE(item("readOnlyValue")->property("text").toString(), u"Changed"_s);
        edit();
        type("title", u"Discarded"_s);
        open();
        QTRY_VERIFY(asking());
        QCOMPARE(item("title")->property("text").toString(), u"Discarded"_s); // still there
        QMetaObject::invokeMethod(dialog, "finish");
        QTRY_VERIFY(!asking());
        QTRY_VERIFY(item("entryPage") && !editing());
        QTRY_COMPARE(item("readOnlyValue")->property("text").toString(), u"Changed"_s);
        edit();
        type("title", u"Asked"_s);
        w->close();
        QTRY_VERIFY(asking());
        QVERIFY(w->isVisible());
        QMetaObject::invokeMethod(dialog, "save");
        QTRY_VERIFY(!w->isVisible());
        QCOMPARE(saved().at(0), u"Asked"_s);
        w->show();

        // Locking can't ask, so it saves.
        edit();
        type("title", u"Locked"_s);
        c->lock();
        QCOMPARE(c->status(), VaultController::Locked);
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        QCOMPARE(saved(), (QStringList{u"Locked"_s, u"after"_s, u"newpass"_s}));
        // An untouched new entry isn't worth keeping.
        const int count = c->entries()->rowCount();
        QTRY_VERIFY(w->findChild<QQuickItem*>(u"entryList"_s));
        QMetaObject::invokeMethod(w->findChild<QQuickItem*>(u"entryList"_s), "openNew");
        QTRY_VERIFY(item("title"));
        c->lock();
        c->unlock(password);
        QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
        QCOMPARE(c->entries()->rowCount(), count);
        c->trashEntry(id);
        idle(*c);
    }

    void pagesLoad()
    {
        auto c = make();
        VaultController::setInstance(c.get());
        BrowserBridge bridge(c.get());
        BrowserBridge::setInstance(&bridge);
        QStringList messages;
        static QStringList* sink = nullptr;
        sink = &messages;
        const auto previous = qInstallMessageHandler([](QtMsgType t, const QMessageLogContext& ctx, const QString& m) {
            if (t != QtDebugMsg && t != QtInfoMsg && QString::fromUtf8(ctx.file).contains(u"holtsoftware")
                && !m.contains(u"not placed in the graphics scene")) *sink // from how Kirigami creates pages
                << m;
            fprintf(stderr, "%s\n", qPrintable(m));
        });
        {
            QQmlApplicationEngine engine;
            engine.loadFromModule("io.github.holtsoftware.passwordmanager", "Main");
            QCOMPARE(engine.rootObjects().size(), 1);
            auto* w = qobject_cast<QQuickWindow*>(engine.rootObjects().first());
            shoot(w, u"unlock"_s);
            c->unlock(password);
            QTRY_COMPARE_WITH_TIMEOUT(c->status(), VaultController::Unlocked, 20000);
            for (const auto& t : {u"Amazon"_s, u"Bank"_s, u"Email"_s}) {
                std::unique_ptr<EntryEditor> e(c->newEntry());
                e->setTitle(t);
                e->setUsernames({t.toLower() + u"@example.com"_s});
                QVERIFY(e->save());
            }
            shoot(w, u"entries"_s);
            QVERIFY(c->saveCategory({}, u"Work"_s, {}));
            const QString work = c->categories().at(0).toMap()[u"categoryId"_s].toString();
            QVERIFY(c->saveCategory({}, u"Servers"_s, work));
            QVERIFY(c->saveCategory({}, u"Banking"_s, {}));
            {
                std::unique_ptr<EntryEditor> t(c->newTemplate());
                t->setTitle(u"Server"_s);
                t->addField(u"text"_s, {}, false, u"Address"_s);
                t->addField(u"password"_s, {}, true, u"Root password"_s);
                t->setCategory(work);
                QVERIFY(t->save());
                auto* add = w->findChild<QObject*>(u"add"_s);
                QVERIFY(add);
                QCOMPARE(QQmlListReference(add, "children").count(), 2);
                auto* fromTemplate = QQmlListReference(add, "children").at(1);
                QCOMPARE(fromTemplate->property("text").toString(), u"Server"_s);
                QMetaObject::invokeMethod(fromTemplate, "triggered", Q_ARG(QObject*, nullptr));
                shoot(w, u"from-template"_s);
                auto* categories = w->findChild<QObject*>(u"categories"_s);
                QVERIFY(categories);
                QMetaObject::invokeMethod(categories, "choose", Q_ARG(QVariant, work));
                QCOMPARE(c->category(), work);
                shoot(w, u"category"_s);
                const auto* box = w->findChild<QObject*>(u"vaultBox"_s);
                QVERIFY(box);
                const auto boxShows = [&](const QString& name) { return box->property("displayText").toString() == name; };
                QTRY_VERIFY(!c->allVaults() && boxShows(u"Home"_s));
                QTRY_COMPARE(w->findChild<QObject*>(u"category"_s)->property("displayText").toString(), u"Work"_s);
                QMetaObject::invokeMethod(categories, "toggle", Q_ARG(QVariant, work));
                QCOMPARE(categories->property("rows").toList().size(), 2);
                QMetaObject::invokeMethod(categories, "choose", Q_ARG(QVariant, QString()));
                // All vaults at once.
                idle(*c);
                c->selectVault(u"all"_s);
                std::unique_ptr<EntryEditor> e(c->newEntry(c->vaults().at(1).toMap()[u"vaultId"_s].toString()));
                QVERIFY(e);
                e->setTitle(u"Mail server"_s);
                e->setUsernames({u"root"_s});
                QVERIFY(e->save());
                QMetaObject::invokeMethod(w->findChild<QQuickItem*>(u"entryList"_s), "openRow", Q_ARG(QVariant, c->entries()->rowCount() - 1));
                shoot(w, u"all-vaults"_s);
                QTRY_VERIFY(boxShows(u"All vaults"_s));
                auto* move = w->findChild<QObject*>(u"moveDialog"_s);
                QVERIFY(move);
                QMetaObject::invokeMethod(move, "open");
                shoot(w, u"move"_s);
                QMetaObject::invokeMethod(move, "close");
                QMetaObject::invokeMethod(w, "chooseVault", Q_ARG(QVariant, c->vaults().at(0).toMap()[u"vaultId"_s]));
                QVERIFY(!c->allVaults());
                QVERIFY(c->saveCategory({}, u"Later"_s, {})); // changes the lists
                QTRY_VERIFY(boxShows(u"Home"_s));
            }
            QVERIFY(QMetaObject::invokeMethod(w, "showVaults"));
            shoot(w, u"vaults"_s);
            QVERIFY(QMetaObject::invokeMethod(w->findChild<QObject*>(u"vaultsDialog"_s), "close"));
            auto* list = w->findChild<QQuickItem*>(u"entryList"_s);
            QVERIFY(list);
            QVERIFY(QMetaObject::invokeMethod(list, "openRow", Q_ARG(QVariant, 3)));
            shoot(w, u"entry"_s);
            c->showRecoveryKey(password);
            QTRY_VERIFY_WITH_TIMEOUT(!c->recoveryKey().isEmpty(), 20000);
            shoot(w, u"recovery"_s);
            c->closeRecoveryKey();
            QSettings().clear();
        }
        {
            auto fresh = make();
            VaultController::setInstance(fresh.get());
            BrowserBridge freshBridge(fresh.get());
            BrowserBridge::setInstance(&freshBridge);
            QQmlApplicationEngine engine;
            engine.loadFromModule("io.github.holtsoftware.passwordmanager", "Main");
            QCOMPARE(engine.rootObjects().size(), 1);
            shoot(qobject_cast<QQuickWindow*>(engine.rootObjects().first()), u"setup"_s);
            for (const auto& name : {u"newVault"_s, u"thisDevice"_s}) {
                const auto* button = engine.rootObjects().first()->findChild<QObject*>(name);
                QVERIFY(button);
                QVERIFY(button->property("checked").toBool());
            }
        }
        qInstallMessageHandler(previous);
        QVERIFY2(messages.isEmpty(), qPrintable(messages.join(u'\n')));
    }
};

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    setUpStyle();
    AppTest test;
    return QTest::qExec(&test, argc, argv);
}

#include "app_test.moc"
