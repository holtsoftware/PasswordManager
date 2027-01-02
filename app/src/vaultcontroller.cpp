#include "vaultcontroller.h"
#include "keyseal.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QHash>
#include <QCoreApplication>
#include <QDir>
#include <QEvent>
#include <QGuiApplication>
#include <QPointer>
#include <QRegularExpression>
#include <QSettings>
#include <QStandardPaths>
#include <QTimeZone>
#include <QUuid>
#include <QtConcurrentRun>
#include <chrono>
#include <functional>
#include <algorithm>

#ifdef Q_OS_IOS
QString sharedFolderOnIos(); // platform_ios.mm
#endif
#ifdef Q_OS_ANDROID
std::shared_ptr<DocumentTree> openFolderOnAndroid(const QString& address); // platform_android.cpp
QString keepFolderOnAndroid(const QString& address);
#endif

using namespace Qt::StringLiterals;
using namespace std::chrono_literals;
using namespace pmx;

namespace {

constexpr int maxFailures = 5;
constexpr int minPasswordLength = 12;

// This device's encrypted copies. Not the vaults themselves.
QString dataRoot() { return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + u"/local/"_s; }

// Makes a new folder named after the vault, with only what every system allows in file names.
QString makeVaultFolder(const QString& vaultName)
{
    QString name;
    for (const QChar c : vaultName.simplified().left(60))
        name += c.isLetterOrNumber() || c.isMark() || c.isSurrogate() || u" -_()"_s.contains(c) ? c : u'_';
    name = name.trimmed();
    static const QRegularExpression reserved(u"^(con|prn|aux|nul|com[0-9]|lpt[0-9])$"_s, QRegularExpression::CaseInsensitiveOption);
    if (name.isEmpty() || reserved.match(name).hasMatch())
        name = u"Vault "_s + name;
    name = name.trimmed();
    const QString root = VaultController::vaultsFolder();
    if (!QDir().mkpath(root))
        return {};
    QFile::setPermissions(root, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    for (int i = 1; i < 1000; ++i) {
        const QString path = root + u'/' + (i == 1 ? name : name + u" %1"_s.arg(i));
        if (QDir().mkdir(path)) // fails if it exists, so another vault's folder is never used
            return path;
        if (!QFileInfo::exists(path))
            break;
    }
    return {};
}

// Vaults in our own folder are remembered by the name of their folder, because the full path can change:
// iOS moves an app's files when it is updated. Older versions saved full paths, which still work.
QString toSavedFolder(const QString& folder)
{
    const QString root = VaultController::vaultsFolder() + u'/';
    return folder.startsWith(root) ? folder.mid(root.size()) : folder;
}
bool isDocumentFolder(const QString& folder) { return folder.startsWith("content://"_L1); } // chosen in Android's picker
QString fromSavedFolder(const QString& saved)
{
    if (saved.isEmpty() || saved == "onedrive:"_L1 || isDocumentFolder(saved) || QDir::isAbsolutePath(saved))
        return saved;
    return VaultController::vaultsFolder() + u'/' + saved;
}

OneDrive::Settings oneDriveSettings()
{
    OneDrive::Settings s;
    s.clientId = QStringLiteral(PM_ONEDRIVE_CLIENT_ID);
    return s;
}
const QString oneDriveToken = u"onedrive-token"_s;

QString cacheDir() { return QStandardPaths::writableLocation(QStandardPaths::CacheLocation); }

QString secretName(pm_vault* vault)
{
    pm_id id{};
    pm_vault_get_id(vault, &id);
    return secretKeyName(toHex(id));
}

QByteArray toBytes(const pm_secret* s)
{
    const pm_bytes b = pm_secret_data(s);
    return QByteArray(reinterpret_cast<const char*>(b.data), static_cast<qsizetype>(b.len));
}


std::shared_ptr<pm_secret> shared(Secret s) { return std::shared_ptr<pm_secret>(std::move(s)); }

}

template <class Work, class Done>
void VaultController::run(Work work, Done done)
{
    QtConcurrent::run(std::move(work)).then(this, std::move(done));
}

VaultController* VaultController::create(QQmlEngine*, QJSEngine*)
{
    Q_ASSERT(instance_);
    QJSEngine::setObjectOwnership(instance_, QJSEngine::CppOwnership);
    return instance_;
}

VaultController::VaultController(std::unique_ptr<SecretStore> store, std::unique_ptr<SystemAuth> auth, QObject* parent)
    : QObject(parent), store_(std::move(store)), auth_(std::move(auth))
{
    syncSoon_.setSingleShot(true);
    syncSoon_.setInterval(2s);
    syncRegularly_.setInterval(5min);
    idle_.setSingleShot(true);
    idle_.setInterval(10min);
    connect(&syncSoon_, &QTimer::timeout, this, &VaultController::sync);
    connect(&syncRegularly_, &QTimer::timeout, this, &VaultController::sync);
    connect(&idle_, &QTimer::timeout, this, &VaultController::lock);
    watchScreenLock(this, [this] { lock(); });
    QCoreApplication::instance()->installEventFilter(this);
    // The user may have added a fingerprint in the system's settings in the meantime.
    connect(qGuiApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        if (state == Qt::ApplicationActive)
            checkSystemUnlock();
    });
    auth_->changed = [this] { checkSystemUnlock(); };
    // A new token arrives from whichever thread is syncing.
    const QPointer<VaultController> self(this);
    oneDrive_ = std::make_shared<OneDrive>(oneDriveSettings(), [self](const QString& token) {
        QMetaObject::invokeMethod(qApp, [self, token] {
            if (self)
                self->store_->write(oneDriveToken, token.toUtf8(), [](const QString&) {});
        });
    });
    openLocalVault();
}

VaultController::~VaultController()
{
    for (const auto& vault : std::as_const(loaded_))
        pm_vault_cancel_sync(vault.get());
}

bool VaultController::eventFilter(QObject* watched, QEvent* event)
{
    if (status_ == Unlocked
        && (event->type() == QEvent::KeyPress || event->type() == QEvent::MouseButtonPress || event->type() == QEvent::Wheel
            || event->type() == QEvent::TouchBegin))
        idle_.start();
    return QObject::eventFilter(watched, event);
}

// ---------- State ----------

void VaultController::setError(const QString& text)
{
    if (error_ == text)
        return;
    error_ = text;
    Q_EMIT errorChanged();
}

void VaultController::clearError() { setError({}); }

void VaultController::reportError(pm_status status)
{
    switch (status) {
    case PM_ERR_WRONG_CREDENTIALS: return setError(tr("That password isn't right."));
    case PM_ERR_OFFLINE: return setError(tr("The vault folder can't be reached. Your changes are saved on this device."));
    case PM_ERR_STORAGE: return setError(tr("A file couldn't be read or written. Check the folder and free disk space."));
    case PM_ERR_CORRUPT: return setError(tr("The vault data is damaged or isn't a vault."));
    case PM_ERR_IN_USE: return setError(tr("This vault is already open in another program."));
    case PM_ERR_KEY_CHANGED: return setError(tr("The vault key was replaced on another device. Unlock again with your master password."));
    default: return setError(QString::fromUtf8(pm_status_message(status)));
    }
}

void VaultController::setStatus(Status status)
{
    status_ = status;
    Q_EMIT statusChanged();
    Q_EMIT vaultsChanged(); // which are open, and the name
    Q_EMIT systemUnlockChanged();
}

void VaultController::setBusy(bool busy)
{
    busy_ = busy;
    Q_EMIT busyChanged();
    // Queued, so that whatever just finished can handle its result first.
    if (!busy && std::exchange(lockWhenDone_, false))
        QMetaObject::invokeMethod(this, &VaultController::lock, Qt::QueuedConnection);
}

// ---------- Setting up ----------

bool VaultController::oneDriveSupported() const { return !oneDriveSettings().clientId.isEmpty(); }

void VaultController::signInToOneDrive()
{
    if (busy_ || !oneDriveSupported())
        return;
    clearError();
    setBusy(true);
    ::signInToOneDrive(this, oneDriveSettings(), [this](const QString& token, const QString& error) {
        if (!error.isEmpty()) {
            setBusy(false);
            return setError(error);
        }
        oneDrive_->setRefreshToken(token);
        store_->write(oneDriveToken, token.toUtf8(), [this](const QString& error) {
            setBusy(false);
            oneDriveReady_ = true;
            Q_EMIT oneDriveChanged();
            if (!error.isEmpty())
                setError(tr("The OneDrive sign-in couldn't be saved in the system's wallet: %1").arg(error));
            sync();
        });
    });
}

// Autofill on iOS is a program of its own.
static void shareFillList()
{
#ifdef Q_OS_IOS
    QSaveFile file(sharedFolderOnIos() + u"/autofill.json"_s);
    if (!file.open(QIODevice::WriteOnly) || file.write(VaultController::fillList()) < 0 || !file.commit())
        qWarning("Autofill won't know about the vaults: %s", qPrintable(file.errorString()));
#endif
}

std::function<pm_status(pm_storage**)> VaultController::storageFor(const QString& folder) const
{
    if (folder == u"onedrive:")
        return [drive = oneDrive_](pm_storage** out) { return drive->createStorage(out); };
    if (isDocumentFolder(folder))
        return [folder](pm_storage** out) { return createDocumentStorage(openDocuments ? openDocuments(folder) : nullptr, out); };
    return [folder](pm_storage** out) { return pm_storage_open_folder(Text(folder), out); };
}

#ifdef Q_OS_ANDROID
std::function<std::shared_ptr<DocumentTree>(QString)> VaultController::openDocuments = openFolderOnAndroid;
std::function<QString(QString)> VaultController::keepDocuments = keepFolderOnAndroid;
#else
std::function<std::shared_ptr<DocumentTree>(QString)> VaultController::openDocuments;
std::function<QString(QString)> VaultController::keepDocuments;
#endif

QString VaultController::vaultsFolder()
{
#ifdef Q_OS_IOS
    return sharedFolderOnIos() + u"/Vaults"_s;
#else
    return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + u"/Vaults"_s;
#endif
}

QByteArray VaultController::fillList()
{
    auto list = known();
    std::ranges::stable_partition(list, [main = mainVault()](const Known& k) { return k.data == main; });
    QJsonArray out;
    for (const Known& k : std::as_const(list))
        if (const QString folder = toSavedFolder(k.folder); folder != u"onedrive:" && !isDocumentFolder(folder) && !QDir::isAbsolutePath(folder))
            out << QJsonObject{{u"data"_s, k.data}, {u"name"_s, k.name}, {u"folder"_s, folder}};
    return QJsonDocument(out).toJson(QJsonDocument::Compact);
}

QList<VaultController::Known> VaultController::known()
{
    QList<Known> list;
    QSettings s;
    const int count = s.beginReadArray(u"vaults"_s);
    for (int i = 0; i < count; ++i) {
        s.setArrayIndex(i);
        const Known k{s.value(u"name"_s).toString(), fromSavedFolder(s.value(u"folder"_s).toString()), s.value(u"data"_s).toString()};
        if (!k.folder.isEmpty() && !k.data.isEmpty())
            list << k;
    }
    return list;
}

void VaultController::saveKnown(const QList<Known>& list)
{
    QSettings s;
    s.beginWriteArray(u"vaults"_s, static_cast<int>(list.size()));
    for (int i = 0; i < list.size(); ++i) {
        s.setArrayIndex(i);
        s.setValue(u"name"_s, list[i].name);
        s.setValue(u"folder"_s, toSavedFolder(list[i].folder));
        s.setValue(u"data"_s, list[i].data);
    }
    s.endArray();
    s.sync();
    shareFillList();
    Q_EMIT vaultsChanged();
}

// The first one, unless the user chose another.
QString VaultController::mainVault()
{
    const auto list = known();
    const QString chosen = QSettings().value(u"mainVault"_s).toString();
    if (std::ranges::find(list, chosen, &Known::data) != list.end())
        return chosen;
    return list.isEmpty() ? QString() : list.first().data;
}

QString VaultController::name() const
{
    return status_ != Unlocked ? name_ : all_ ? tr("All vaults") : vaultName(shown_);
}

QString VaultController::vaultName(const QString& id) const
{
    const auto list = known();
    const auto it = std::ranges::find(list, id, &Known::data);
    return it == list.end() ? QString() : it->name;
}

pm_vault* VaultController::openVault(const QString& id) const { return open_.contains(id) ? loaded_.value(id).get() : nullptr; }

QList<VaultController::OpenVault> VaultController::openVaults() const
{
    QList<OpenVault> out;
    const auto list = known();
    for (const auto& k : list)
        if (auto* vault = openVault(k.data))
            out << OpenVault{k.data, k.name, vault};
    return out;
}

VaultController::OpenVault VaultController::shownVault() const { return {shown_, vaultName(shown_), openVault(shown_)}; }

QList<VaultController::OpenVault> VaultController::shownVaults() const
{
    return all_ ? openVaults() : QList<OpenVault>{shownVault()};
}

bool VaultController::usesOneDrive() const
{
    const auto list = known();
    return std::ranges::any_of(list, [this](const Known& k) { return k.folder == u"onedrive:" && open_.contains(k.data); });
}

QVariantList VaultController::vaults() const
{
    QVariantList out;
    const auto list = known();
    for (const auto& k : list)
        out << QVariantMap{{u"vaultId"_s, k.data}, {u"name"_s, k.name}, {u"current"_s, k.data == (status_ == Unlocked ? shown_ : data_)},
                           {u"main"_s, k.data == mainVault()}, {u"open"_s, open_.contains(k.data)}};
    return out;
}

QVariantList VaultController::foundVaults() const
{
    QVariantList out;
    const auto list = known();
    const auto dirs = QDir(vaultsFolder()).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name | QDir::IgnoreCase);
    for (const auto& dir : dirs)
        if (QFileInfo::exists(dir.filePath() + u"/vault.meta"_s) && std::ranges::find(list, dir.filePath(), &Known::folder) == list.end())
            out << QVariantMap{{u"name"_s, dir.fileName()}, {u"folder"_s, QUrl::fromLocalFile(dir.filePath())}};
    return out;
}

// False if something is still running that needs it.
bool VaultController::closeVault()
{
    if (busy_)
        return false;
    lock();
    keptKey_.reset();
    sealedKey_ = {}; // the saved copy stays, for when this vault is opened again
    Q_EMIT closing();
    vault_.reset();
    clearError();
    warnings_.clear();
    Q_EMIT warningsChanged();
    failures_ = 0;
    lastPassword_ = {};
    data_.clear();
    name_.clear();
    return true;
}

void VaultController::selectVault(const QString& id)
{
    const auto list = known();
    const auto it = std::ranges::find(list, id, &Known::data);
    if (status_ == Unlocked) {
        if (id == u"all") {
            all_ = true;
            chosen_ = true;
            QSettings().setValue(u"shownVault"_s, id);
            setCategory({});
            refresh();
            Q_EMIT vaultsChanged();
        } else if (open_.contains(id)) {
            show(id);
        } else if (it != list.end()) {
            Q_EMIT vaultLocked(id, it->name);
        }
        return;
    }
    if ((id == data_ && status_ != Setup) || it == list.end() || !closeVault())
        return;
    openLocalVault(id);
}

void VaultController::show(const QString& id)
{
    shown_ = id;
    all_ = false;
    chosen_ = true;
    QSettings().setValue(u"shownVault"_s, id);
    import_.reset();
    setCategory({});
    refresh();
    Q_EMIT vaultsChanged();
}

void VaultController::unlockVault(const QString& id, const QString& password)
{
    const auto list = known();
    const auto it = std::ranges::find(list, id, &Known::data);
    if (busy_ || status_ != Unlocked || it == list.end() || open_.contains(id))
        return;
    clearError();
    pm_status status = PM_OK;
    const auto vault = load(*it, status);
    if (!vault)
        return reportError(status);
    setBusy(true);
    auto pw = shared(secret(password));
    store_->read(secretName(vault.get()), [=, this](const QByteArray& bytes, const QString& error) {
        if (!error.isEmpty()) {
            setBusy(false);
            return setError(tr("The secret key couldn't be read from the system's wallet: %1").arg(error));
        }
        auto key = shared(secret(bytes));
        run([=] { return pm_vault_unlock(vault.get(), pw.get(), key.get()); },
            [=, this](pm_status status) {
                setBusy(false);
                if (status != PM_OK)
                    return reportError(status);
                open_.insert(id);
                nameChanged(id);
                show(id);
                openOthers(); // also saves its key in the main vault
                sync();
            });
    });
}

void VaultController::setMainVault(const QString& id)
{
    const QString before = mainVault();
    if (busy_ || opening_ || status_ != Unlocked || !open_.contains(id) || id == before)
        return;
    QSettings().setValue(u"mainVault"_s, id);
    shareFillList();
    if (auto* old = openVault(before)) // only one vault should be able to open the others
        for (const OpenVault& v : openVaults()) {
            pm_id other{};
            pm_vault_get_id(v.vault, &other);
            pm_vault_unlink(old, &other);
        }
    openOthers();
    entriesChanged();
    Q_EMIT vaultsChanged();
}

// Opens every vault that the main vault has a key for, and gives it the keys of those opened with a password.
void VaultController::openOthers()
{
    const QString main = mainVault();
    if (status_ != Unlocked || !open_.contains(main))
        return;
    if (opening_) {
        openAgain_ = true;
        return;
    }
    const auto mainVault = loaded_.value(main);
    for (const OpenVault& v : openVaults())
        if (v.id != main)
            if (const pm_status s = pm_vault_link(mainVault.get(), v.vault); s != PM_OK)
                reportError(s);
    struct Other {
        QString id;
        std::shared_ptr<pm_vault> vault;
        pm_status status = PM_OK;
    };
    QList<Other> others;
    const auto list = known();
    for (const Known& k : list) {
        pm_status status = PM_OK;
        if (!open_.contains(k.data))
            if (const auto vault = load(k, status))
                others << Other{k.data, vault};
    }
    if (others.isEmpty())
        return;
    opening_ = true;
    Q_EMIT syncingChanged();
    run(
        [=]() mutable {
            for (Other& o : others)
                o.status = pm_vault_unlock_linked(mainVault.get(), o.vault.get());
            return others;
        },
        [=, this](const QList<Other>& done) {
            opening_ = false;
            Q_EMIT syncingChanged();
            const bool again = std::exchange(openAgain_, false), current = status_ == Unlocked && open_.contains(main);
            for (const Other& o : done) {
                if (o.status != PM_OK || open_.contains(o.id))
                    continue;
                if (current) {
                    open_.insert(o.id);
                    nameChanged(o.id);
                } else if (o.id != data_ || !busy_) { // locked in the meantime. If it's being unlocked itself, that decides
                    pm_vault_lock(o.vault.get());
                }
            }
            if (again)
                openOthers();
            if (!current)
                return;
            const QString before = QSettings().value(u"shownVault"_s).toString();
            if (!chosen_ && before == u"all")
                all_ = open_.size() > 1;
            else if (!chosen_ && open_.contains(before))
                shown_ = before;
            refresh();
            Q_EMIT vaultsChanged();
            sync();
        });
}

// It may have been renamed on another device.
void VaultController::nameChanged(const QString& id)
{
    Secret name;
    pm_vault_get_name(loaded_.value(id).get(), out(name));
    auto list = known();
    if (const auto it = std::ranges::find(list, id, &Known::data); it != list.end() && it->name != toQString(name.get())) {
        it->name = toQString(name.get());
        saveKnown(list);
    }
}

void VaultController::addAnother()
{
    if (!canAddVault())
        return setError(tr("You can have up to %1 vaults.").arg(maxVaults));
    if (status_ == Unlocked) { // the others stay open, so that the main vault can get the new one's key
        if (busy_ || adding_)
            return;
        adding_ = true;
        Q_EMIT statusChanged();
        return;
    }
    if (status_ == Setup || !closeVault())
        return;
    setStatus(Setup);
}

void VaultController::cancelAdding()
{
    if (busy_)
        return;
    if (adding_) {
        clearError();
        adding_ = false;
        Q_EMIT statusChanged();
    } else if (status_ == Setup) {
        clearError();
        openLocalVault();
    }
}

std::shared_ptr<pm_vault> VaultController::load(const Known& k, pm_status& status)
{
    status = PM_OK;
    if (const auto vault = loaded_.value(k.data))
        return vault;
    Storage storage;
    const Text dataDir(dataRoot() + k.data), cache(cacheDir());
    const pm_config config{sizeof(pm_config), dataDir, cache};
    Vault vault;
    status = storageFor(k.folder)(out(storage));
    if (status == PM_OK)
        status = pm_vault_open(&config, storage.get(), out(vault));
    if (status != PM_OK)
        return {};
    return loaded_[k.data] = std::shared_ptr<pm_vault>(std::move(vault));
}

void VaultController::openLocalVault(const QString& id)
{
    const auto list = known();
    if (list.isEmpty())
        return;
    auto it = std::ranges::find(list, id.isEmpty() ? mainVault() : id, &Known::data);
    if (it == list.end())
        it = list.begin();
    data_ = it->data;
    name_ = it->name;
    pm_status status = PM_OK;
    vault_ = load(*it, status);
    // Even on failure: never offer to set up a new vault over one that can't be opened right now.
    setStatus(Locked);
    loadSealedKey();
    if (status != PM_OK)
        reportError(status);
}

void VaultController::setUp(const QString& folder, const QString& name, std::function<Opened(const pm_config&, pm_storage*)> work, bool isNew)
{
    if (busy_ || (status_ != Setup && !adding_))
        return;
    if (!canAddVault())
        return setError(tr("You can have up to %1 vaults.").arg(maxVaults));
    clearError();
    setBusy(true);
    // The local copy. Only kept if everything works.
    const QString data = QUuid::createUuid().toString(QUuid::WithoutBraces);
    run(
        [=, makeStorage = storageFor(folder)] {
            Storage storage;
            const Text dataDir(dataRoot() + data), cache(cacheDir());
            const pm_config config{sizeof(pm_config), dataDir, cache};
            Opened o;
            o.status = makeStorage(out(storage));
            return o.status == PM_OK ? work(config, storage.get()) : o;
        },
        [=, this](Opened o) {
            const auto fail = [=, this] {
                setBusy(false);
                QDir(dataRoot() + data).removeRecursively();
                if (isNew && folder != u"onedrive:")
                    QDir(folder).removeRecursively(); // made just for this vault
            };
            if (o.status != PM_OK) {
                o.vault.reset();
                fail();
                if (o.status == PM_ERR_CONFLICT)
                    setError(tr("There is already a vault there. Choose \"Add existing vault\" instead."));
                else if (o.status == PM_ERR_NOT_FOUND)
                    setError(tr("There is no vault in that folder."));
                else if (o.status == PM_ERR_WRONG_CREDENTIALS)
                    setError(tr("The master password or secret key isn't right."));
                else
                    reportError(o.status);
                return;
            }
            const auto finish = [=, this] {
                loaded_[data] = o.vault;
                auto list = known();
                list << Known{name, folder, data};
                saveKnown(list);
                setBusy(false);
                if (adding_) {
                    adding_ = false;
                    open_.insert(data);
                    nameChanged(data);
                    show(data);
                    openOthers();
                    Q_EMIT statusChanged();
                    return sync();
                }
                vault_ = o.vault;
                data_ = data;
                unlocked();
                lastPassword_ = QDateTime::currentDateTimeUtc();
            };
            store_->write(secretName(o.vault.get()), toBytes(o.key.get()), [=, this](const QString& error) {
                if (!error.isEmpty() && !isNew) {
                    fail();
                    return setError(tr("The secret key couldn't be saved in the system's wallet: %1").arg(error));
                }
                if (isNew) { // shown even if the wallet failed: it's the only copy
                    Secret text;
                    pm_secret_key_format(o.key.get(), out(text));
                    recoveryKey_ = toQString(text.get());
                    Q_EMIT recoveryKeyChanged();
                }
                finish();
                if (!error.isEmpty())
                    setError(tr("The secret key couldn't be saved in the system's wallet: %1. Write it down now, "
                                "or you won't be able to unlock this vault again.").arg(error));
            });
        });
}

void VaultController::createVault(const QString& name, const QString& password, bool onOneDrive)
{
    if (busy_ || (status_ != Setup && !adding_))
        return;
    if (!canAddVault())
        return setError(tr("You can have up to %1 vaults.").arg(maxVaults));
    if (name.trimmed().isEmpty())
        return setError(tr("Give the vault a name."));
    if (password.size() < minPasswordLength)
        return setError(tr("Use a master password of at least %1 characters.").arg(minPasswordLength));
    if (onOneDrive && !oneDriveReady_)
        return setError(tr("Sign in to OneDrive first."));
    const QString folder = onOneDrive ? u"onedrive:"_s : makeVaultFolder(name);
    if (folder.isEmpty())
        return setError(tr("A folder for the vault couldn't be created in %1.").arg(vaultsFolder()));
    auto pw = shared(secret(password));
    setUp(folder, name.trimmed(),
          [=](const pm_config& config, pm_storage* storage) {
              Opened o;
              Secret key;
              Vault vault;
              o.status = pm_vault_create(&config, storage, Text(name.trimmed()), pw.get(), out(key), out(vault));
              o.key = std::move(key);
              o.vault = std::move(vault);
              return o;
          },
          true);
}

void VaultController::addExistingVault(const QUrl& url, const QString& password, const QString& secretKey)
{
    if (busy_ || (status_ != Setup && !adding_))
        return;
    if (!canAddVault())
        return setError(tr("You can have up to %1 vaults.").arg(maxVaults));
    const bool onedrive = url.scheme() == u"onedrive" && oneDriveReady_;
    const bool documents = url.scheme() == u"content" && keepDocuments;
    const QString folder = onedrive ? u"onedrive:"_s : documents ? keepDocuments(url.toString(QUrl::FullyEncoded)) : QDir::cleanPath(url.toLocalFile());
    if (documents && folder.isEmpty())
        return setError(tr("Android doesn't allow changes in that folder. Choose another one."));
    if (folder.isEmpty() || (!onedrive && !documents && !QDir(folder).exists()))
        return setError(tr("Choose the folder that has the vault."));
    const auto list = known();
    if (std::ranges::find(list, folder, &Known::folder) != list.end())
        return setError(tr("That vault is already set up on this device."));
    Secret key;
    if (pm_secret_key_parse(secret(secretKey.toUtf8()).get(), out(key)) != PM_OK)
        return setError(tr("That secret key has a typing mistake. It starts with PM1 and has 8 groups of 7 characters."));
    auto pw = shared(secret(password)), sharedKey = shared(std::move(key));
    setUp(folder, {}, // its name is only known once it is open
          [=](const pm_config& config, pm_storage* storage) {
              Opened o;
              Vault vault;
              o.status = pm_vault_open(&config, storage, out(vault));
              if (o.status == PM_OK)
                  o.status = pm_vault_unlock(vault.get(), pw.get(), sharedKey.get());
              o.key = sharedKey;
              o.vault = std::move(vault);
              return o;
          },
          false);
}

// ---------- Locking ----------

void VaultController::unlocked()
{
    open_ = {data_};
    shown_ = data_;
    all_ = chosen_ = false;
    nameChanged(data_);
    name_ = vaultName(data_);
    failures_ = 0;
    clearError();
    refresh();
    setStatus(Unlocked);
    makeSealedKey();
    syncRegularly_.start();
    idle_.start();
    openOthers();
    const auto list = known(); // the others aren't open yet
    if (oneDriveReady_ || std::ranges::none_of(list, [](const Known& k) { return k.folder == u"onedrive:"; }))
        return sync();
    store_->read(oneDriveToken, [this](const QByteArray& token, const QString&) {
        oneDrive_->setRefreshToken(QString::fromUtf8(token));
        oneDriveReady_ = !token.isEmpty();
        Q_EMIT oneDriveChanged();
        sync();
    });
}

void VaultController::unlock(const QString& password)
{
    if (busy_ || status_ != Locked)
        return;
    if (!vault_) { // couldn't be opened earlier, such as because another program had it
        clearError();
        openLocalVault();
        if (!vault_)
            return;
    }
    clearError();
    setBusy(true);
    auto pw = shared(secret(password));
    store_->read(secretName(vault_.get()), [=, this](const QByteArray& bytes, const QString& error) {
        if (!error.isEmpty()) {
            setBusy(false);
            return setError(tr("The secret key couldn't be read from the system's wallet: %1").arg(error));
        }
        auto key = shared(secret(bytes));
        run([=, vault = vault_] { return pm_vault_unlock(vault.get(), pw.get(), key.get()); },
            [this](pm_status status) {
                setBusy(false);
                if (status != PM_OK) {
                    pm_vault_lock(vault_.get());
                    if (status == PM_ERR_WRONG_CREDENTIALS && ++failures_ >= maxFailures)
                        dropKeptKey();
                    return reportError(status);
                }
                lastPassword_ = QDateTime::currentDateTimeUtc();
                keptKey_.reset();
                if (!sealedKey_.isEmpty()) {
                    sealedKey_.lastPassword = lastPassword_;
                    saveSealedKey();
                }
                unlocked();
            });
    });
}

void VaultController::lock()
{
    if (status_ != Unlocked || !vault_)
        return;
    if (busy_) { // finish changing the password first
        lockWhenDone_ = true;
        return;
    }
    Q_EMIT aboutToLock();
    syncRegularly_.stop();
    syncSoon_.stop();
    idle_.stop();
    for (const auto& vault : std::as_const(loaded_))
        pm_vault_cancel_sync(vault.get());
    keptKey_.reset();
    if (systemUnlockEnabled() && !usesSealedKey())
        pm_vault_export_key(vault_.get(), out(keptKey_));
    for (const auto& vault : std::as_const(loaded_))
        pm_vault_lock(vault.get());
    open_.clear();
    adding_ = false;
    clipboard_.clearSecret();
    entries_.clear();
    trash_.clear();
    categories_.clear();
    categoryTotals_.clear();
    categoryKeys_.clear();
    templates_.clear();
    Q_EMIT categoriesChanged();
    Q_EMIT templatesChanged();
    setCategory({});
    import_.reset();
    closeRecoveryKey();
    setSearchText({});
    setStatus(Locked);
    if (data_ != mainVault() && closeVault()) // the next unlock is for everything again
        openLocalVault();
}

void VaultController::dropKeptKey()
{
    keptKey_.reset();
    if (!sealedKey_.isEmpty()) {
        sealedKey_ = {};
        store_->remove(SealedKey::name(data_));
    }
    Q_EMIT systemUnlockChanged();
}

bool VaultController::systemUnlockEnabled() const
{
    return systemUnlockSupported() && QSettings().value(u"unlock/system"_s, false).toBool();
}

void VaultController::setSystemUnlockEnabled(bool enabled)
{
    QSettings().setValue(u"unlock/system"_s, enabled);
    if (!enabled) {
        keptKey_.reset();
        sealedKey_ = {};
        if (auth_->canSign())
            for (const Known& k : known())
                store_->remove(SealedKey::name(k.data));
    } else if (status_ == Unlocked) {
        makeSealedKey();
    }
    Q_EMIT systemUnlockChanged();
}

bool VaultController::systemUnlockReady() const
{
    if (usesSealedKey())
        return status_ == Locked && vault_ && sealedKey_.usable();
    return status_ == Locked && keptKey_ && lastPassword_.daysTo(QDateTime::currentDateTimeUtc()) < SealedKey::maxDaysWithoutPassword;
}

void VaultController::unlockWithSystem()
{
    if (busy_ || !systemUnlockReady())
        return;
    clearError();
    setBusy(true);
    if (usesSealedKey())
        return unlockWithSealedKey();
    auth_->authenticate([this](bool ok) {
        setBusy(false);
        if (!ok) {
            if (++failures_ >= maxFailures)
                dropKeptKey();
            return setError(tr("Authentication was cancelled or failed."));
        }
        if (!systemUnlockReady())
            return;
        const pm_status status = pm_vault_unlock_with_key(vault_.get(), keptKey_.get());
        dropKeptKey();
        if (status != PM_OK)
            return reportError(status);
        unlocked();
    });
}

// Whether it's available may have changed, or only be known now.
void VaultController::checkSystemUnlock()
{
    if (status_ == Locked && !busy_ && sealedKey_.isEmpty())
        loadSealedKey();
    Q_EMIT systemUnlockChanged();
}

void VaultController::loadSealedKey()
{
    sealedKey_ = {};
    if (!usesSealedKey())
        return;
    store_->read(SealedKey::name(data_), [this, data = data_](const QByteArray& bytes, const QString& error) {
        if (!error.isEmpty() || data != data_ || !sealedKey_.isEmpty() || !usesSealedKey())
            return;
        const auto saved = SealedKey::fromBytes(bytes);
        if (!saved)
            return;
        sealedKey_ = *saved;
        Q_EMIT systemUnlockChanged();
    });
}

void VaultController::saveSealedKey()
{
    store_->write(SealedKey::name(data_), sealedKey_.toBytes(), [](const QString&) {}); // without it, the master password still works
}

// Doesn't set `busy`: a prompt that nobody answers must not keep the vault from locking.
void VaultController::makeSealedKey()
{
    if (!usesSealedKey() || sealing_ || !sealedKey_.isEmpty())
        return;
    const QByteArray challenge = randomBytes(32);
    if (challenge.isEmpty())
        return;
    sealing_ = true;
    const QPointer<VaultController> self(this);
    auth_->signature(challenge, true, [self, challenge, data = data_](QByteArray signature) {
        if (!self)
            return;
        self->sealing_ = false;
        // By now it may have been locked, switched or turned off.
        Secret key;
        if (data == self->data_ && self->status_ == Unlocked && self->usesSealedKey()) {
            if (signature.isEmpty()) {
                self->setError(tr("Unlocking with %1 wasn't set up. You'll be asked again after unlocking with your master password.").arg(systemUnlockName()));
            } else if (pm_vault_export_key(self->vault_.get(), out(key)) == PM_OK) {
                QByteArray plain = toBytes(key.get());
                if (!self->lastPassword_.isValid())
                    self->lastPassword_ = QDateTime::currentDateTimeUtc();
                self->sealedKey_ = {self->lastPassword_, challenge, sealKey(plain, signature, data.toUtf8())};
                wipe(plain);
                if (!self->sealedKey_.isEmpty())
                    self->saveSealedKey();
            }
        }
        wipe(signature);
        Q_EMIT self->systemUnlockChanged();
    });
}

void VaultController::unlockWithSealedKey()
{
    const QPointer<VaultController> self(this);
    auth_->signature(sealedKey_.challenge, false, [self](QByteArray signature) {
        if (!self)
            return;
        self->setBusy(false);
        if (signature.isEmpty()) {
            if (++self->failures_ >= maxFailures)
                self->dropKeptKey();
            return self->setError(tr("Authentication was cancelled or failed."));
        }
        if (!self->systemUnlockReady())
            return wipe(signature);
        QByteArray plain = openSealedKey(self->sealedKey_.sealed, signature, self->data_.toUtf8());
        wipe(signature);
        pm_status status = PM_ERR_WRONG_CREDENTIALS;
        if (!plain.isEmpty()) {
            Secret key;
            status = pm_secret_create({reinterpret_cast<const uint8_t*>(plain.constData()), static_cast<size_t>(plain.size())}, out(key));
            wipe(plain);
            if (status == PM_OK)
                status = pm_vault_unlock_with_key(self->vault_.get(), key.get());
        }
        if (status == PM_ERR_WRONG_CREDENTIALS || status == PM_ERR_KEY_CHANGED) { // set up again, or the vault has a new key
            self->dropKeptKey();
            return self->setError(tr("This vault can't be unlocked with %1 anymore. Use your master password.").arg(systemUnlockName()));
        }
        if (status != PM_OK)
            return self->reportError(status);
        self->lastPassword_ = self->sealedKey_.lastPassword;
        self->unlocked();
    });
}

// ---------- Filling in logins ----------

static QVariantMap toLogin(const QString& vaultId, const pm_summary& s)
{
    return {{u"entry"_s, toRef(vaultId, s.id)}, {u"title"_s, toQString(s.title)}, {u"username"_s, toQString(s.username)}};
}

std::optional<QVariantList> VaultController::loginsFor(const QString& origin) const
{
    if (status_ != Unlocked)
        return {};
    QVariantList out;
    for (const OpenVault& v : openVaults()) {
        List list;
        if (pm_vault_find_for_url(v.vault, Text(origin), pmx::out(list)) != PM_OK)
            return {};
        pm_summary s;
        for (size_t i = 0; pm_list_get(list.get(), i, &s) == PM_OK; ++i)
            out << toLogin(v.id, s);
    }
    return out;
}

QVariantList VaultController::searchLogins(const QString& text) const
{
    if (status_ != Unlocked || text.trimmed().isEmpty())
        return {};
    QList<std::pair<int, QVariant>> found;
    for (const OpenVault& v : openVaults()) {
        List list;
        pm_vault_search(v.vault, Text(text), 20, out(list));
        pm_summary s;
        for (size_t i = 0; pm_list_get(list.get(), i, &s) == PM_OK; ++i)
            found << std::pair(s.score, QVariant(toLogin(v.id, s)));
    }
    std::ranges::stable_sort(found, std::greater{}, &std::pair<int, QVariant>::first);
    QVariantList out;
    for (const auto& f : found.first(std::min<qsizetype>(found.size(), 20)))
        out << f.second;
    return out;
}

QVariantMap VaultController::loginValues(const QString& id)
{
    const std::unique_ptr<EntryEditor> entry(status_ == Unlocked ? openEntry(id) : nullptr);
    if (!entry)
        return {};
    QVariantMap answer{{u"username"_s, entry->usernames().value(0)}};
    const QVariantList fields = entry->fields();
    for (const auto& f : fields) {
        const QString field = f.toMap().value(u"fieldId"_s).toString(), kind = f.toMap().value(u"kind"_s).toString();
        if (kind == u"password" && !answer.contains(u"password"_s))
            answer[u"password"_s] = entry->value(field);
        else if (kind == u"otp" && !answer.contains(u"otp"_s))
            answer[u"otp"_s] = entry->otpCode(field).value(u"code"_s).toString();
    }
    return answer;
}

static QString loginTitle(const QString& origin, const QString& name)
{
    QString title = origin.isEmpty() ? name.trimmed() : QUrl(origin).host();
    if (!origin.isEmpty() && title.startsWith(u"www."_s))
        title.remove(0, 4);
    return title;
}

QVariantMap VaultController::compareLogin(const QString& origin, const QString& name, const QString& username, const QString& password)
{
    const QString title = loginTitle(origin, name);
    if (status_ != Unlocked || password.isEmpty() || title.isEmpty())
        return {};
    QVariantList found;
    if (!origin.isEmpty()) {
        const auto logins = loginsFor(origin);
        if (!logins)
            return {};
        found = *logins;
    } else {
        for (const auto& f : searchLogins(title))
            if (f.toMap().value(u"title"_s) == title)
                found << f;
    }
    const auto answer = [](const QString& state, const QVariantMap& login) {
        return QVariantMap{{u"state"_s, state}, {u"entry"_s, login.value(u"entry"_s)}, {u"title"_s, login.value(u"title"_s)}};
    };
    QVariantList same; // for this user
    for (const auto& f : found) {
        const QVariantMap login = f.toMap();
        const QVariantMap values = loginValues(login.value(u"entry"_s).toString());
        const bool samePassword = values.value(u"password"_s) == password;
        if (values.value(u"username"_s).toString().compare(username.trimmed(), Qt::CaseInsensitive) == 0) {
            if (samePassword)
                return answer(u"known"_s, login);
            same << f;
        } else if (username.trimmed().isEmpty()) { // the page didn't say who it is
            if (samePassword)
                return answer(u"known"_s, login);
            if (found.size() == 1)
                same << f;
        }
    }
    if (!origin.isEmpty() && same.size() == 1)
        return answer(u"changed"_s, same[0].toMap());
    return {{u"state"_s, u"new"_s}, {u"entry"_s, QString()}, {u"title"_s, title}};
}

bool VaultController::saveLogin(const QString& origin, const QString& name, const QString& username, const QString& password, const QString& entry)
{
    const QVariantMap now = compareLogin(origin, name, username, password);
    if (now.value(u"state"_s) != (entry.isEmpty() ? u"new"_s : u"changed"_s) || now.value(u"entry"_s).toString() != entry)
        return false;
    const std::unique_ptr<EntryEditor> e(entry.isEmpty() ? newEntry() : openEntry(entry));
    if (!e)
        return false;
    if (entry.isEmpty()) {
        e->setCategory({}); // not the one that happens to be shown
        e->setTitle(now.value(u"title"_s).toString());
        if (!username.trimmed().isEmpty())
            e->setUsernames({username.trimmed()});
        if (!origin.isEmpty())
            e->setUrls({origin});
    } else {
        const QVariantList fields = e->fields();
        for (const auto& f : fields)
            if (f.toMap().value(u"kind"_s) == u"password"_s) {
                e->setValue(f.toMap().value(u"fieldId"_s).toString(), password);
                return e->save();
            }
    }
    e->addField(u"password"_s, password, true);
    return e->save();
}

// ---------- Secret key and password ----------

void VaultController::showRecoveryKey(const QString& password)
{
    if (busy_ || status_ != Unlocked)
        return;
    clearError();
    setBusy(true);
    auto pw = shared(secret(password));
    store_->read(secretName(openVault(shown_)), [=, this](const QByteArray& bytes, const QString& error) {
        if (!error.isEmpty()) {
            setBusy(false);
            return setError(tr("The secret key couldn't be read from the system's wallet: %1").arg(error));
        }
        auto key = shared(secret(bytes));
        run([=, vault = loaded_.value(shown_)] { return pm_vault_check_password(vault.get(), pw.get(), key.get()); },
            [=, this](pm_status status) {
                setBusy(false);
                if (status != PM_OK)
                    return reportError(status);
                Secret text;
                pm_secret_key_format(key.get(), out(text));
                recoveryKey_ = toQString(text.get());
                Q_EMIT recoveryKeyChanged();
            });
    });
}

void VaultController::verifyPassword(const QString& password, QObject* context, std::function<void(bool)> done)
{
    if (busy_ || status_ != Unlocked)
        return done(false);
    clearError();
    setBusy(true);
    auto pw = shared(secret(password));
    const QPointer<QObject> guard(context);
    store_->read(secretName(vault_.get()), [=, this](const QByteArray& bytes, const QString&) {
        auto key = shared(secret(bytes));
        run([=, vault = vault_] { return pm_vault_check_password(vault.get(), pw.get(), key.get()); },
            [=, this](pm_status status) {
                setBusy(false);
                if (status != PM_OK)
                    reportError(status);
                if (guard)
                    done(status == PM_OK);
            });
    });
}

void VaultController::verifyWithSystem(QObject* context, std::function<void(bool)> done)
{
    if (busy_ || status_ != Unlocked)
        return done(false);
    setBusy(true);
    const QPointer<QObject> guard(context);
    auth_->authenticate([=, this](bool ok) {
        setBusy(false);
        if (guard)
            done(ok);
    });
}

void VaultController::closeRecoveryKey()
{
    recoveryKey_.fill(u'\0');
    recoveryKey_.clear();
    Q_EMIT recoveryKeyChanged();
}

RecoverySheet VaultController::recoverySheet() const
{
    pm_id id{};
    pm_vault_get_id(openVault(shown_), &id);
    return {vaultName(shown_), toHex(id), recoveryKey_};
}

void VaultController::printRecoverySheet()
{
    if (recoveryKey_.isEmpty())
        return;
    clearError();
    const QPointer<VaultController> self(this);
    ::printRecoverySheet(recoverySheet(), [self](const QString& error) {
        if (!self)
            return;
        if (error.isEmpty())
            Q_EMIT self->recoverySheetPrinted();
        else
            self->setError(error);
    });
}

bool VaultController::saveRecoverySheet(const QUrl& url)
{
    const QString path = url.toLocalFile();
    if (recoveryKey_.isEmpty() || path.isEmpty())
        return false;
    const QString clean = QDir::cleanPath(path);
    const auto list = known();
    if (clean.startsWith(QDir::cleanPath(vaultsFolder()) + u'/')
        || std::ranges::any_of(list, [&](const Known& k) { return k.folder != u"onedrive:" && clean.startsWith(QDir::cleanPath(k.folder) + u'/'); })) {
        setError(tr("Don't keep the recovery sheet in the vault folder: anyone who gets the vault would have both."));
        return false;
    }
    QSaveFile file(path);
    const bool ok = file.open(QIODevice::WriteOnly) && file.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        && file.write(recoverySheet().text().toUtf8()) > 0
        && file.commit();
    if (!ok)
        setError(tr("The recovery sheet couldn't be saved."));
    return ok;
}

void VaultController::changePassword(const QString& oldPassword, const QString& newPassword)
{
    if (busy_ || status_ != Unlocked)
        return;
    if (newPassword.size() < minPasswordLength)
        return setError(tr("Use a master password of at least %1 characters.").arg(minPasswordLength));
    clearError();
    setBusy(true);
    auto oldPw = shared(secret(oldPassword)), newPw = shared(secret(newPassword));
    store_->read(secretName(openVault(shown_)), [=, this](const QByteArray& bytes, const QString& error) {
        if (!error.isEmpty()) {
            setBusy(false);
            return setError(tr("The secret key couldn't be read from the system's wallet: %1").arg(error));
        }
        auto key = shared(secret(bytes));
        run([=, vault = loaded_.value(shown_)] { return pm_vault_change_password(vault.get(), oldPw.get(), key.get(), newPw.get()); },
            [this](pm_status status) {
                setBusy(false);
                if (status != PM_OK)
                    return reportError(status);
                Q_EMIT passwordChanged();
                syncSoon_.start();
            });
    });
}

// ---------- Importing ----------

void VaultController::readImport(const QUrl& url)
{
    if (busy_ || status_ != Unlocked)
        return;
    clearError();
    QFile file(url.toLocalFile());
    if (!file.open(QIODevice::ReadOnly))
        return setError(tr("That file can't be read."));
    QByteArray json = file.readAll();
    Import import;
    const pm_status status = pm_import_read_enpass(
        openVault(shown_), {reinterpret_cast<const uint8_t*>(json.constData()), static_cast<size_t>(json.size())}, out(import));
    json.fill(0);
    if (status == PM_ERR_CORRUPT)
        return setError(tr("That isn't an Enpass JSON export. In Enpass, choose File > Export and the .json format."));
    if (status != PM_OK)
        return reportError(status);

    QVariantList items;
    int trashed = 0, duplicates = 0;
    pm_import_item item;
    for (size_t i = 0; pm_import_get(import.get(), i, &item) == PM_OK; ++i) {
        trashed += item.trashed;
        duplicates += item.likely_duplicate && !item.trashed;
        items << QVariantMap{{u"title"_s, toQString(item.title)}, {u"username"_s, toQString(item.username)},
                             {u"trashed"_s, item.trashed}, {u"duplicate"_s, item.likely_duplicate}};
    }
    QStringList warnings;
    for (size_t i = 0; i < pm_import_warning_count(import.get()); ++i)
        warnings << toQString(pm_import_warning(import.get(), i));
    import_ = std::move(import);
    importFile_ = file.fileName();
    Q_EMIT importReady({{u"items"_s, items}, {u"warnings"_s, warnings}, {u"total"_s, items.size()},
                        {u"trashed"_s, trashed}, {u"duplicates"_s, duplicates}});
}

void VaultController::runImport(bool includeTrashed, bool includeDuplicates)
{
    if (busy_ || status_ != Unlocked || !import_)
        return;
    clearError();
    setBusy(true);
    struct Result {
        pm_status status;
        size_t count;
    };
    run(
        [=, import = import_] {
            Result r{PM_OK, 0};
            r.status = pm_import_run(import.get(), includeTrashed, includeDuplicates, &r.count);
            return r;
        },
        [this](Result r) {
            import_.reset();
            setBusy(false);
            entriesChanged();
            if (r.status != PM_OK)
                reportError(r.status);
            else
                Q_EMIT importDone(static_cast<int>(r.count));
        });
}

void VaultController::closeImport()
{
    if (!busy_)
        import_.reset();
}

bool VaultController::deleteImportFile()
{
    const bool ok = !importFile_.isEmpty() && QFile::remove(importFile_);
    if (!ok)
        setError(tr("The export couldn't be deleted. Please delete it yourself: %1").arg(importFile_));
    importFile_.clear();
    return ok;
}

// ---------- Entries ----------

void VaultController::refresh()
{
    loadCategories();
    const bool searching = !searchText_.trimmed().isEmpty();
    std::vector<EntryModel::Source> found, trash;
    for (const OpenVault& v : shownVaults()) {
        List list, deleted;
        pm_vault_search(v.vault, Text(searchText_), 0, out(list));
        pm_vault_list_trash(v.vault, out(deleted));
        found.push_back({v.id, v.name, std::move(list)});
        trash.push_back({v.id, v.name, std::move(deleted)});
    }
    std::function<bool(const EntryModel::Source&, const pm_summary&)> keep;
    if (!category_.isEmpty() && !searching) { // a search looks everywhere
        QSet<QString> wanted{category_ == u"none" ? QString() : category_}; // and those inside of it
        for (const auto& c : std::as_const(categories_))
            if (c.toMap()[u"parents"_s].toStringList().contains(category_))
                wanted << c.toMap()[u"categoryId"_s].toString();
        keep = [this, wanted](const EntryModel::Source& from, const pm_summary& s) {
            return wanted.contains(categoryKeys_.value(toRef(from.vaultId, s.category)));
        };
    }
    entries_.setLists(std::move(found), searching ? EntryModel::ByScore : EntryModel::ByTitle, keep);
    trash_.setLists(std::move(trash), EntryModel::Newest);
}

// One vault's categories are known by their IDs. For several vaults, categories with the same name in the same place
// are shown as one, which is known by its path.
VaultController::Tree VaultController::buildTree(const QList<OpenVault>& vaults) const
{
    struct Node { QString key, name; };
    Tree tree;
    QHash<QString, QList<Node>> inside; // by the category around them
    QHash<QString, int> counts;         // items directly in each
    int all = 0;
    for (const OpenVault& v : vaults) {
        List categories, items;
        pm_vault_list_categories(v.vault, out(categories));
        pm_vault_list(v.vault, out(items));
        QHash<QString, QList<pm_summary>> children;
        pm_summary s;
        for (size_t i = 0; pm_list_get(categories.get(), i, &s) == PM_OK; ++i)
            children[toHex(s.category)] << s;
        const std::function<void(const pm_id&, const QString&)> add = [&](const pm_id& around, const QString& aroundKey) {
            for (const pm_summary& c : children.value(toHex(around))) {
                const QString name = toQString(c.title);
                const QString key = vaults.size() == 1 ? toHex(c.id) : aroundKey + u'/' + name.toCaseFolded();
                tree.keys[toRef(v.id, c.id)] = key;
                auto& siblings = inside[aroundKey];
                if (std::ranges::find(siblings, key, &Node::key) == siblings.end())
                    siblings << Node{key, name};
                add(c.id, key);
            }
        };
        add({}, {});
        for (size_t i = 0; pm_list_get(items.get(), i, &s) == PM_OK; ++i, ++all)
            ++counts[tree.keys.value(toRef(v.id, s.category))];
    }
    const std::function<int(const QString&, const QStringList&, const QString&)> add = [&](const QString& around, const QStringList& parents, const QString& path) {
        int total = 0;
        auto nodes = inside.value(around);
        std::ranges::stable_sort(nodes, [](const Node& a, const Node& b) { return a.name.compare(b.name, Qt::CaseInsensitive) < 0; });
        for (const Node& n : std::as_const(nodes)) {
            const qsizetype row = tree.rows.size();
            const QString ownPath = path + n.name;
            tree.rows << QVariant();
            const int count = counts.value(n.key) + add(n.key, parents + QStringList{n.key}, ownPath + u" / "_s);
            tree.rows[row] = QVariantMap{{u"categoryId"_s, n.key}, {u"name"_s, n.name}, {u"path"_s, ownPath}, {u"parents"_s, parents},
                                         {u"count"_s, count}, {u"hasChildren"_s, inside.contains(n.key)}};
            total += count;
        }
        return total;
    };
    add({}, {}, {});
    tree.totals = {{u"all"_s, all}, {u"none"_s, counts.value(QString())}};
    return tree;
}

QVariantList VaultController::categoriesOf(const QString& vaultId) const
{
    auto* vault = openVault(vaultId);
    return vault ? buildTree({OpenVault{vaultId, {}, vault}}).rows : QVariantList();
}

void VaultController::loadCategories()
{
    const auto vaults = shownVaults();
    const Tree tree = buildTree(vaults);
    categoryKeys_ = tree.keys;
    QVariantList templates;
    for (const OpenVault& v : vaults) {
        List list;
        pm_vault_list_templates(v.vault, out(list));
        pm_summary s;
        for (size_t i = 0; pm_list_get(list.get(), i, &s) == PM_OK; ++i)
            templates << QVariantMap{{u"entryId"_s, toRef(v.id, s.id)}, {u"title"_s, toQString(s.title)}, {u"vaultName"_s, v.name}};
    }

    // Only when something changed, as each signal makes the lists again.
    if (templates != templates_) {
        templates_ = templates;
        Q_EMIT templatesChanged();
    }
    if (tree.rows != categories_ || tree.totals != categoryTotals_) {
        categories_ = tree.rows;
        categoryTotals_ = tree.totals;
        Q_EMIT categoriesChanged();
    }
    const bool exists = category_.isEmpty() || (category_ == u"none" && !categories_.isEmpty())
        || std::ranges::any_of(categories_, [&](const QVariant& c) { return c.toMap()[u"categoryId"_s] == category_; });
    if (!exists) {
        category_.clear();
        Q_EMIT categoryChanged();
    }
}

void VaultController::setCategory(const QString& id)
{
    if (category_ == id)
        return;
    category_ = id;
    Q_EMIT categoryChanged();
    if (status_ == Unlocked)
        refresh();
}

bool VaultController::saveCategory(const QString& id, const QString& name, const QString& parent)
{
    if (all_) // which vault is it for?
        return false;
    pmx::Entry entry;
    const pm_id own = fromHex(id), in = parent.isEmpty() ? pm_id{} : fromHex(parent);
    pm_status s = id.isEmpty() ? pm_entry_new(openVault(shown_), Text(u"category"_s), out(entry)) : pm_entry_load(openVault(shown_), &own, out(entry));
    if (s == PM_OK)
        s = pm_entry_set_title(entry.get(), Text(name.trimmed()));
    if (s == PM_OK)
        s = pm_entry_set_category(entry.get(), &in);
    if (s == PM_OK)
        s = pm_entry_save(entry.get());
    if (s != PM_OK) {
        reportError(s);
        return false;
    }
    entriesChanged();
    return true;
}

void VaultController::removeCategory(const QString& hex)
{
    if (all_)
        return;
    const pm_id id = fromHex(hex);
    if (const pm_status s = pm_vault_remove_category(openVault(shown_), &id); s != PM_OK)
        reportError(s);
    entriesChanged();
}

void VaultController::setSearchText(const QString& text)
{
    if (searchText_ == text)
        return;
    searchText_ = text;
    Q_EMIT searchTextChanged();
    if (status_ == Unlocked)
        refresh();
}

void VaultController::entriesChanged()
{
    refresh();
    syncSoon_.start();
}

EntryEditor* VaultController::makeEditor(pm_status status, const QString& vaultId, pmx::Entry entry)
{
    if (status != PM_OK) {
        reportError(status);
        return nullptr;
    }
    auto* editor = new EntryEditor(this, vaultId, std::move(entry));
    QJSEngine::setObjectOwnership(editor, QJSEngine::JavaScriptOwnership);
    return editor;
}

EntryEditor* VaultController::newEntry(const QString& vaultId)
{
    const QString in = vaultId.isEmpty() ? shown_ : vaultId;
    pmx::Entry entry;
    const pm_status status = pm_entry_new(openVault(in), Text(u"login"_s), out(entry));
    if (status == PM_OK && !category_.isEmpty())
        for (auto i = categoryKeys_.cbegin(); i != categoryKeys_.cend(); ++i)
            if (const Ref category = fromRef(i.key()); i.value() == category_ && category.vaultId == in) {
                pm_entry_set_category(entry.get(), &category.id);
                break;
            }
    return makeEditor(status, in, std::move(entry));
}

EntryEditor* VaultController::newFromTemplate(const QString& ref)
{
    const auto [vaultId, id] = fromRef(ref);
    pmx::Entry entry;
    const pm_status status = pm_entry_new_from_template(openVault(vaultId), &id, out(entry));
    return makeEditor(status, vaultId, std::move(entry));
}

EntryEditor* VaultController::newTemplate()
{
    pmx::Entry entry;
    const pm_status status = pm_entry_new(openVault(shown_), Text(u"template"_s), out(entry));
    return makeEditor(status, shown_, std::move(entry));
}

EntryEditor* VaultController::templateFrom(EntryEditor* from)
{
    pmx::Entry entry;
    const pm_status status = pm_template_new_from_entry(from ? from->handle() : nullptr, out(entry));
    return makeEditor(status, from ? from->vaultId() : QString(), std::move(entry));
}

EntryEditor* VaultController::openEntry(const QString& ref)
{
    const auto [vaultId, id] = fromRef(ref);
    pmx::Entry entry;
    const pm_status status = pm_entry_load(openVault(vaultId), &id, out(entry));
    return makeEditor(status, vaultId, std::move(entry));
}

void VaultController::trashEntry(const QString& ref)
{
    const auto [vaultId, id] = fromRef(ref);
    if (const pm_status s = pm_vault_trash_entry(openVault(vaultId), &id); s != PM_OK)
        reportError(s);
    entriesChanged();
}

bool VaultController::moveEntry(const QString& ref, const QString& to)
{
    const auto [vaultId, id] = fromRef(ref);
    const pm_status s = pm_vault_move_entry(openVault(vaultId), &id, openVault(to));
    if (s != PM_OK)
        reportError(s);
    entriesChanged(); // even then, as it can be in both
    return s == PM_OK;
}

void VaultController::restoreEntry(const QString& ref)
{
    const auto [vaultId, id] = fromRef(ref);
    if (const pm_status s = pm_vault_restore_entry(openVault(vaultId), &id); s != PM_OK)
        reportError(s);
    entriesChanged();
}

void VaultController::emptyTrash() // of what is shown
{
    for (const OpenVault& v : shownVaults())
        if (const pm_status s = pm_vault_empty_trash(v.vault); s != PM_OK)
            reportError(s);
    entriesChanged();
}

static const QVariantMap generatorDefaults{
    {u"pronounceable"_s, false},
    {u"length"_s, 20}, {u"lower"_s, true}, {u"upper"_s, true}, {u"digits"_s, true}, {u"symbols"_s, true}, {u"avoidAmbiguous"_s, false},
    {u"words"_s, 6}, {u"wordUpper"_s, false}, {u"wordDigits"_s, false}, {u"separator"_s, u"-"_s},
};

QVariantMap VaultController::generatorOptions() const
{
    QVariantMap out = generatorDefaults;
    const QSettings settings;
    for (auto i = out.begin(); i != out.end(); ++i) {
        // Settings files only have text, so each value goes back to its own type.
        QVariant saved = settings.value(u"generator/"_s + i.key(), i.value());
        if (saved.convert(i.value().metaType()))
            i.value() = saved;
    }
    // Whatever the settings say, new passwords aren't weaker than the generator allows.
    out[u"length"_s] = std::clamp(out[u"length"_s].toInt(), 8, 64);
    out[u"words"_s] = std::clamp(out[u"words"_s].toInt(), 3, 12);
    if (!out[u"lower"_s].toBool() && !out[u"upper"_s].toBool() && !out[u"digits"_s].toBool() && !out[u"symbols"_s].toBool())
        out[u"lower"_s] = true;
    return out;
}

void VaultController::setGeneratorOptions(const QVariantMap& options)
{
    QSettings settings;
    for (auto i = generatorDefaults.begin(); i != generatorDefaults.end(); ++i)
        if (options.contains(i.key()))
            settings.setValue(u"generator/"_s + i.key(), options[i.key()]);
}

QVariantMap VaultController::generate(const QVariantMap& o) const
{
    const auto on = [&](const QString& name) { return o[name].toBool(); };
    Secret s;
    uint32_t bits = 0;
    if (on(u"pronounceable"_s)) {
        const Text separator(o[u"separator"_s].toString());
        const pm_passphrase_options p{sizeof p, o[u"words"_s].toUInt(), on(u"wordUpper"_s), on(u"wordDigits"_s), separator};
        pm_generate_passphrase(&p, out(s));
        pm_passphrase_bits(&p, &bits);
    } else {
        const pm_password_options p{sizeof p, o[u"length"_s].toUInt(), on(u"lower"_s), on(u"upper"_s), on(u"digits"_s),
                                    on(u"symbols"_s), on(u"avoidAmbiguous"_s)};
        pm_generate_password(&p, out(s));
        pm_password_bits(&p, &bits);
    }
    return {{u"password"_s, toQString(s.get())}, {u"bits"_s, bits}};
}

QString VaultController::generatePassphrase(int words) const
{
    return generate({{u"pronounceable"_s, true}, {u"words"_s, words}, {u"separator"_s, u"-"_s}})[u"password"_s].toString();
}

void VaultController::copySecret(const QString& text)
{
    clipboard_.copySecret(text);
    Q_EMIT copied();
}

// ---------- Sync ----------

void VaultController::sync()
{
    if (status_ != Unlocked)
        return;
    if (syncing_) {
        syncAgain_ = true;
        return;
    }
    syncing_ = true;
    Q_EMIT syncingChanged();
    struct Result {
        QString id, name;
        std::shared_ptr<pm_vault> vault;
        pm_status status = PM_OK;
        QStringList warnings;
    };
    QList<Result> work;
    for (const OpenVault& v : openVaults())
        work << Result{v.id, v.name, loaded_.value(v.id)};
    run(
        [work]() mutable {
            for (Result& r : work) { // those locked in the meantime fail right away
                Changes changes;
                r.status = pm_vault_sync(r.vault.get(), out(changes));
                for (size_t i = 0; i < pm_changes_warning_count(changes.get()); ++i)
                    r.warnings << (work.size() > 1 ? r.name + u": "_s : QString()) + toQString(pm_changes_warning(changes.get(), i));
            }
            return work;
        },
        [this](const QList<Result>& results) {
            syncing_ = false;
            Q_EMIT syncingChanged();
            const bool again = std::exchange(syncAgain_, false);
            if (status_ != Unlocked)
                return;
            QStringList warnings;
            bool offline = false, locked = false;
            for (const Result& r : results) {
                warnings << r.warnings;
                if (!open_.contains(r.id)) // locked and unlocked again meanwhile
                    continue;
                if (r.status == PM_ERR_KEY_CHANGED) {
                    if (r.id == data_ || r.id == mainVault()) {
                        lock();
                        return reportError(r.status);
                    }
                    pm_vault_lock(r.vault.get());
                    open_.remove(r.id);
                    locked = true;
                    setError(tr("The vault key of “%1” was replaced on another device. Unlock it again with its master password.").arg(r.name));
                } else if (r.status == PM_ERR_OFFLINE) {
                    offline = true;
                } else if (r.status != PM_OK && r.status != PM_ERR_CANCELLED && r.status != PM_ERR_LOCKED) {
                    reportError(r.status);
                }
            }
            if (!open_.contains(shown_)) {
                Q_EMIT closing(); // an open page can be from that vault
                shown_ = data_;
            }
            refresh();
            if (locked)
                Q_EMIT vaultsChanged();
            Q_EMIT oneDriveChanged();
            if (oneDriveSignInNeeded())
                setError(tr("Sign in to OneDrive again to keep syncing. Your changes are saved on this device."));
            else if (offline && usesOneDrive())
                setError(tr("OneDrive can't be reached. Your changes are saved on this device."));
            else if (offline)
                reportError(PM_ERR_OFFLINE);
            if (warnings_ != warnings) {
                warnings_ = warnings;
                Q_EMIT warningsChanged();
            }
            if (again)
                syncSoon_.start();
        });
}
