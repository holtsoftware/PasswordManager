#include "vaultcontroller.h"

#include <QCoreApplication>
#include <QDir>
#include <QEvent>
#include <QPointer>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>
#include <QUuid>
#include <QtConcurrentRun>
#include <chrono>

using namespace Qt::StringLiterals;
using namespace std::chrono_literals;
using namespace pmx;

namespace {

constexpr int maxFailures = 5;
constexpr int maxDaysWithoutPassword = 14;
constexpr int minPasswordLength = 12;

QString dataRoot() { return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + u"/vaults/"_s; }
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
    return u"secret-key-"_s + toHex(id);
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
    if (vault_)
        pm_vault_cancel_sync(vault_.get());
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

std::function<pm_status(pm_storage**)> VaultController::storageFor(const QString& folder) const
{
    if (folder == u"onedrive:")
        return [drive = oneDrive_](pm_storage** out) { return drive->createStorage(out); };
    return [folder](pm_storage** out) { return pm_storage_open_folder(Text(folder), out); };
}

void VaultController::openLocalVault()
{
    const QSettings settings;
    folder_ = settings.value(u"vault/folder"_s).toString();
    const QString data = settings.value(u"vault/data"_s).toString();
    if (folder_.isEmpty() || data.isEmpty())
        return;
    Storage storage;
    const Text dataDir(dataRoot() + data), cache(cacheDir());
    pm_config config{sizeof(pm_config), dataDir, cache};
    Vault vault;
    pm_status status = storageFor(folder_)(out(storage));
    if (status == PM_OK)
        status = pm_vault_open(&config, storage.get(), out(vault));
    vault_ = std::move(vault);
    // Even on failure: never offer to set up a new vault over one that can't be opened right now.
    setStatus(Locked);
    if (status != PM_OK)
        reportError(status);
}

void VaultController::setUp(const QUrl& url, std::function<Opened(const pm_config&, pm_storage*)> work, bool isNew)
{
    if (busy_ || status_ != Setup)
        return;
    const bool onedrive = url.scheme() == u"onedrive" && oneDriveReady_;
    const QString folder = onedrive ? u"onedrive:"_s : url.toLocalFile();
    if (folder.isEmpty() || (!onedrive && !QDir(folder).exists()))
        return setError(tr("Choose a folder for the vault."));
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
            };
            if (o.status != PM_OK) {
                o.vault.reset();
                fail();
                if (o.status == PM_ERR_CONFLICT)
                    setError(tr("That folder already has a vault. Choose \"Add existing vault\" instead."));
                else if (o.status == PM_ERR_NOT_FOUND)
                    setError(tr("There is no vault in that folder."));
                else if (o.status == PM_ERR_WRONG_CREDENTIALS)
                    setError(tr("The master password or secret key isn't right."));
                else
                    reportError(o.status);
                return;
            }
            const auto finish = [=, this] {
                vault_ = o.vault;
                folder_ = folder;
                QSettings settings;
                settings.setValue(u"vault/folder"_s, folder);
                settings.setValue(u"vault/data"_s, data);
                settings.sync();
                setBusy(false);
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

void VaultController::createVault(const QUrl& folder, const QString& name, const QString& password)
{
    if (password.size() < minPasswordLength)
        return setError(tr("Use a master password of at least %1 characters.").arg(minPasswordLength));
    auto pw = shared(secret(password));
    setUp(folder,
          [=](const pm_config& config, pm_storage* storage) {
              Opened o;
              Secret key;
              Vault vault;
              o.status = pm_vault_create(&config, storage, Text(name), pw.get(), out(key), out(vault));
              o.key = std::move(key);
              o.vault = std::move(vault);
              return o;
          },
          true);
}

void VaultController::addExistingVault(const QUrl& folder, const QString& password, const QString& secretKey)
{
    Secret key;
    if (pm_secret_key_parse(secret(secretKey.toUtf8()).get(), out(key)) != PM_OK)
        return setError(tr("That secret key has a typing mistake. It starts with PM1 and has 8 groups of 7 characters."));
    auto pw = shared(secret(password)), sharedKey = shared(std::move(key));
    setUp(folder,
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
    Secret name;
    pm_vault_get_name(vault_.get(), out(name));
    name_ = toQString(name.get());
    failures_ = 0;
    clearError();
    refresh();
    setStatus(Unlocked);
    syncRegularly_.start();
    idle_.start();
    if (!usesOneDrive() || oneDriveReady_)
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
    store_->read(secretName(vault_.get()), [=, this](QByteArray bytes, const QString& error) {
        if (!error.isEmpty()) {
            setBusy(false);
            return setError(tr("The secret key couldn't be read from the system's wallet: %1").arg(error));
        }
        auto key = shared(secret(std::exchange(bytes, {})));
        run([=, vault = vault_] { return pm_vault_unlock(vault.get(), pw.get(), key.get()); },
            [this](pm_status status) {
                setBusy(false);
                if (status != PM_OK) {
                    if (status == PM_ERR_WRONG_CREDENTIALS && ++failures_ >= maxFailures)
                        dropKeptKey();
                    return reportError(status);
                }
                lastPassword_ = QDateTime::currentDateTimeUtc();
                dropKeptKey();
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
    pm_vault_cancel_sync(vault_.get());
    keptKey_.reset();
    if (systemUnlockEnabled())
        pm_vault_export_key(vault_.get(), out(keptKey_));
    pm_vault_lock(vault_.get());
    clipboard_.clearSecret();
    entries_.setList({});
    trash_.setList({});
    import_.reset();
    closeRecoveryKey();
    setSearchText({});
    setStatus(Locked);
}

void VaultController::dropKeptKey()
{
    keptKey_.reset();
    Q_EMIT systemUnlockChanged();
}

bool VaultController::systemUnlockEnabled() const
{
    return systemUnlockSupported() && QSettings().value(u"unlock/system"_s, false).toBool();
}

void VaultController::setSystemUnlockEnabled(bool enabled)
{
    QSettings().setValue(u"unlock/system"_s, enabled);
    if (!enabled)
        keptKey_.reset();
    Q_EMIT systemUnlockChanged();
}

bool VaultController::systemUnlockReady() const
{
    return status_ == Locked && keptKey_ && lastPassword_.daysTo(QDateTime::currentDateTimeUtc()) < maxDaysWithoutPassword;
}

void VaultController::unlockWithSystem()
{
    if (busy_ || !systemUnlockReady())
        return;
    clearError();
    setBusy(true);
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

// ---------- Secret key and password ----------

void VaultController::showRecoveryKey(const QString& password)
{
    if (busy_ || status_ != Unlocked)
        return;
    clearError();
    setBusy(true);
    auto pw = shared(secret(password));
    store_->read(secretName(vault_.get()), [=, this](const QByteArray& bytes, const QString& error) {
        if (!error.isEmpty()) {
            setBusy(false);
            return setError(tr("The secret key couldn't be read from the system's wallet: %1").arg(error));
        }
        auto key = shared(secret(bytes));
        run([=, vault = vault_] { return pm_vault_check_password(vault.get(), pw.get(), key.get()); },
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

bool VaultController::saveRecoverySheet(const QUrl& url)
{
    const QString path = url.toLocalFile();
    if (recoveryKey_.isEmpty() || path.isEmpty())
        return false;
    if (!usesOneDrive() && QDir::cleanPath(path).startsWith(QDir::cleanPath(folder_) + u'/')) {
        setError(tr("Don't keep the recovery sheet in the vault folder: anyone who gets the vault would have both."));
        return false;
    }
    pm_id id{};
    pm_vault_get_id(vault_.get(), &id);
    QSaveFile file(path);
    const bool ok = file.open(QIODevice::WriteOnly) && file.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        && file.write(tr("Password Manager recovery sheet\n\nVault: %1\nVault ID: %2\nSecret key: %3\n\n"
                         "You need this secret key and your master password to open the vault on a new device.\n"
                         "Keep it somewhere safe, away from the vault itself. Don't write the master password on it.\n")
                          .arg(name_, toHex(id), recoveryKey_).toUtf8()) > 0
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
    store_->read(secretName(vault_.get()), [=, this](const QByteArray& bytes, const QString& error) {
        if (!error.isEmpty()) {
            setBusy(false);
            return setError(tr("The secret key couldn't be read from the system's wallet: %1").arg(error));
        }
        auto key = shared(secret(bytes));
        run([=, vault = vault_] { return pm_vault_change_password(vault.get(), oldPw.get(), key.get(), newPw.get()); },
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
        vault_.get(), {reinterpret_cast<const uint8_t*>(json.constData()), static_cast<size_t>(json.size())}, out(import));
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
    List list, trash;
    pm_vault_search(vault_.get(), Text(searchText_), 0, out(list));
    pm_vault_list_trash(vault_.get(), out(trash));
    entries_.setList(std::move(list));
    trash_.setList(std::move(trash));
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

EntryEditor* VaultController::newEntry()
{
    pmx::Entry entry;
    const pm_status status = pm_entry_new(vault_.get(), Text(u"login"_s), out(entry));
    if (status != PM_OK) {
        reportError(status);
        return nullptr;
    }
    auto* editor = new EntryEditor(this, std::move(entry));
    QJSEngine::setObjectOwnership(editor, QJSEngine::JavaScriptOwnership);
    return editor;
}

EntryEditor* VaultController::openEntry(const QString& hex)
{
    const pm_id id = fromHex(hex);
    pmx::Entry entry;
    const pm_status status = pm_entry_load(vault_.get(), &id, out(entry));
    if (status != PM_OK) {
        reportError(status);
        return nullptr;
    }
    auto* editor = new EntryEditor(this, std::move(entry));
    QJSEngine::setObjectOwnership(editor, QJSEngine::JavaScriptOwnership);
    return editor;
}

void VaultController::trashEntry(const QString& hex)
{
    const pm_id id = fromHex(hex);
    if (const pm_status s = pm_vault_trash_entry(vault_.get(), &id); s != PM_OK)
        reportError(s);
    entriesChanged();
}

void VaultController::restoreEntry(const QString& hex)
{
    const pm_id id = fromHex(hex);
    if (const pm_status s = pm_vault_restore_entry(vault_.get(), &id); s != PM_OK)
        reportError(s);
    entriesChanged();
}

void VaultController::emptyTrash()
{
    if (const pm_status s = pm_vault_empty_trash(vault_.get()); s != PM_OK)
        reportError(s);
    entriesChanged();
}

QString VaultController::generatePassword(int length, bool symbols) const
{
    const pm_password_options o{sizeof(pm_password_options), static_cast<uint32_t>(length), true, true, true, symbols, false};
    Secret s;
    pm_generate_password(&o, out(s));
    return toQString(s.get());
}

QString VaultController::generatePassphrase(int words) const
{
    Secret s;
    pm_generate_passphrase(static_cast<uint32_t>(words), out(s));
    return toQString(s.get());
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
        pm_status status;
        QStringList warnings;
    };
    run(
        [vault = vault_] {
            Changes changes;
            Result r{pm_vault_sync(vault.get(), out(changes)), {}};
            for (size_t i = 0; i < pm_changes_warning_count(changes.get()); ++i)
                r.warnings << toQString(pm_changes_warning(changes.get(), i));
            return r;
        },
        [this](const Result& r) {
            syncing_ = false;
            Q_EMIT syncingChanged();
            const bool again = std::exchange(syncAgain_, false);
            if (status_ != Unlocked)
                return;
            if (r.status == PM_ERR_KEY_CHANGED)
                lock();
            else
                refresh();
            Q_EMIT oneDriveChanged();
            if (oneDriveSignInNeeded())
                setError(tr("Sign in to OneDrive again to keep syncing. Your changes are saved on this device."));
            else if (r.status == PM_ERR_OFFLINE && usesOneDrive())
                setError(tr("OneDrive can't be reached. Your changes are saved on this device."));
            else if (r.status != PM_OK && r.status != PM_ERR_CANCELLED)
                reportError(r.status);
            if (warnings_ != r.warnings) {
                warnings_ = r.warnings;
                Q_EMIT warningsChanged();
            }
            if (again)
                syncSoon_.start();
        });
}
