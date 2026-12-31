#include "vaultcontroller.h"
#include "keyseal.h"

#include <QHash>
#include <QCoreApplication>
#include <QDataStream>
#include <QDir>
#include <QEvent>
#include <QGuiApplication>
#include <QPointer>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>
#include <QTimeZone>
#include <QUuid>
#include <QtConcurrentRun>
#include <chrono>
#include <functional>
#include <algorithm>

using namespace Qt::StringLiterals;
using namespace std::chrono_literals;
using namespace pmx;

namespace {

constexpr int maxFailures = 5;
constexpr int maxDaysWithoutPassword = 14;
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
QString fromSavedFolder(const QString& saved)
{
    if (saved.isEmpty() || saved == "onedrive:"_L1 || QDir::isAbsolutePath(saved))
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
    return u"secret-key-"_s + toHex(id);
}

QByteArray toBytes(const pm_secret* s)
{
    const pm_bytes b = pm_secret_data(s);
    return QByteArray(reinterpret_cast<const char*>(b.data), static_cast<qsizetype>(b.len));
}

QString sealedName(const QString& data) { return u"unlock-key-"_s + data; }
constexpr quint32 sealedVersion = 1;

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

QString VaultController::vaultsFolder() { return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + u"/Vaults"_s; }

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

void VaultController::saveKnown(const QList<Known>& list, const QString& current)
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
    s.setValue(u"currentVault"_s, current);
    s.sync();
    Q_EMIT vaultsChanged();
}

QVariantList VaultController::vaults() const
{
    QVariantList out;
    const auto list = known();
    for (const auto& k : list)
        out << QVariantMap{{u"vaultId"_s, k.data}, {u"name"_s, k.name}, {u"current"_s, k.data == data_}};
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
    folder_.clear();
    data_.clear();
    name_.clear();
    return true;
}

void VaultController::selectVault(const QString& id)
{
    const auto list = known();
    if ((id == data_ && status_ != Setup) || std::ranges::find(list, id, &Known::data) == list.end() || !closeVault())
        return;
    QSettings().setValue(u"currentVault"_s, id);
    openLocalVault();
    Q_EMIT vaultsChanged();
}

void VaultController::addAnother()
{
    if (status_ == Setup || !closeVault())
        return;
    setStatus(Setup);
    Q_EMIT vaultsChanged();
}

void VaultController::cancelAdding()
{
    if (busy_ || status_ != Setup)
        return;
    clearError();
    openLocalVault();
    Q_EMIT vaultsChanged();
}

void VaultController::openLocalVault()
{
    const auto list = known();
    if (list.isEmpty())
        return;
    const QString current = QSettings().value(u"currentVault"_s).toString();
    auto it = std::ranges::find(list, current, &Known::data);
    if (it == list.end())
        it = list.begin();
    folder_ = it->folder;
    data_ = it->data;
    name_ = it->name;
    Storage storage;
    const Text dataDir(dataRoot() + data_), cache(cacheDir());
    pm_config config{sizeof(pm_config), dataDir, cache};
    Vault vault;
    pm_status status = storageFor(folder_)(out(storage));
    if (status == PM_OK)
        status = pm_vault_open(&config, storage.get(), out(vault));
    vault_ = std::move(vault);
    // Even on failure: never offer to set up a new vault over one that can't be opened right now.
    setStatus(Locked);
    loadSealedKey();
    if (status != PM_OK)
        reportError(status);
}

void VaultController::setUp(const QString& folder, const QString& name, std::function<Opened(const pm_config&, pm_storage*)> work, bool isNew)
{
    if (busy_ || status_ != Setup)
        return;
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
                vault_ = o.vault;
                folder_ = folder;
                data_ = data;
                auto list = known();
                list << Known{name, folder, data};
                saveKnown(list, data);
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

void VaultController::createVault(const QString& name, const QString& password, bool onOneDrive)
{
    if (busy_ || status_ != Setup)
        return;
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
    if (busy_ || status_ != Setup)
        return;
    const bool onedrive = url.scheme() == u"onedrive" && oneDriveReady_;
    const QString folder = onedrive ? u"onedrive:"_s : QDir::cleanPath(url.toLocalFile());
    if (folder.isEmpty() || (!onedrive && !QDir(folder).exists()))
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
    Secret name;
    pm_vault_get_name(vault_.get(), out(name));
    name_ = toQString(name.get());
    auto list = known(); // it may have been renamed on another device
    if (const auto it = std::ranges::find(list, data_, &Known::data); it != list.end() && it->name != name_) {
        it->name = name_;
        saveKnown(list, data_);
    }
    failures_ = 0;
    clearError();
    refresh();
    setStatus(Unlocked);
    makeSealedKey();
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
    pm_vault_cancel_sync(vault_.get());
    keptKey_.reset();
    if (systemUnlockEnabled() && !usesSealedKey())
        pm_vault_export_key(vault_.get(), out(keptKey_));
    pm_vault_lock(vault_.get());
    clipboard_.clearSecret();
    entries_.setList({});
    trash_.setList({});
    categories_.clear();
    categoryTotals_.clear();
    templates_.clear();
    Q_EMIT categoriesChanged();
    Q_EMIT templatesChanged();
    setCategory({});
    import_.reset();
    closeRecoveryKey();
    setSearchText({});
    setStatus(Locked);
}

void VaultController::dropKeptKey()
{
    keptKey_.reset();
    if (!sealedKey_.isEmpty()) {
        sealedKey_ = {};
        store_->remove(sealedName(data_));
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
                store_->remove(sealedName(k.data));
    } else if (status_ == Unlocked) {
        makeSealedKey();
    }
    Q_EMIT systemUnlockChanged();
}

bool VaultController::systemUnlockReady() const
{
    if (usesSealedKey()) {
        const qint64 days = sealedKey_.lastPassword.daysTo(QDateTime::currentDateTimeUtc());
        return status_ == Locked && vault_ && !sealedKey_.isEmpty() && days >= 0 && days < maxDaysWithoutPassword;
    }
    return status_ == Locked && keptKey_ && lastPassword_.daysTo(QDateTime::currentDateTimeUtc()) < maxDaysWithoutPassword;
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
    store_->read(sealedName(data_), [this, data = data_](const QByteArray& bytes, const QString& error) {
        if (!error.isEmpty() || data != data_ || !sealedKey_.isEmpty() || !usesSealedKey())
            return;
        QDataStream s(bytes);
        s.setVersion(QDataStream::Qt_6_5);
        quint32 version = 0;
        qint64 time = 0;
        SealedKey k;
        s >> version >> time >> k.challenge >> k.sealed;
        if (s.status() != QDataStream::Ok || version != sealedVersion)
            return;
        k.lastPassword = QDateTime::fromSecsSinceEpoch(time, QTimeZone::UTC);
        sealedKey_ = k;
        Q_EMIT systemUnlockChanged();
    });
}

void VaultController::saveSealedKey()
{
    QByteArray bytes;
    QDataStream s(&bytes, QIODevice::WriteOnly);
    s.setVersion(QDataStream::Qt_6_5);
    s << sealedVersion << sealedKey_.lastPassword.toSecsSinceEpoch() << sealedKey_.challenge << sealedKey_.sealed;
    store_->write(sealedName(data_), bytes, [](const QString&) {}); // without it, the master password still works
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

static QVariantList toLogins(const pm_list* list)
{
    QVariantList out;
    pm_summary s;
    for (size_t i = 0; pm_list_get(list, i, &s) == PM_OK; ++i)
        out << QVariantMap{{u"entry"_s, toHex(s.id)}, {u"title"_s, toQString(s.title)}, {u"username"_s, toQString(s.username)}};
    return out;
}

std::optional<QVariantList> VaultController::loginsFor(const QString& origin) const
{
    List list;
    if (status_ != Unlocked || pm_vault_find_for_url(vault_.get(), Text(origin), out(list)) != PM_OK)
        return {};
    return toLogins(list.get());
}

QVariantList VaultController::searchLogins(const QString& text) const
{
    List list;
    if (status_ != Unlocked || text.trimmed().isEmpty() || pm_vault_search(vault_.get(), Text(text), 20, out(list)) != PM_OK)
        return {};
    return toLogins(list.get());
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

RecoverySheet VaultController::recoverySheet() const
{
    pm_id id{};
    pm_vault_get_id(vault_.get(), &id);
    return {name_, toHex(id), recoveryKey_};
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
    if (clean.startsWith(QDir::cleanPath(vaultsFolder()) + u'/') || (!usesOneDrive() && clean.startsWith(QDir::cleanPath(folder_) + u'/'))) {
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
    loadCategories();
    pm_vault_search(vault_.get(), Text(searchText_), 0, out(list));
    pm_vault_list_trash(vault_.get(), out(trash));
    if (category_.isEmpty() || !searchText_.trimmed().isEmpty()) { // a search looks everywhere
        entries_.setList(std::move(list));
    } else {
        QStringList shown{category_ == u"none" ? QString() : category_}; // and those inside of it
        for (const auto& c : std::as_const(categories_))
            if (c.toMap()[u"parents"_s].toStringList().contains(category_))
                shown << c.toMap()[u"categoryId"_s].toString();
        entries_.setList(std::move(list), [&](const pm_summary& s) {
            return shown.contains(s.category == pm_id{} ? QString() : toHex(s.category));
        });
    }
    trash_.setList(std::move(trash));
}

void VaultController::loadCategories()
{
    struct Node { QString id, name; };
    QHash<QString, QList<Node>> inside; // by the category around them, in order of name
    QHash<QString, int> counts;         // items directly in each
    QVariantList templates;
    List categories, templateList, all;
    pm_vault_list_categories(vault_.get(), out(categories));
    pm_vault_list_templates(vault_.get(), out(templateList));
    pm_vault_list(vault_.get(), out(all));
    const auto parent = [](const pm_summary& s) { return s.category == pm_id{} ? QString() : toHex(s.category); };
    pm_summary s;
    for (size_t i = 0; pm_list_get(categories.get(), i, &s) == PM_OK; ++i)
        inside[parent(s)] << Node{toHex(s.id), toQString(s.title)};
    for (size_t i = 0; pm_list_get(templateList.get(), i, &s) == PM_OK; ++i)
        templates << QVariantMap{{u"entryId"_s, toHex(s.id)}, {u"title"_s, toQString(s.title)}};
    for (size_t i = 0; pm_list_get(all.get(), i, &s) == PM_OK; ++i)
        ++counts[parent(s)];

    QVariantList tree;
    const std::function<int(const QString&, const QStringList&, const QString&)> add = [&](const QString& in, const QStringList& parents, const QString& path) {
        int total = 0;
        for (const Node& n : inside.value(in)) {
            const qsizetype row = tree.size();
            const QString ownPath = path + n.name;
            tree << QVariant();
            const int count = counts.value(n.id) + add(n.id, parents + QStringList{n.id}, ownPath + u" / "_s);
            tree[row] = QVariantMap{{u"categoryId"_s, n.id}, {u"name"_s, n.name}, {u"path"_s, ownPath}, {u"parents"_s, parents},
                                    {u"count"_s, count}, {u"hasChildren"_s, inside.contains(n.id)}};
            total += count;
        }
        return total;
    };
    add({}, {}, {});
    const QVariantMap totals{{u"all"_s, static_cast<int>(pm_list_count(all.get()))}, {u"none"_s, counts.value(QString())}};

    // Only when something changed, as each signal makes the lists again.
    if (templates != templates_) {
        templates_ = templates;
        Q_EMIT templatesChanged();
    }
    if (tree != categories_ || totals != categoryTotals_) {
        categories_ = tree;
        categoryTotals_ = totals;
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
    pmx::Entry entry;
    const pm_id own = fromHex(id), in = parent.isEmpty() ? pm_id{} : fromHex(parent);
    pm_status s = id.isEmpty() ? pm_entry_new(vault_.get(), Text(u"category"_s), out(entry)) : pm_entry_load(vault_.get(), &own, out(entry));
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
    const pm_id id = fromHex(hex);
    if (const pm_status s = pm_vault_remove_category(vault_.get(), &id); s != PM_OK)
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

EntryEditor* VaultController::makeEditor(pm_status status, pmx::Entry entry)
{
    if (status != PM_OK) {
        reportError(status);
        return nullptr;
    }
    auto* editor = new EntryEditor(this, std::move(entry));
    QJSEngine::setObjectOwnership(editor, QJSEngine::JavaScriptOwnership);
    return editor;
}

EntryEditor* VaultController::newEntry()
{
    pmx::Entry entry;
    const pm_status status = pm_entry_new(vault_.get(), Text(u"login"_s), out(entry));
    if (status == PM_OK && !category_.isEmpty() && category_ != u"none") {
        const pm_id id = fromHex(category_);
        pm_entry_set_category(entry.get(), &id);
    }
    return makeEditor(status, std::move(entry));
}

EntryEditor* VaultController::newFromTemplate(const QString& hex)
{
    const pm_id id = fromHex(hex);
    pmx::Entry entry;
    const pm_status status = pm_entry_new_from_template(vault_.get(), &id, out(entry));
    return makeEditor(status, std::move(entry));
}

EntryEditor* VaultController::newTemplate()
{
    pmx::Entry entry;
    const pm_status status = pm_entry_new(vault_.get(), Text(u"template"_s), out(entry));
    return makeEditor(status, std::move(entry));
}

EntryEditor* VaultController::templateFrom(EntryEditor* from)
{
    pmx::Entry entry;
    const pm_status status = pm_template_new_from_entry(from ? from->handle() : nullptr, out(entry));
    return makeEditor(status, std::move(entry));
}

EntryEditor* VaultController::openEntry(const QString& hex)
{
    const pm_id id = fromHex(hex);
    pmx::Entry entry;
    const pm_status status = pm_entry_load(vault_.get(), &id, out(entry));
    return makeEditor(status, std::move(entry));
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
        [this, vault = vault_](const Result& r) {
            syncing_ = false;
            Q_EMIT syncingChanged();
            const bool again = std::exchange(syncAgain_, false);
            if (status_ == Locked && !vault_) // perhaps because this sync still had it. Queued, to let go of it first.
                QMetaObject::invokeMethod(this, [this] {
                    if (status_ == Locked && !vault_) {
                        clearError();
                        openLocalVault();
                    }
                }, Qt::QueuedConnection);
            if (status_ != Unlocked)
                return;
            if (vault != vault_) // another vault was opened meanwhile
                return syncSoon_.start();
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
