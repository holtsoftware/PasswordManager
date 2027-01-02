#pragma once
#include "keyseal.h"
#include "clipboard.h"
#include "documentstorage.h"
#include "entryeditor.h"
#include "entrymodel.h"
#include "onedrive.h"
#include "platform.h"
#include "recoverysheet.h"
#include "pm.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QObject>
#include <QQmlEngine>
#include <QSet>
#include <QTimer>
#include <QUrl>
#include <optional>

// Connects the UI to the core library. Slow work runs in the background, everything else on the UI thread.
class VaultController : public QObject {
    Q_OBJECT
    QML_NAMED_ELEMENT(Vault)
    QML_SINGLETON
    Q_PROPERTY(Status status READ status NOTIFY statusChanged)
    Q_PROPERTY(bool busy READ isBusy NOTIFY busyChanged)
    Q_PROPERTY(bool syncing READ isSyncing NOTIFY syncingChanged)
    Q_PROPERTY(QString error READ error NOTIFY errorChanged)
    Q_PROPERTY(QStringList warnings READ warnings NOTIFY warningsChanged)
    Q_PROPERTY(QString name READ name NOTIFY vaultsChanged) // of what is shown, or of the vault to unlock
    Q_PROPERTY(QVariantList vaults READ vaults NOTIFY vaultsChanged) // {vaultId, name, current, main, open}, all on this device
    Q_PROPERTY(bool allVaults READ allVaults NOTIFY vaultsChanged) // everything in all open vaults is shown
    Q_PROPERTY(bool canAddVault READ canAddVault NOTIFY vaultsChanged)
    Q_PROPERTY(bool adding READ isAdding NOTIFY statusChanged) // setting up another vault while unlocked
    Q_PROPERTY(QString vaultsFolder READ vaultsFolder CONSTANT)
    Q_PROPERTY(QString recoveryKey READ recoveryKey NOTIFY recoveryKeyChanged) // empty unless being shown
    Q_PROPERTY(QString searchText READ searchText WRITE setSearchText NOTIFY searchTextChanged)
    // The tree, from top to bottom: {categoryId, name, path, parents, count, hasChildren}. `parents` starts at the top.
    Q_PROPERTY(QVariantList categories READ categories NOTIFY categoriesChanged)
    Q_PROPERTY(QVariantMap categoryTotals READ categoryTotals NOTIFY categoriesChanged) // {all, none}
    Q_PROPERTY(QString category READ category WRITE setCategory NOTIFY categoryChanged) // shown now. Empty for all, or "none"
    Q_PROPERTY(QVariantList templates READ templates NOTIFY templatesChanged) // {entryId, title, vaultName}
    Q_PROPERTY(EntryModel* entries READ entries CONSTANT)
    Q_PROPERTY(EntryModel* trash READ trash CONSTANT)
    Q_PROPERTY(bool oneDriveSupported READ oneDriveSupported CONSTANT)
    Q_PROPERTY(bool oneDriveReady READ oneDriveReady NOTIFY oneDriveChanged) // signed in
    Q_PROPERTY(bool oneDriveSignInNeeded READ oneDriveSignInNeeded NOTIFY oneDriveChanged) // for the current vault
    Q_PROPERTY(bool fillSettingsSupported READ fillSettingsSupported CONSTANT)
    Q_PROPERTY(bool systemUnlockSupported READ systemUnlockSupported NOTIFY systemUnlockChanged)
    Q_PROPERTY(bool systemUnlockAfterRestart READ systemUnlockAfterRestart NOTIFY systemUnlockChanged)
    Q_PROPERTY(QString systemUnlockName READ systemUnlockName NOTIFY systemUnlockChanged)
    Q_PROPERTY(bool systemUnlockEnabled READ systemUnlockEnabled WRITE setSystemUnlockEnabled NOTIFY systemUnlockChanged)
    Q_PROPERTY(bool systemUnlockReady READ systemUnlockReady NOTIFY systemUnlockChanged) // can be used right now
public:
    enum Status { Setup, Locked, Unlocked };
    Q_ENUM(Status)

    VaultController(std::unique_ptr<SecretStore> store, std::unique_ptr<SystemAuth> auth, QObject* parent = nullptr);
    ~VaultController() override;
    static void setInstance(VaultController* c) { instance_ = c; }
    static VaultController* create(QQmlEngine*, QJSEngine*);

    Status status() const { return status_; }
    bool isBusy() const { return busy_; }
    bool isSyncing() const { return syncing_ || opening_; }
    QString error() const { return error_; }
    QStringList warnings() const { return warnings_; }
    QString name() const;
    bool allVaults() const { return status_ == Unlocked && all_; }
    bool canAddVault() const { return known().size() < maxVaults; }
    bool isAdding() const { return adding_; }
    static constexpr int maxVaults = 10;
    QString recoveryKey() const { return recoveryKey_; }
    QString searchText() const { return searchText_; }
    void setSearchText(const QString& text);
    QVariantList categories() const { return categories_; }
    QVariantMap categoryTotals() const { return categoryTotals_; }
    QString category() const { return category_; }
    void setCategory(const QString& id);
    QVariantList templates() const { return templates_; }
    EntryModel* entries() { return &entries_; }
    EntryModel* trash() { return &trash_; }
    bool oneDriveSupported() const;
    bool oneDriveReady() const { return oneDriveReady_; }
    bool oneDriveSignInNeeded() const { return usesOneDrive() && oneDrive_->signInNeeded(); }
    bool fillSettingsSupported() const { return bool(fillSettings_); }
    void setFillSettings(std::function<void()> open) { fillSettings_ = std::move(open); } // for tests
    bool systemUnlockSupported() const { return auth_->available(); }
    bool systemUnlockAfterRestart() const { return auth_->canSign(); }
    static QString systemUnlockName() { return systemAuthName(); }
    bool systemUnlockEnabled() const;
    void setSystemUnlockEnabled(bool enabled);
    bool systemUnlockReady() const;

    // Where new vaults go, each in its own folder.
    static QString vaultsFolder();
    // For folders that Android only gives access to as documents, with an address that starts with "content://".
    static std::function<std::shared_ptr<DocumentTree>(QString address)> openDocuments;
    static std::function<QString(QString address)> keepDocuments; // also after a restart; empty if that isn't allowed
    static QByteArray fillList(); // for FillVaults: which vaults there are, the main one first
    QVariantList vaults() const;
    // Vaults in that folder that aren't set up on this device yet: {name, folder}
    Q_INVOKABLE QVariantList foundVaults() const;
    // The main vault has the keys of the others, so unlocking it opens them all. While locked, selecting another
    // vault is for unlocking only that one. While unlocked, it changes what is shown, or emits vaultLocked().
    // "all" shows everything.
    Q_INVOKABLE void selectVault(const QString& vaultId);
    Q_INVOKABLE void unlockVault(const QString& vaultId, const QString& password); // one the main vault can't open yet
    Q_INVOKABLE void setMainVault(const QString& vaultId); // it has to be open
    Q_INVOKABLE void addAnother(); // shows the setup page
    Q_INVOKABLE void cancelAdding();

    Q_INVOKABLE void signInToOneDrive();
    Q_INVOKABLE void createVault(const QString& name, const QString& password, bool onOneDrive = false);
    // The folder is a local one, or "onedrive:" after signing in.
    Q_INVOKABLE void addExistingVault(const QUrl& folder, const QString& password, const QString& secretKey);
    Q_INVOKABLE void unlock(const QString& password);
    Q_INVOKABLE void unlockWithSystem();
    Q_INVOKABLE void openFillSettings() { if (fillSettings_) fillSettings_(); } // the system's page to let this app fill in logins
    Q_INVOKABLE void lock();
    Q_INVOKABLE void sync();
    Q_INVOKABLE void showRecoveryKey(const QString& password);
    Q_INVOKABLE void closeRecoveryKey();
    Q_INVOKABLE bool saveRecoverySheet(const QUrl& file);
    Q_INVOKABLE void printRecoverySheet(); // opens the system's print window
    Q_INVOKABLE void changePassword(const QString& oldPassword, const QString& newPassword);
    // Importing from Enpass: read the file, look at the preview, then import.
    Q_INVOKABLE void readImport(const QUrl& file);
    Q_INVOKABLE void runImport(bool includeTrashed, bool includeDuplicates);
    Q_INVOKABLE void closeImport();
    Q_INVOKABLE bool deleteImportFile();
    Q_INVOKABLE bool saveCategory(const QString& id, const QString& name, const QString& parent); // an empty id for a new one
    Q_INVOKABLE void removeCategory(const QString& id); // what is in it moves up
    Q_INVOKABLE QVariantList categoriesOf(const QString& vaultId) const; // the same as `categories`, for one vault
    Q_INVOKABLE EntryEditor* newEntry(const QString& vaultId = {}); // in the category that is shown
    Q_INVOKABLE EntryEditor* newFromTemplate(const QString& id);
    Q_INVOKABLE EntryEditor* newTemplate();
    Q_INVOKABLE EntryEditor* templateFrom(EntryEditor* entry); // without its values
    Q_INVOKABLE EntryEditor* openEntry(const QString& id);
    Q_INVOKABLE void trashEntry(const QString& id);
    Q_INVOKABLE bool moveEntry(const QString& id, const QString& vaultId); // to another open vault
    Q_INVOKABLE void restoreEntry(const QString& id);
    Q_INVOKABLE void emptyTrash();
    // The options that were used last. See their defaults in vaultcontroller.cpp.
    Q_INVOKABLE QVariantMap generatorOptions() const;
    Q_INVOKABLE void setGeneratorOptions(const QVariantMap& options);
    Q_INVOKABLE QVariantMap generate(const QVariantMap& options) const; // {password, bits}
    Q_INVOKABLE QString generatePassphrase(int words) const;
    Q_INVOKABLE void copyText(const QString& text) { clipboard_.copy(text); }
    Q_INVOKABLE void copySecret(const QString& text);
    Q_INVOKABLE void clearError();

    // For filling in logins, from all open vaults. {entry, title, username} for each that belongs to this website.
    std::optional<QVariantList> loginsFor(const QString& origin) const;
    // The same for a search by the user, who decides if they fit.
    QVariantList searchLogins(const QString& text) const;
    // {username, password, otp}, or empty if it can't be read.
    QVariantMap loginValues(const QString& entry);
    // What to do with a login that the user typed. {state, entry, title}, where the state is "new", "known", or "changed"
    // if the entry has another password. Empty if it can't be saved. Without a website, `name` is the app's name, and as
    // any app can choose that, it never changes an entry.
    QVariantMap compareLogin(const QString& origin, const QString& name, const QString& username, const QString& password);
    // `entry` is the one to change, or empty for a new one. Fails if compareLogin() doesn't say the same anymore.
    bool saveLogin(const QString& origin, const QString& name, const QString& username, const QString& password, const QString& entry);

    void entriesChanged(); // after a local edit: refreshes the lists and syncs soon
    void reportError(pm_status status);
    struct OpenVault {
        QString id, name;
        pm_vault* vault;
    };
    QList<OpenVault> openVaults() const;
    pm_vault* openVault(const QString& vaultId) const; // null if it isn't open
    OpenVault shownVault() const; // for what needs one vault. With all of them shown, the one shown before
    QString vaultName(const QString& vaultId) const;
    // Check that it's really the user. `done` isn't called if `context` is gone by then.
    void verifyPassword(const QString& password, QObject* context, std::function<void(bool)> done);
    void verifyWithSystem(QObject* context, std::function<void(bool)> done);

Q_SIGNALS:
    void statusChanged();
    void vaultsChanged();
    void busyChanged();
    void syncingChanged();
    void errorChanged();
    void warningsChanged();
    void recoveryKeyChanged();
    void searchTextChanged();
    void categoriesChanged();
    void categoryChanged();
    void templatesChanged();
    void systemUnlockChanged();
    void aboutToLock(); // the last chance to save
    void closing(); // another vault will be opened
    void vaultLocked(const QString& vaultId, const QString& name); // it needs its own password
    void oneDriveChanged();
    void copied();
    void recoverySheetPrinted();
    void passwordChanged();
    void importReady(const QVariantMap& preview); // {items, warnings, total, trashed, duplicates}
    void importDone(int count);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    struct Opened {
        pm_status status = PM_OK;
        std::shared_ptr<pm_vault> vault;
        std::shared_ptr<pm_secret> key;
    };
    struct Known { // a vault that is set up on this device
        QString name, folder, data; // data: the name of its local copy's folder, which also identifies it
    };
    static QList<Known> known();
    void saveKnown(const QList<Known>& list);
    static QString mainVault();
    bool closeVault();
    void setError(const QString& text);
    void setStatus(Status status);
    void setBusy(bool busy);
    bool usesOneDrive() const; // any open vault
    // Vaults stay loaded once they were used, because a vault can only be loaded once at a time.
    std::shared_ptr<pm_vault> load(const Known& vault, pm_status& status);
    void openOthers();
    void show(const QString& vaultId);
    void nameChanged(const QString& vaultId);
    struct Tree {
        QVariantList rows;
        QVariantMap totals;
        QHash<QString, QString> keys; // of each category, by its reference. With several vaults, same names share one
    };
    Tree buildTree(const QList<OpenVault>& vaults) const;
    QList<OpenVault> shownVaults() const;
    QHash<QString, std::shared_ptr<pm_vault>> loaded_;
    QSet<QString> open_;
    QString shown_; // the vault, also if all are shown
    bool all_ = false, adding_ = false, opening_ = false, openAgain_ = false, chosen_ = false;
    QHash<QString, QString> categoryKeys_;
    std::function<pm_status(pm_storage**)> storageFor(const QString& folder) const;
    void openLocalVault(const QString& vaultId = {}); // the main vault, unless told otherwise
    void setUp(const QString& folder, const QString& name, std::function<Opened(const pm_config&, pm_storage*)> work, bool isNew);
    void unlocked();
    void refresh();
    void dropKeptKey();
    bool usesSealedKey() const { return systemUnlockEnabled() && auth_->canSign(); }
    void loadSealedKey();
    void loadCategories();
    EntryEditor* makeEditor(pm_status status, const QString& vaultId, pmx::Entry entry);
    QVariantList categories_, templates_;
    QVariantMap categoryTotals_;
    QString category_;
    RecoverySheet recoverySheet() const;
    void checkSystemUnlock();
    void saveSealedKey();
    void makeSealedKey();
    void unlockWithSealedKey();
    // Runs `work` in the background and `done` with its result on the UI thread.
    template <class Work, class Done>
    void run(Work work, Done done);

    static inline VaultController* instance_ = nullptr;
    std::unique_ptr<SecretStore> store_;
    std::unique_ptr<SystemAuth> auth_;
    std::function<void()> fillSettings_ = fillSettings();
    std::shared_ptr<OneDrive> oneDrive_;
    bool oneDriveReady_ = false;
    std::shared_ptr<pm_vault> vault_; // the one that is unlocked with a password or fingerprint, usually the main vault
    Clipboard clipboard_;
    EntryModel entries_, trash_;
    QTimer syncSoon_, syncRegularly_, idle_;
    Status status_ = Setup;
    bool busy_ = false, syncing_ = false, syncAgain_ = false, lockWhenDone_ = false;
    QString error_, name_, recoveryKey_, searchText_, data_;
    QStringList warnings_;
    std::shared_ptr<pm_import> import_;
    QString importFile_;
    pmx::Secret keptKey_; // the vault key while locked, for unlocking through polkit
    SealedKey sealedKey_;
    bool sealing_ = false;
    QDateTime lastPassword_;
    int failures_ = 0;
};
