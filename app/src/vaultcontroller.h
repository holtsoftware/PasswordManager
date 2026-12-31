#pragma once
#include "clipboard.h"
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
    Q_PROPERTY(QString name READ name NOTIFY statusChanged)
    Q_PROPERTY(QVariantList vaults READ vaults NOTIFY vaultsChanged) // {vaultId, name, current}, all on this device
    Q_PROPERTY(QString vaultsFolder READ vaultsFolder CONSTANT)
    Q_PROPERTY(QString recoveryKey READ recoveryKey NOTIFY recoveryKeyChanged) // empty unless being shown
    Q_PROPERTY(QString searchText READ searchText WRITE setSearchText NOTIFY searchTextChanged)
    // The tree, from top to bottom: {categoryId, name, path, parents, count, hasChildren}. `parents` starts at the top.
    Q_PROPERTY(QVariantList categories READ categories NOTIFY categoriesChanged)
    Q_PROPERTY(QVariantMap categoryTotals READ categoryTotals NOTIFY categoriesChanged) // {all, none}
    Q_PROPERTY(QString category READ category WRITE setCategory NOTIFY categoryChanged) // shown now. Empty for all, or "none"
    Q_PROPERTY(QVariantList templates READ templates NOTIFY templatesChanged) // {entryId, title}
    Q_PROPERTY(EntryModel* entries READ entries CONSTANT)
    Q_PROPERTY(EntryModel* trash READ trash CONSTANT)
    Q_PROPERTY(bool oneDriveSupported READ oneDriveSupported CONSTANT)
    Q_PROPERTY(bool oneDriveReady READ oneDriveReady NOTIFY oneDriveChanged) // signed in
    Q_PROPERTY(bool oneDriveSignInNeeded READ oneDriveSignInNeeded NOTIFY oneDriveChanged) // for the current vault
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
    bool isSyncing() const { return syncing_; }
    QString error() const { return error_; }
    QStringList warnings() const { return warnings_; }
    QString name() const { return name_; }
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
    bool systemUnlockSupported() const { return auth_->available(); }
    bool systemUnlockAfterRestart() const { return auth_->canSign(); }
    static QString systemUnlockName() { return systemAuthName(); }
    bool systemUnlockEnabled() const;
    void setSystemUnlockEnabled(bool enabled);
    bool systemUnlockReady() const;

    // Where new vaults go, each in its own folder.
    static QString vaultsFolder();
    QVariantList vaults() const;
    // Vaults in that folder that aren't set up on this device yet: {name, folder}
    Q_INVOKABLE QVariantList foundVaults() const;
    // One vault is open at a time. Both of these lock the current one.
    Q_INVOKABLE void selectVault(const QString& vaultId);
    Q_INVOKABLE void addAnother(); // shows the setup page
    Q_INVOKABLE void cancelAdding();

    Q_INVOKABLE void signInToOneDrive();
    Q_INVOKABLE void createVault(const QString& name, const QString& password, bool onOneDrive = false);
    // The folder is a local one, or "onedrive:" after signing in.
    Q_INVOKABLE void addExistingVault(const QUrl& folder, const QString& password, const QString& secretKey);
    Q_INVOKABLE void unlock(const QString& password);
    Q_INVOKABLE void unlockWithSystem();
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
    Q_INVOKABLE EntryEditor* newEntry(); // in the category that is shown
    Q_INVOKABLE EntryEditor* newFromTemplate(const QString& id);
    Q_INVOKABLE EntryEditor* newTemplate();
    Q_INVOKABLE EntryEditor* templateFrom(EntryEditor* entry); // without its values
    Q_INVOKABLE EntryEditor* openEntry(const QString& id);
    Q_INVOKABLE void trashEntry(const QString& id);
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

    // For filling in logins. {entry, title, username} for each that belongs to this website.
    std::optional<QVariantList> loginsFor(const QString& origin) const;
    // The same for a search by the user, who decides if they fit.
    QVariantList searchLogins(const QString& text) const;
    // {username, password, otp}, or empty if it can't be read.
    QVariantMap loginValues(const QString& entry);

    void entriesChanged(); // after a local edit: refreshes the lists and syncs soon
    void reportError(pm_status status);
    pm_vault* vault() const { return vault_.get(); }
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
    void saveKnown(const QList<Known>& list, const QString& current);
    bool closeVault();
    void setError(const QString& text);
    void setStatus(Status status);
    void setBusy(bool busy);
    bool usesOneDrive() const { return folder_ == QLatin1String("onedrive:"); }
    std::function<pm_status(pm_storage**)> storageFor(const QString& folder) const;
    void openLocalVault();
    void setUp(const QString& folder, const QString& name, std::function<Opened(const pm_config&, pm_storage*)> work, bool isNew);
    void unlocked();
    void refresh();
    void dropKeptKey();
    // Unlocking with a saved copy of the vault key, encrypted with a signature from the system.
    struct SealedKey {
        QDateTime lastPassword; // when the master password was last used
        QByteArray challenge, sealed;
        bool isEmpty() const { return sealed.isEmpty(); }
    };
    bool usesSealedKey() const { return systemUnlockEnabled() && auth_->canSign(); }
    void loadSealedKey();
    void loadCategories();
    EntryEditor* makeEditor(pm_status status, pmx::Entry entry);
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
    std::shared_ptr<OneDrive> oneDrive_;
    bool oneDriveReady_ = false;
    std::shared_ptr<pm_vault> vault_;
    Clipboard clipboard_;
    EntryModel entries_, trash_;
    QTimer syncSoon_, syncRegularly_, idle_;
    Status status_ = Setup;
    bool busy_ = false, syncing_ = false, syncAgain_ = false, lockWhenDone_ = false;
    QString error_, name_, recoveryKey_, searchText_, folder_, data_;
    QStringList warnings_;
    std::shared_ptr<pm_import> import_;
    QString importFile_;
    pmx::Secret keptKey_; // the vault key while locked, for unlocking through polkit
    SealedKey sealedKey_;
    bool sealing_ = false;
    QDateTime lastPassword_;
    int failures_ = 0;
};
