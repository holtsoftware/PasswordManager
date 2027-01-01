#pragma once
#include "pm.h"

#include <QList>
#include <optional>

// The vaults as the iPhone's autofill sees them. It is a program of its own, which can run while the app has its vaults
// open. So it has its own encrypted copies, like another device, and gets changes from the vaults' folders. It changes
// nothing. Only needs QtCore, because iOS gives such programs little memory. Can be used from any one thread at a time.
class FillVaults {
public:
    struct Login {
        QString ref, title, username, vaultName;
    };
    struct Values {
        QString username, password, otp;
    };
    // `list` is from VaultController::fillList(). Empty if the app has no vaults that are kept in a folder.
    FillVaults(const QByteArray& list, const QString& vaultsFolder, const QString& dataFolder);

    bool isEmpty() const { return vaults_.isEmpty(); }
    QString name() const { return isEmpty() ? QString() : vaults_.first().name; } // the vault to unlock, which opens the others
    // The names under which the app keeps these. Empty if the vault can't be opened.
    QString secretKeyName();
    QString sealedKeyName() const;

    pm_status unlock(const QString& password, const QByteArray& secretKey);
    pm_status unlockWithSignature(const QByteArray& sealedKey, const QByteArray& signature);
    void lock();

    QList<Login> find(const QString& url) const; // strict, for a website or the website of an app
    QList<Login> search(const QString& text) const;
    std::optional<Values> values(const QString& ref) const;

private:
    struct Known {
        QString data, name, folder;
        std::shared_ptr<pm_vault> vault;
    };
    pm_status open(Known& k);
    void startOver(Known& k);
    pm_status refresh(Known& k);
    template <class Unlock>
    pm_status unlockAll(const Unlock& unlockMain);

    QList<Known> vaults_; // the main vault first
    QString dataFolder_;
};
