#pragma once
#include "pm.h"

#include <QObject>
#include <QStringList>
#include <QVariant>
#include <QtQmlIntegration/qqmlintegration.h>

class VaultController;

// One entry, being viewed or edited. Secret values are only handed out one at a time, on request.
class EntryEditor : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Use Vault.newEntry() or Vault.openEntry()")
    Q_PROPERTY(QString entryId READ entryId CONSTANT)
    Q_PROPERTY(QString vaultId READ vaultId CONSTANT)
    Q_PROPERTY(QString vaultName READ vaultName CONSTANT)
    Q_PROPERTY(bool isNew READ isNew NOTIFY changed)
    Q_PROPERTY(QString title READ title WRITE setTitle NOTIFY changed)
    Q_PROPERTY(QStringList usernames READ usernames WRITE setUsernames NOTIFY changed)
    Q_PROPERTY(QStringList urls READ urls WRITE setUrls NOTIFY changed)
    Q_PROPERTY(QStringList tags READ tags WRITE setTags NOTIFY changed)
    Q_PROPERTY(QString category READ category WRITE setCategory NOTIFY changed) // empty for none
    Q_PROPERTY(bool isTemplate READ isTemplate CONSTANT)
    Q_PROPERTY(QVariantList fields READ fields NOTIFY changed) // {fieldId, kind, label, secret}
    Q_PROPERTY(QVariantList history READ history NOTIFY changed) // {index, modified, title}
    Q_PROPERTY(bool modified READ isModified NOTIFY modifiedChanged)
public:
    EntryEditor(VaultController* controller, const QString& vaultId, pmx::Entry entry);

    QString entryId() const;
    QString vaultId() const { return vaultId_; }
    QString vaultName() const;
    bool isNew() const;
    bool isModified() const { return modified_; }
    QString title() const;
    void setTitle(const QString& title);
    QStringList usernames() const;
    void setUsernames(const QStringList& items);
    QStringList urls() const;
    void setUrls(const QStringList& items);
    QStringList tags() const;
    void setTags(const QStringList& items);
    QString category() const;
    void setCategory(const QString& id);
    bool isTemplate() const { return isTemplate_; }
    const pm_entry* handle() const { return entry_.get(); }
    QVariantList fields() const;
    QVariantList history() const;

    Q_INVOKABLE QString value(const QString& fieldId) const;
    Q_INVOKABLE void setValue(const QString& fieldId, const QString& value);
    Q_INVOKABLE void addField(const QString& kind, const QString& value, bool secret, const QString& label = {});
    Q_INVOKABLE void setLabel(const QString& fieldId, const QString& label); // empty for the usual name
    Q_INVOKABLE void moveField(const QString& fieldId, int index);
    Q_INVOKABLE bool addOtp(const QString& linkOrKey); // false if it isn't a valid link or key
    Q_INVOKABLE void removeField(const QString& fieldId);
    Q_INVOKABLE void copyField(const QString& fieldId);
    Q_INVOKABLE QVariantMap otpCode(const QString& fieldId) const; // {code, secondsLeft, period}
    Q_INVOKABLE void copyOtp(const QString& fieldId);
    Q_INVOKABLE void restoreHistory(int index);
    Q_INVOKABLE bool save();
    Q_INVOKABLE bool reload(); // back to what is saved, which a sync may have changed

Q_SIGNALS:
    void changed(); // not for a new value, as reloading a form would undo what is typed in its other fields
    void valueChanged(const QString& fieldId);
    void modifiedChanged();

private:
    bool check(pm_status status);
    void touched();
    QStringList list(size_t (*count)(const pm_entry*), pm_str (*get)(const pm_entry*, size_t)) const;
    void setList(pm_status (*set)(pm_entry*, const pm_str*, size_t), const QStringList& items);

    VaultController* controller_;
    QString vaultId_;
    pmx::Entry entry_;
    bool modified_ = false;
    bool isTemplate_;
};
