#pragma once
#include "pm.h"

#include <QAbstractListModel>
#include <QtQmlIntegration/qqmlintegration.h>
#include <functional>
#include <vector>

// The entries of a list or search, from one or more vaults. Never has any secrets.
class EntryModel : public QAbstractListModel {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Use Vault.entries or Vault.trash")
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)
public:
    enum Role { IdRole = Qt::UserRole + 1, TitleRole, UsernameRole, UrlRole, ModifiedRole, VaultRole };
    struct Source {
        QString vaultId, vaultName;
        pmx::List list;
    };
    enum Order { ByTitle, ByScore, Newest };
    using QAbstractListModel::QAbstractListModel;
    int rowCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;
    // Merges the lists, each of which is in that order already. Leaves out what `keep` doesn't want.
    void setLists(std::vector<Source> sources, Order order, const std::function<bool(const Source&, const pm_summary&)>& keep = {});
    Q_INVOKABLE int rowOf(const QString& entryId) const; // -1 if it isn't in the list
    void clear() { setLists({}, ByTitle); }

Q_SIGNALS:
    void countChanged();

private:
    struct Row {
        size_t source;
        pm_summary summary; // its text belongs to the list
    };
    std::vector<Source> sources_;
    std::vector<Row> rows_;
};
