#pragma once
#include "pm.h"

#include <QAbstractListModel>
#include <QtQmlIntegration/qqmlintegration.h>
#include <functional>
#include <vector>

// The entries of a list or search. Never has any secrets.
class EntryModel : public QAbstractListModel {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Use Vault.entries or Vault.trash")
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)
public:
    enum Role { IdRole = Qt::UserRole + 1, TitleRole, UsernameRole, UrlRole, ModifiedRole };
    using QAbstractListModel::QAbstractListModel;
    int rowCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;
    void setList(pmx::List list, const std::function<bool(const pm_summary&)>& keep = {}); // all, without `keep`

Q_SIGNALS:
    void countChanged();

private:
    pmx::List list_;
    std::vector<size_t> rows_; // where each row is in the list
};
