#include "entrymodel.h"

#include <QDateTime>

int EntryModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(rows_.size());
}

QVariant EntryModel::data(const QModelIndex& index, int role) const
{
    pm_summary s;
    if (!index.isValid() || static_cast<size_t>(index.row()) >= rows_.size()
        || pm_list_get(list_.get(), rows_[static_cast<size_t>(index.row())], &s) != PM_OK)
        return {};
    switch (role) {
    case IdRole: return pmx::toHex(s.id);
    case Qt::DisplayRole:
    case TitleRole: return pmx::toQString(s.title);
    case UsernameRole: return pmx::toQString(s.username);
    case UrlRole: return pmx::toQString(s.url);
    case ModifiedRole: return QDateTime::fromMSecsSinceEpoch(s.modified_ms);
    }
    return {};
}

QHash<int, QByteArray> EntryModel::roleNames() const
{
    return {{IdRole, "entryId"}, {TitleRole, "title"}, {UsernameRole, "username"}, {UrlRole, "url"}, {ModifiedRole, "modified"}};
}

void EntryModel::setList(pmx::List list, const std::function<bool(const pm_summary&)>& keep)
{
    beginResetModel();
    list_ = std::move(list);
    rows_.clear();
    pm_summary s;
    for (size_t i = 0; pm_list_get(list_.get(), i, &s) == PM_OK; ++i)
        if (!keep || keep(s))
            rows_.push_back(i);
    endResetModel();
    Q_EMIT countChanged();
}
