#include "entrymodel.h"

#include <QDateTime>

int EntryModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(rows_.size());
}

QVariant EntryModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || static_cast<size_t>(index.row()) >= rows_.size())
        return {};
    const auto& [source, s] = rows_[static_cast<size_t>(index.row())];
    switch (role) {
    case IdRole: return pmx::toRef(sources_[source].vaultId, s.id);
    case Qt::DisplayRole:
    case TitleRole: return pmx::toQString(s.title);
    case UsernameRole: return pmx::toQString(s.username);
    case UrlRole: return pmx::toQString(s.url);
    case ModifiedRole: return QDateTime::fromMSecsSinceEpoch(s.modified_ms);
    case VaultRole: return sources_[source].vaultName;
    }
    return {};
}

int EntryModel::rowOf(const QString& entryId) const
{
    for (int i = 0; i < rowCount(); ++i)
        if (data(index(i), IdRole).toString() == entryId)
            return i;
    return -1;
}

QHash<int, QByteArray> EntryModel::roleNames() const
{
    return {{IdRole, "entryId"}, {TitleRole, "title"}, {UsernameRole, "username"}, {UrlRole, "url"}, {ModifiedRole, "modified"},
            {VaultRole, "vaultName"}};
}

void EntryModel::setLists(std::vector<Source> sources, Order order, const std::function<bool(const Source&, const pm_summary&)>& keep)
{
    beginResetModel();
    sources_ = std::move(sources);
    rows_.clear();
    pm_summary s;
    for (size_t n = 0; n < sources_.size(); ++n)
        for (size_t i = 0; pm_list_get(sources_[n].list.get(), i, &s) == PM_OK; ++i)
            if (!keep || keep(sources_[n], s))
                rows_.push_back({n, s});
    if (sources_.size() > 1)
        std::ranges::stable_sort(rows_, [order](const Row& a, const Row& b) {
            switch (order) {
            case ByScore: return a.summary.score > b.summary.score;
            case Newest: return a.summary.modified_ms > b.summary.modified_ms;
            default: return pmx::toQString(a.summary.title).compare(pmx::toQString(b.summary.title), Qt::CaseInsensitive) < 0;
            }
        });
    endResetModel();
    Q_EMIT countChanged();
}
