#include "documentstorage.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QHash>
#include <atomic>

using namespace Qt::StringLiterals;

namespace {

constexpr auto hashSize = 32;

QByteArray hash(const QByteArray& data) { return QCryptographicHash::hash(data, QCryptographicHash::Sha256); }
QString toQt(pm_str s) { return QString::fromUtf8(s.data, static_cast<qsizetype>(s.len)); }

class Documents {
public:
    explicit Documents(std::shared_ptr<DocumentTree> tree) : tree_(std::move(tree)) {}

    pm_status list(pm_sink* out)
    {
        ids_.clear();
        const auto add = [&](const QString& path, const DocumentTree::Item& item) {
            static std::atomic<int> count = 0;
            // Without a time, a change that keeps the size would be missed, so then it counts as changed each time.
            const QString tag = item.modified > 0 ? u"%1:%2"_s.arg(item.size).arg(item.modified)
                                                  : u"?%1:%2"_s.arg(QDateTime::currentMSecsSinceEpoch()).arg(++count);
            const QByteArray p = path.toUtf8(), t = tag.toUtf8();
            return pm_sink_add_file(out, {p.constData(), static_cast<size_t>(p.size())}, {t.constData(), static_cast<size_t>(t.size())});
        };
        const auto top = tree_->list({});
        if (!top)
            return PM_ERR_OFFLINE;
        for (const auto& item : *top) {
            if (!item.folder) {
                ids_.insert(item.name, item.id);
                if (const pm_status s = add(item.name, item); s != PM_OK)
                    return s;
            } else if (item.name == u"entries") {
                // Never an incomplete list: what isn't in it would count as gone.
                const auto entries = tree_->list(item.id);
                if (!entries)
                    return PM_ERR_OFFLINE;
                for (const auto& e : *entries) {
                    if (e.folder)
                        continue;
                    const QString path = u"entries/"_s + e.name;
                    ids_.insert(path, e.id);
                    if (const pm_status s = add(path, e); s != PM_OK)
                        return s;
                }
            }
        }
        return PM_OK;
    }

    pm_status read(const QString& path, QByteArray& out)
    {
        QString id;
        if (const pm_status s = find(path, id); s != PM_OK)
            return s;
        auto data = tree_->read(id);
        if (!data) { // perhaps another program replaced it, so it has another ID now
            if (const pm_status s = find(path, id, true); s != PM_OK)
                return s;
            data = tree_->read(id);
        }
        if (!data)
            return PM_ERR_OFFLINE;
        out = *data;
        return isImportant(path) ? repair(path, id, out) : PM_OK;
    }

    pm_status write(const QString& path, const QByteArray& data)
    {
        QString id;
        pm_status s = find(path, id, true);
        if (s == PM_ERR_NOT_FOUND)
            return createFile(path, data);
        if (s != PM_OK)
            return s;
        if (!isImportant(path))
            return tree_->write(id, data) ? PM_OK : PM_ERR_STORAGE; // if it stops halfway, the library writes it again
        // First a full copy next to it, from which read() can repair the file.
        const QString copy = path + copySuffix;
        QString copyId;
        const QByteArray sealed = data + hash(data);
        s = find(copy, copyId);
        if (s == PM_ERR_NOT_FOUND)
            s = createFile(copy, sealed);
        else if (s == PM_OK && !tree_->write(copyId, sealed))
            s = PM_ERR_STORAGE;
        if (s != PM_OK)
            return s;
        if (!tree_->write(id, data) || tree_->read(id) != data)
            return PM_ERR_STORAGE;
        remove(copy); // harmless if it stays
        return PM_OK;
    }

    pm_status remove(const QString& path)
    {
        QString id;
        const pm_status s = find(path, id, true);
        if (s != PM_OK)
            return s == PM_ERR_NOT_FOUND ? PM_OK : s;
        ids_.remove(path);
        return tree_->remove(id) ? PM_OK : PM_ERR_STORAGE;
    }

private:
    static constexpr auto copySuffix = ".new"_L1;
    // Nothing can be opened without vault.meta. Entries are in other devices' copies too.
    static bool isImportant(const QString& path) { return path == u"vault.meta"; }

    // After a write that was interrupted, the file is the start of what it should be.
    pm_status repair(const QString& path, const QString& id, QByteArray& data)
    {
        QString copyId;
        if (find(path + copySuffix, copyId) != PM_OK)
            return PM_OK;
        const auto copy = tree_->read(copyId);
        if (!copy || copy->size() <= hashSize)
            return PM_OK;
        const QByteArray whole = copy->chopped(hashSize);
        if (hash(whole) != copy->last(hashSize) || whole.size() <= data.size() || !whole.startsWith(data))
            return PM_OK; // the copy is what was interrupted, or the file is fine or newer
        if (!tree_->write(id, whole) || tree_->read(id) != whole)
            return PM_ERR_STORAGE;
        data = whole;
        remove(path + copySuffix);
        return PM_OK;
    }

    pm_status createFile(const QString& path, const QByteArray& data)
    {
        const qsizetype slash = path.indexOf(u'/');
        const QString name = path.mid(slash + 1);
        QString folder;
        if (slash >= 0) {
            const pm_status s = findIn({}, path.left(slash), true, folder);
            if (s == PM_ERR_NOT_FOUND)
                folder = createNamed({}, path.left(slash), true);
            else if (s != PM_OK)
                return s;
            if (folder.isEmpty())
                return PM_ERR_STORAGE;
        }
        const QString id = createNamed(folder, name, false);
        if (id.isEmpty())
            return PM_ERR_STORAGE;
        if (!tree_->write(id, data)) {
            tree_->remove(id);
            return PM_ERR_STORAGE;
        }
        ids_.insert(path, id);
        return PM_OK;
    }

    // The system may choose another name, such as "entries (1)". Nobody would find that.
    QString createNamed(const QString& folder, const QString& name, bool isFolder)
    {
        const QString id = tree_->create(folder, name, isFolder);
        if (id.isEmpty())
            return {};
        QString found;
        if (findIn(folder, name, isFolder, found) == PM_OK && found == id)
            return id;
        tree_->remove(id);
        return {};
    }

    pm_status findIn(const QString& folder, const QString& name, bool isFolder, QString& id)
    {
        const auto items = tree_->list(folder);
        if (!items)
            return PM_ERR_OFFLINE;
        for (const auto& item : *items)
            if (item.name == name && item.folder == isFolder) {
                id = item.id;
                return PM_OK;
            }
        return PM_ERR_NOT_FOUND;
    }

    // `again` doesn't trust what list() found.
    pm_status find(const QString& path, QString& id, bool again = false)
    {
        if (!again && ids_.contains(path)) {
            id = ids_.value(path);
            return PM_OK;
        }
        ids_.remove(path);
        QString folder;
        const qsizetype slash = path.indexOf(u'/');
        if (slash >= 0)
            if (const pm_status s = findIn({}, path.left(slash), true, folder); s != PM_OK)
                return s;
        const pm_status s = findIn(folder, path.mid(slash + 1), false, id);
        if (s == PM_OK)
            ids_.insert(path, id);
        return s;
    }

    const std::shared_ptr<DocumentTree> tree_;
    QHash<QString, QString> ids_; // by path
};

Documents* self(void* p) { return static_cast<Documents*>(p); }

}

pm_status createDocumentStorage(std::shared_ptr<DocumentTree> tree, pm_storage** out)
{
    if (!tree)
        return PM_ERR_STORAGE;
    auto documents = std::make_unique<Documents>(std::move(tree));
    pm_storage_callbacks c{};
    c.struct_size = sizeof c;
    c.user_data = documents.get();
    c.list = [](void* u, pm_sink* s) { return self(u)->list(s); };
    c.read = [](void* u, pm_str path, pm_sink* s) {
        QByteArray data;
        const pm_status status = self(u)->read(toQt(path), data);
        return status != PM_OK ? status
                               : pm_sink_write(s, {reinterpret_cast<const uint8_t*>(data.constData()), static_cast<size_t>(data.size())});
    };
    c.write = [](void* u, pm_str path, pm_bytes d) {
        return self(u)->write(toQt(path), QByteArray(reinterpret_cast<const char*>(d.data), static_cast<qsizetype>(d.len)));
    };
    c.remove = [](void* u, pm_str path) { return self(u)->remove(toQt(path)); };
    c.destroy = [](void* u) { delete self(u); };
    const pm_status status = pm_storage_create_custom(&c, out);
    if (status == PM_OK)
        documents.release();
    return status;
}
