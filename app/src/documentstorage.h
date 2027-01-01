#pragma once
#include "pmcore.h"

#include <QByteArray>
#include <QList>
#include <QString>
#include <memory>
#include <optional>

// A folder that the system only gives access to through documents with IDs, not paths: what Android does for folders
// outside of the app, such as those of Nextcloud or on a memory card.
class DocumentTree {
public:
    struct Item {
        QString id, name;
        bool folder = false;
        qint64 size = 0, modified = 0; // modified is 0 if the system doesn't know
    };
    virtual ~DocumentTree() = default;
    // The ID of the folder itself is empty. Nothing if it can't be reached, or is still being loaded.
    virtual std::optional<QList<Item>> list(const QString& folder) = 0;
    virtual std::optional<QByteArray> read(const QString& id) = 0;
    virtual bool write(const QString& id, const QByteArray& data) = 0; // replaces it, and may stop halfway
    virtual QString create(const QString& folder, const QString& name, bool isFolder) = 0; // its ID, or empty
    virtual bool remove(const QString& id) = 0;
};

// For pm_vault_open. Its calls can block, so use the vault in the background.
pm_status createDocumentStorage(std::shared_ptr<DocumentTree> tree, pm_storage** out);
