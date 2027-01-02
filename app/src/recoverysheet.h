#pragma once
#include <QByteArray>
#include <QString>
#include <functional>
#include <memory>

class QTextDocument;

// What someone needs, besides the master password, to open the vault on another device.
struct RecoverySheet {
    QString vault, id, key;

    QString text() const; // for a file
    std::unique_ptr<QTextDocument> document() const; // one page, for printing
    QByteArray pdf() const;
};

// Shows the system's print window. `done` is called with an error, or an empty text if it was printed,
// and not at all if the user cancels.
void printRecoverySheet(const RecoverySheet& sheet, std::function<void(QString error)> done);
