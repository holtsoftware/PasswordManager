#pragma once
#include <QByteArray>
#include <QDateTime>
#include <QString>
#include <optional>

// Encrypts a small value (AES-256-GCM) under a secret of any length, such as a signature.
// `context` has to be the same when opening. Both return an empty array on failure.
QByteArray sealKey(const QByteArray& value, const QByteArray& secret, const QByteArray& context);
QByteArray openSealedKey(const QByteArray& sealed, const QByteArray& secret, const QByteArray& context);
QByteArray randomBytes(int count);
void wipe(QByteArray& bytes);

// A saved copy of the vault key, encrypted with a signature from the system.
struct SealedKey {
    static constexpr int maxDaysWithoutPassword = 14; // so that the master password isn't forgotten
    QDateTime lastPassword; // when the master password was last used
    QByteArray challenge, sealed;
    bool isEmpty() const { return sealed.isEmpty(); }
    bool usable() const; // not empty, and the master password was used recently
    QByteArray toBytes() const;
    static std::optional<SealedKey> fromBytes(const QByteArray& bytes);
    static QString name(const QString& vault) { return QStringLiteral("unlock-key-") + vault; } // in the SecretStore
};
inline QString secretKeyName(const QString& vaultIdHex) { return QStringLiteral("secret-key-") + vaultIdHex; }
