#pragma once
#include <QByteArray>

// Encrypts a small value (AES-256-GCM) under a secret of any length, such as a signature.
// `context` has to be the same when opening. Both return an empty array on failure.
QByteArray sealKey(const QByteArray& value, const QByteArray& secret, const QByteArray& context);
QByteArray openSealedKey(const QByteArray& sealed, const QByteArray& secret, const QByteArray& context);
QByteArray randomBytes(int count);
void wipe(QByteArray& bytes);
