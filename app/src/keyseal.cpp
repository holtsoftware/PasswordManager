#include "keyseal.h"

#include <QDataStream>
#include <QIODevice>
#include <QMessageAuthenticationCode>
#include <QTimeZone>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace {

constexpr int nonceSize = 12, tagSize = 16;
using Ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

const unsigned char* in(const QByteArray& b) { return reinterpret_cast<const unsigned char*>(b.constData()); }
unsigned char* out(QByteArray& b) { return reinterpret_cast<unsigned char*>(b.data()); }

QByteArray cipherKey(const QByteArray& secret)
{
    return QMessageAuthenticationCode::hash(secret, "holtsoftware.passwordmanager sealed key v1", QCryptographicHash::Sha256);
}

}

QByteArray randomBytes(int count)
{
    QByteArray b(count, '\0');
    return RAND_bytes(out(b), count) == 1 ? b : QByteArray();
}

void wipe(QByteArray& bytes)
{
    if (!bytes.isEmpty())
        OPENSSL_cleanse(bytes.data(), static_cast<size_t>(bytes.size()));
    bytes.clear();
}

QByteArray sealKey(const QByteArray& value, const QByteArray& secret, const QByteArray& context)
{
    const QByteArray nonce = randomBytes(nonceSize);
    if (value.isEmpty() || secret.isEmpty() || nonce.isEmpty())
        return {};
    QByteArray key = cipherKey(secret), text(value.size(), '\0'), tag(tagSize, '\0');
    const Ctx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0;
    const bool ok = ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, in(key), in(nonce)) == 1
        && EVP_EncryptUpdate(ctx.get(), nullptr, &n, in(context), static_cast<int>(context.size())) == 1
        && EVP_EncryptUpdate(ctx.get(), out(text), &n, in(value), static_cast<int>(value.size())) == 1
        && EVP_EncryptFinal_ex(ctx.get(), out(text) + n, &n) == 1
        && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, tagSize, tag.data()) == 1;
    wipe(key);
    return ok ? nonce + text + tag : QByteArray();
}

QByteArray openSealedKey(const QByteArray& sealed, const QByteArray& secret, const QByteArray& context)
{
    if (secret.isEmpty() || sealed.size() <= nonceSize + tagSize)
        return {};
    const QByteArray nonce = sealed.first(nonceSize), text = sealed.sliced(nonceSize, sealed.size() - nonceSize - tagSize);
    QByteArray tag = sealed.last(tagSize), key = cipherKey(secret), value(text.size(), '\0');
    const Ctx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0;
    const bool ok = ctx && EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, in(key), in(nonce)) == 1
        && EVP_DecryptUpdate(ctx.get(), nullptr, &n, in(context), static_cast<int>(context.size())) == 1
        && EVP_DecryptUpdate(ctx.get(), out(value), &n, in(text), static_cast<int>(text.size())) == 1
        && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, tagSize, tag.data()) == 1
        && EVP_DecryptFinal_ex(ctx.get(), out(value) + n, &n) == 1;
    wipe(key);
    if (!ok)
        wipe(value);
    return value;
}

static constexpr quint32 sealedVersion = 1;

bool SealedKey::usable() const
{
    const qint64 days = lastPassword.daysTo(QDateTime::currentDateTimeUtc());
    return !isEmpty() && days >= 0 && days < maxDaysWithoutPassword;
}

QByteArray SealedKey::toBytes() const
{
    QByteArray bytes;
    QDataStream s(&bytes, QIODevice::WriteOnly);
    s.setVersion(QDataStream::Qt_6_5);
    s << sealedVersion << lastPassword.toSecsSinceEpoch() << challenge << sealed;
    return bytes;
}

std::optional<SealedKey> SealedKey::fromBytes(const QByteArray& bytes)
{
    QDataStream s(bytes);
    s.setVersion(QDataStream::Qt_6_5);
    quint32 version = 0;
    qint64 time = 0;
    SealedKey k;
    s >> version >> time >> k.challenge >> k.sealed;
    if (s.status() != QDataStream::Ok || version != sealedVersion)
        return {};
    k.lastPassword = QDateTime::fromSecsSinceEpoch(time, QTimeZone::UTC);
    return k;
}
