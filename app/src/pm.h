#pragma once
#include "pmcore.h"

#include <QByteArray>
#include <QString>
#include <algorithm>
#include <memory>

// Thin C++ wrapper around the C API.
inline bool operator==(const pm_id& a, const pm_id& b) { return std::equal(a.bytes, a.bytes + sizeof a.bytes, b.bytes); }

namespace pmx {

template <auto Free>
struct Deleter {
    template <class T>
    void operator()(T* p) const { Free(p); }
};
using Secret = std::unique_ptr<pm_secret, Deleter<pm_secret_free>>;
using Storage = std::unique_ptr<pm_storage, Deleter<pm_storage_free>>;
using Vault = std::unique_ptr<pm_vault, Deleter<pm_vault_close>>;
using List = std::unique_ptr<pm_list, Deleter<pm_list_free>>;
using Changes = std::unique_ptr<pm_changes, Deleter<pm_changes_free>>;
using Import = std::unique_ptr<pm_import, Deleter<pm_import_free>>;
using Entry = std::unique_ptr<pm_entry, Deleter<pm_entry_free>>;

// Receives a C "T** out" argument: pm_vault_list(v, out(list)). The result is only there after the whole
// statement, so don't use it in the same condition.
template <class P>
class Out {
public:
    explicit Out(P& p) : p_(p) {}
    ~Out() { if (raw_) p_.reset(raw_); }
    operator typename P::pointer*() { return &raw_; }

private:
    P& p_;
    typename P::pointer raw_ = nullptr;
};
template <class P>
Out<P> out(P& p) { return Out<P>(p); }

// Keeps the UTF-8 bytes alive while the library reads them.
class Text {
public:
    explicit Text(const QString& s) : utf8_(s.toUtf8()) {}
    operator pm_str() const { return {utf8_.constData(), static_cast<size_t>(utf8_.size())}; }

private:
    QByteArray utf8_;
};

inline QString toQString(pm_str s) { return QString::fromUtf8(s.data, static_cast<qsizetype>(s.len)); }
inline QString toQString(const pm_secret* s)
{
    const pm_bytes b = pm_secret_data(s);
    return QString::fromUtf8(reinterpret_cast<const char*>(b.data), static_cast<qsizetype>(b.len));
}

inline Secret secret(QByteArray bytes)
{
    Secret s;
    pm_secret_create({reinterpret_cast<const uint8_t*>(bytes.constData()), static_cast<size_t>(bytes.size())}, out(s));
    bytes.fill(0);
    return s;
}
// NFC, so the same password typed on another system gives the same bytes.
inline Secret secret(const QString& text) { return secret(text.normalized(QString::NormalizationForm_C).toUtf8()); }

inline QString toHex(const pm_id& id)
{
    return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(id.bytes), 16).toHex());
}
inline pm_id fromHex(const QString& hex)
{
    pm_id id{};
    const QByteArray b = QByteArray::fromHex(hex.toLatin1());
    if (b.size() == 16)
        std::copy(b.begin(), b.end(), reinterpret_cast<char*>(id.bytes));
    return id;
}

// An entry, together with the vault it is in: "<vault>/<entry>".
inline QString toRef(const QString& vaultId, const pm_id& id) { return vaultId + u'/' + toHex(id); }
struct Ref {
    QString vaultId;
    pm_id id;
};
inline Ref fromRef(const QString& ref) { return {ref.section(u'/', 0, 0), fromHex(ref.section(u'/', 1))}; }

}
