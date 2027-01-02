#include "passkeyrequest.h"

#include <QJsonArray>
#include <QNetworkCookie>
#include <QNetworkCookieJar>
#include <QUrl>
#include <optional>

using namespace Qt::StringLiterals;
using namespace pmx;

namespace {

std::optional<QByteArray> fromBase64(const QJsonValue& v)
{
    const auto r = QByteArray::fromBase64Encoding(v.toString().toLatin1(), QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    return r ? std::optional(*r) : std::nullopt;
}

pm_bytes bytes(const QByteArray& b) { return {reinterpret_cast<const uint8_t*>(b.constData()), static_cast<size_t>(b.size())}; }

}

// Qt knows the public suffix list, but only offers it by refusing cookies for such domains.
bool isSharedDomain(const QString& domain)
{
    struct Jar : QNetworkCookieJar {
        bool ok(const QString& domain) const
        {
            QNetworkCookie c("a", "b");
            c.setDomain(u'.' + domain);
            return validateCookie(c, QUrl(u"https://x."_s + domain));
        }
    };
    return !Jar().ok(domain);
}

PasskeyRequest::PasskeyRequest(const QJsonObject& m, bool verified)
    : origin(m[u"origin"_s].toString()), rpId(m[u"rpId"_s].toString()), rpName(m[u"rpName"_s].toString()),
      userName(m[u"userName"_s].toString()), displayName(m[u"displayName"_s].toString())
{
    const auto c = fromBase64(m[u"challenge"_s]), u = fromBase64(m[u"userId"_s]);
    const bool hashed = m.contains(u"clientDataHash"_s); // Windows gives this instead of the challenge
    const auto hash = fromBase64(m[u"clientDataHash"_s]);
    clientDataHash = hash.value_or(QByteArray());
    valid = (hashed ? hash && hash->size() == 32 : c.has_value()) && u;
    challenge = c.value_or(QByteArray());
    userId = u.value_or(QByteArray());
    const QJsonArray list = m[u"credentials"_s].toArray();
    for (const auto& v : list) {
        const auto id = fromBase64(v);
        valid = valid && id; // leaving it out could turn "only these" into "any"
        ids.push_back(id.value_or(QByteArray()));
    }
    for (const auto& id : ids)
        idViews.push_back(bytes(id));
    r.struct_size = sizeof r;
    r.origin = origin;
    r.rp_id = rpId;
    r.challenge = bytes(challenge);
    r.client_data_hash = bytes(clientDataHash);
    r.user_verified = verified;
    r.credential_ids = idViews.data();
    r.credential_id_count = idViews.size();
    r.rp_name = rpName;
    r.user_id = bytes(userId);
    r.user_name = userName;
    r.user_display_name = displayName;
}

QVariantList passkeyEntries(const QString& vaultId, const pm_list* list)
{
    QVariantList out;
    pm_summary s;
    for (size_t i = 0; pm_list_get(list, i, &s) == PM_OK; ++i)
        out << QVariantMap{{u"entry"_s, toRef(vaultId, s.id)}, {u"title"_s, toQString(s.title)}, {u"username"_s, toQString(s.username)}};
    return out;
}

QString passkeyPart(const pm_passkey_answer* answer, pm_passkey_part part)
{
    const pm_bytes b = pm_passkey_answer_part(answer, part);
    return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(b.data), static_cast<qsizetype>(b.len))
                                   .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}
