#include "fillvaults.h"

#include "keyseal.h"

#include <QDateTime>
#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <algorithm>
#include <vector>

using namespace Qt::StringLiterals;
using namespace pmx;

FillVaults::FillVaults(const QByteArray& list, const QString& vaultsFolder, const QString& dataFolder) : dataFolder_(dataFolder)
{
    const QJsonArray all = QJsonDocument::fromJson(list).array();
    for (const auto& v : all) {
        const QJsonObject o = v.toObject();
        const QString data = o[u"data"_s].toString(), folder = o[u"folder"_s].toString();
        // Both become part of a path.
        const auto plain = [](const QString& s) { return !s.isEmpty() && s != u"." && s != u".." && !s.contains(u'/'); };
        if (plain(data) && plain(folder))
            vaults_ << Known{data, o[u"name"_s].toString(), vaultsFolder + u'/' + folder, {}};
    }
}

pm_status FillVaults::open(Known& k)
{
    if (k.vault)
        return PM_OK;
    const QString data = dataFolder_ + u'/' + k.data;
    if (!QDir().mkpath(data))
        return PM_ERR_STORAGE;
    Storage storage;
    Vault vault;
    const Text dataText(data), noCache{QString()};
    const pm_config config{sizeof(pm_config), dataText, noCache};
    pm_status status = pm_storage_open_folder(Text(k.folder), out(storage));
    if (status == PM_OK)
        status = pm_vault_open(&config, storage.get(), out(vault));
    if (status == PM_OK)
        k.vault = std::shared_ptr<pm_vault>(std::move(vault));
    return status;
}

// Nothing is lost: it is only a copy.
void FillVaults::startOver(Known& k)
{
    k.vault.reset();
    QDir(dataFolder_ + u'/' + k.data).removeRecursively();
}

pm_status FillVaults::refresh(Known& k)
{
    Changes changes;
    return pm_vault_sync(k.vault.get(), out(changes));
}

QString FillVaults::secretKeyName()
{
    if (isEmpty() || open(vaults_.first()) != PM_OK)
        return {};
    pm_id id{};
    pm_vault_get_id(vaults_.first().vault.get(), &id);
    return ::secretKeyName(toHex(id));
}

QString FillVaults::sealedKeyName() const { return isEmpty() ? QString() : SealedKey::name(vaults_.first().data); }

template <class Unlock>
pm_status FillVaults::unlockAll(const Unlock& unlockMain)
{
    if (isEmpty())
        return PM_ERR_NOT_FOUND;
    // The second time with a new copy, in case the password or the vault key was changed since this one was made.
    const auto tryTwice = [this](Known& k, const auto& unlock) -> pm_status {
        pm_status status = PM_OK;
        for (int i = 0; i < 2; ++i) {
            if (status = open(k); status != PM_OK)
                return status;
            if (status = unlock(k); status == PM_OK)
                status = refresh(k);
            if (status == PM_OK || status == PM_ERR_OFFLINE)
                return PM_OK;
            startOver(k);
        }
        return status;
    };
    Known& main = vaults_.first();
    if (const pm_status status = tryTwice(main, unlockMain); status != PM_OK) {
        lock();
        return status;
    }
    for (Known& k : vaults_)
        if (&k != &main) // those that it has no key for stay locked
            tryTwice(k, [&](Known& other) { return pm_vault_unlock_linked(main.vault.get(), other.vault.get()); });
    return PM_OK;
}

pm_status FillVaults::unlock(const QString& password, const QByteArray& secretKey)
{
    const Secret pw = secret(password), key = secret(secretKey);
    return unlockAll([&](Known& k) { return pm_vault_unlock(k.vault.get(), pw.get(), key.get()); });
}

pm_status FillVaults::unlockWithSignature(const QByteArray& bytes, const QByteArray& signature)
{
    const auto sealed = SealedKey::fromBytes(bytes);
    if (isEmpty() || !sealed || !sealed->usable())
        return PM_ERR_NOT_FOUND;
    QByteArray plain = openSealedKey(sealed->sealed, signature, vaults_.first().data.toUtf8());
    if (plain.isEmpty())
        return PM_ERR_WRONG_CREDENTIALS;
    const Secret key = secret(plain);
    wipe(plain);
    return unlockAll([&](Known& k) { return pm_vault_unlock_with_key(k.vault.get(), key.get()); });
}

void FillVaults::lock()
{
    for (const Known& k : std::as_const(vaults_))
        if (k.vault)
            pm_vault_lock(k.vault.get());
}

static void addAll(QList<std::pair<int, FillVaults::Login>>& out, const QString& data, const QString& vaultName, const pm_list* list)
{
    pm_summary s;
    for (size_t i = 0; pm_list_get(list, i, &s) == PM_OK; ++i)
        out << std::pair(s.score, FillVaults::Login{toRef(data, s.id), toQString(s.title), toQString(s.username), vaultName});
}

QList<FillVaults::Login> FillVaults::find(const QString& url) const
{
    QList<std::pair<int, Login>> found;
    for (const Known& k : vaults_) {
        List list;
        if (k.vault && pm_vault_find_for_url(k.vault.get(), Text(url), out(list)) == PM_OK)
            addAll(found, k.data, k.name, list.get());
    }
    QList<Login> logins;
    for (const auto& f : std::as_const(found))
        logins << f.second;
    return logins;
}

QList<FillVaults::Login> FillVaults::all() const
{
    QList<std::pair<int, Login>> found;
    for (const Known& k : vaults_) {
        List list;
        if (k.vault && pm_vault_list(k.vault.get(), out(list)) == PM_OK)
            addAll(found, k.data, k.name, list.get());
    }
    std::ranges::stable_sort(found, [](const auto& a, const auto& b) { return a.second.title.compare(b.second.title, Qt::CaseInsensitive) < 0; });
    QList<Login> logins;
    for (const auto& f : std::as_const(found))
        logins << f.second;
    return logins;
}

QList<FillVaults::Login> FillVaults::search(const QString& text) const
{
    QList<std::pair<int, Login>> found;
    for (const Known& k : vaults_) {
        List list;
        if (k.vault && pm_vault_search(k.vault.get(), Text(text), 50, out(list)) == PM_OK)
            addAll(found, k.data, k.name, list.get());
    }
    std::ranges::stable_sort(found, std::greater{}, &std::pair<int, Login>::first);
    QList<Login> logins;
    for (const auto& f : found.first(std::min<qsizetype>(found.size(), 50)))
        logins << f.second;
    return logins;
}

std::optional<FillVaults::Values> FillVaults::values(const QString& ref) const
{
    const auto [data, id] = fromRef(ref);
    const auto it = std::ranges::find(vaults_, data, &Known::data);
    Entry entry;
    if (it == vaults_.end() || !it->vault)
        return {};
    if (pm_entry_load(it->vault.get(), &id, out(entry)) != PM_OK)
        return {};
    Values v;
    v.username = toQString(pm_entry_username(entry.get(), 0));
    pm_field_info field;
    for (size_t i = 0; pm_entry_field_info(entry.get(), i, &field) == PM_OK; ++i) {
        const QString kind = toQString(field.kind);
        Secret value;
        if (kind == u"password" && v.password.isEmpty()) {
            if (pm_entry_get_field(entry.get(), &field.id, out(value)) == PM_OK)
                v.password = toQString(value.get());
        } else if (kind == u"otp" && v.otp.isEmpty()) {
            uint32_t left = 0;
            if (pm_entry_totp_code(entry.get(), &field.id, QDateTime::currentMSecsSinceEpoch(), out(value), &left) == PM_OK)
                v.otp = toQString(value.get());
        }
    }
    return v;
}

namespace {

// A pm_passkey_request, and everything it points to.
struct Request {
    explicit Request(const FillVaults::PasskeyAsk& ask)
        : origin((ask.site == u"localhost" ? u"http://"_s : u"https://"_s) + ask.site), site(ask.site), userName(ask.userName)
    {
        const auto bytes = [](const QByteArray& b) { return pm_bytes{reinterpret_cast<const uint8_t*>(b.constData()), static_cast<size_t>(b.size())}; };
        for (const QByteArray& id : ask.credentials)
            ids.push_back(bytes(id));
        r.struct_size = sizeof r;
        r.origin = origin;
        r.rp_id = site;
        r.user_verified = true;
        r.client_data_hash = bytes(ask.clientDataHash);
        r.credential_ids = ids.data();
        r.credential_id_count = ids.size();
        r.rp_name = site;
        r.user_id = bytes(ask.userId);
        r.user_name = userName;
        r.user_display_name = userName;
    }
    Request(const Request&) = delete;
    Request& operator=(const Request&) = delete;

    Text origin, site, userName;
    std::vector<pm_bytes> ids;
    pm_passkey_request r{};
};
using Answer = std::unique_ptr<pm_passkey_answer, Deleter<pm_passkey_answer_free>>;

FillVaults::PasskeyAnswer toAnswer(const pm_passkey_answer* a)
{
    const auto part = [a](pm_passkey_part p) {
        const pm_bytes b = pm_passkey_answer_part(a, p);
        return QByteArray(reinterpret_cast<const char*>(b.data), static_cast<qsizetype>(b.len));
    };
    return {part(PM_PASSKEY_CREDENTIAL_ID), part(PM_PASSKEY_AUTHENTICATOR_DATA), part(PM_PASSKEY_USER_ID), part(PM_PASSKEY_SIGNATURE),
            part(PM_PASSKEY_ATTESTATION_OBJECT)};
}

}

QList<FillVaults::Login> FillVaults::findPasskeys(const PasskeyAsk& ask) const
{
    if (ask.clientDataHash.size() != 32)
        return {};
    const Request request(ask);
    QList<std::pair<int, Login>> found;
    for (const Known& k : vaults_) {
        List list;
        if (k.vault && pm_passkey_find(k.vault.get(), &request.r, out(list)) == PM_OK)
            addAll(found, k.data, k.name, list.get());
    }
    QList<Login> logins;
    for (const auto& f : std::as_const(found))
        logins << f.second;
    return logins;
}

std::optional<FillVaults::PasskeyAnswer> FillVaults::signIn(const PasskeyAsk& ask, const QString& ref) const
{
    const auto [data, id] = fromRef(ref);
    const auto it = std::ranges::find(vaults_, data, &Known::data);
    if (it == vaults_.end() || !it->vault || ask.clientDataHash.size() != 32)
        return {};
    const Request request(ask);
    Answer answer;
    if (pm_passkey_get(it->vault.get(), &request.r, &id, out(answer)) != PM_OK)
        return {};
    return toAnswer(answer.get());
}

pm_status FillVaults::createPasskey(const PasskeyAsk& ask, const QString& ref, PasskeyAnswer& result)
{
    const auto [data, id] = fromRef(ref);
    const auto it = ref.isEmpty() ? vaults_.begin() : std::ranges::find(vaults_, data, &Known::data);
    if (it == vaults_.end() || !it->vault)
        return PM_ERR_NOT_FOUND;
    if (ask.clientDataHash.size() != 32)
        return PM_ERR_INVALID_ARG;
    const Request request(ask);
    // In any of the vaults, as the website would then have two for the same user.
    if (!ask.credentials.isEmpty())
        if (!findPasskeys(ask).isEmpty())
            return PM_ERR_CONFLICT;
    Answer answer;
    pm_status status = pm_passkey_create(it->vault.get(), &request.r, ref.isEmpty() ? nullptr : &id, out(answer));
    if (status == PM_OK)
        status = refresh(*it);
    if (status == PM_OK)
        result = toAnswer(answer.get());
    return status;
}
