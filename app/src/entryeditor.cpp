#include "entryeditor.h"
#include "vaultcontroller.h"

#include <QDateTime>
#include <vector>

using namespace Qt::StringLiterals;
using namespace pmx;

EntryEditor::EntryEditor(VaultController* controller, const QString& vaultId, pmx::Entry entry)
    : controller_(controller), vaultId_(vaultId), entry_(std::move(entry)),
      isTemplate_(toQString(pm_entry_type(entry_.get())) == u"template")
{
    // An entry keeps its vault's files in use, and QML can take a while to delete this object.
    connect(controller, &VaultController::closing, this, [this] { entry_.reset(); });
}

bool EntryEditor::check(pm_status status)
{
    if (status != PM_OK)
        controller_->reportError(status);
    return status == PM_OK;
}

void EntryEditor::touched()
{
    modified_ = true;
    Q_EMIT modifiedChanged();
    Q_EMIT changed();
}

QString EntryEditor::entryId() const { return toRef(vaultId_, pm_entry_id(entry_.get())); }
QString EntryEditor::vaultName() const { return controller_->vaultName(vaultId_); }
bool EntryEditor::isNew() const { return pm_entry_modified_ms(entry_.get()) == 0; }
QString EntryEditor::title() const { return toQString(pm_entry_title(entry_.get())); }

void EntryEditor::setTitle(const QString& title)
{
    if (title != this->title() && check(pm_entry_set_title(entry_.get(), Text(title))))
        touched();
}

QStringList EntryEditor::list(size_t (*count)(const pm_entry*), pm_str (*get)(const pm_entry*, size_t)) const
{
    QStringList out;
    for (size_t i = 0; i < count(entry_.get()); ++i)
        out << toQString(get(entry_.get(), i));
    return out;
}

void EntryEditor::setList(pm_status (*set)(pm_entry*, const pm_str*, size_t), const QStringList& items)
{
    std::vector<Text> texts;
    for (const QString& s : items)
        if (const QString t = s.trimmed(); !t.isEmpty())
            texts.emplace_back(t);
    const std::vector<pm_str> strs(texts.begin(), texts.end());
    if (check(set(entry_.get(), strs.data(), strs.size())))
        touched();
}

QStringList EntryEditor::usernames() const { return list(pm_entry_username_count, pm_entry_username); }
QStringList EntryEditor::urls() const { return list(pm_entry_url_count, pm_entry_url); }
QStringList EntryEditor::tags() const { return list(pm_entry_tag_count, pm_entry_tag); }
void EntryEditor::setUsernames(const QStringList& items) { if (items != usernames()) setList(pm_entry_set_usernames, items); }
void EntryEditor::setUrls(const QStringList& items) { if (items != urls()) setList(pm_entry_set_urls, items); }
void EntryEditor::setTags(const QStringList& items) { if (items != tags()) setList(pm_entry_set_tags, items); }

QString EntryEditor::category() const
{
    pm_id id{};
    pm_entry_category(entry_.get(), &id);
    return id == pm_id{} ? QString() : toHex(id);
}

void EntryEditor::setCategory(const QString& category)
{
    const pm_id id = category.isEmpty() ? pm_id{} : fromHex(category);
    if (category != this->category() && check(pm_entry_set_category(entry_.get(), &id)))
        touched();
}

QVariantList EntryEditor::fields() const
{
    QVariantList out;
    pm_field_info f;
    for (size_t i = 0; pm_entry_field_info(entry_.get(), i, &f) == PM_OK; ++i)
        out << QVariantMap{{u"fieldId"_s, toHex(f.id)}, {u"kind"_s, toQString(f.kind)}, {u"label"_s, toQString(f.label)}, {u"secret"_s, f.is_secret}};
    return out;
}

QVariantList EntryEditor::history() const
{
    QVariantList out;
    size_t count = 0;
    pm_entry_history_count(entry_.get(), &count);
    for (size_t i = 0; i < count; ++i) {
        pmx::Entry old;
        const pm_status status = pm_entry_load_history(entry_.get(), i, pmx::out(old));
        if (status == PM_OK)
            out << QVariantMap{{u"index"_s, static_cast<int>(i)},
                               {u"modified"_s, QDateTime::fromMSecsSinceEpoch(pm_entry_modified_ms(old.get()))},
                               {u"title"_s, toQString(pm_entry_title(old.get()))}};
    }
    return out;
}

QString EntryEditor::value(const QString& fieldId) const
{
    const pm_id id = fromHex(fieldId);
    Secret s;
    pm_entry_get_field(entry_.get(), &id, out(s));
    return toQString(s.get());
}

void EntryEditor::setValue(const QString& fieldId, const QString& value)
{
    const pm_id id = fromHex(fieldId);
    if (value != this->value(fieldId) && check(pm_entry_set_field(entry_.get(), &id, secret(value.toUtf8()).get()))) {
        modified_ = true;
        Q_EMIT modifiedChanged();
        Q_EMIT valueChanged(fieldId);
    }
}

void EntryEditor::addField(const QString& kind, const QString& value, bool isSecret, const QString& label)
{
    pm_id id;
    if (check(pm_entry_add_field(entry_.get(), Text(kind), isSecret, secret(value.toUtf8()).get(), &id))
        && (label.isEmpty() || check(pm_entry_set_field_label(entry_.get(), &id, Text(label)))))
        touched();
}

void EntryEditor::setLabel(const QString& fieldId, const QString& label)
{
    const pm_id id = fromHex(fieldId);
    if (check(pm_entry_set_field_label(entry_.get(), &id, Text(label.trimmed()))))
        touched();
}

void EntryEditor::moveField(const QString& fieldId, int index)
{
    const pm_id id = fromHex(fieldId);
    if (index >= 0 && index < fields().size() && check(pm_entry_move_field(entry_.get(), &id, static_cast<size_t>(index))))
        touched();
}

bool EntryEditor::addOtp(const QString& linkOrKey)
{
    pm_id id;
    if (pm_entry_add_otp(entry_.get(), secret(linkOrKey.trimmed().toUtf8()).get(), &id) != PM_OK)
        return false;
    touched();
    return true;
}

void EntryEditor::removeField(const QString& fieldId)
{
    const pm_id id = fromHex(fieldId);
    if (check(pm_entry_remove_field(entry_.get(), &id)))
        touched();
}

void EntryEditor::copyField(const QString& fieldId) { controller_->copySecret(value(fieldId)); }

QVariantMap EntryEditor::otpCode(const QString& fieldId) const
{
    const pm_id id = fromHex(fieldId);
    pm_otp_info info{};
    Secret code;
    uint32_t left = 0;
    if (pm_entry_otp_info(entry_.get(), &id, &info) != PM_OK
        || pm_entry_totp_code(entry_.get(), &id, QDateTime::currentMSecsSinceEpoch(), out(code), &left) != PM_OK)
        return {};
    return {{u"code"_s, toQString(code.get())}, {u"secondsLeft"_s, left}, {u"period"_s, info.period_seconds}};
}

void EntryEditor::copyOtp(const QString& fieldId)
{
    if (const QString code = otpCode(fieldId).value(u"code"_s).toString(); !code.isEmpty())
        controller_->copySecret(code);
}

void EntryEditor::restoreHistory(int index)
{
    if (check(pm_entry_restore_history(entry_.get(), static_cast<size_t>(index))))
        touched();
}

bool EntryEditor::save()
{
    if (!check(pm_entry_save(entry_.get())))
        return false;
    modified_ = false;
    Q_EMIT modifiedChanged();
    Q_EMIT changed();
    controller_->entriesChanged();
    return true;
}

bool EntryEditor::reload()
{
    const pm_id id = pm_entry_id(entry_.get());
    pmx::Entry saved;
    if (!check(pm_entry_load(controller_->openVault(vaultId_), &id, out(saved))))
        return false;
    entry_ = std::move(saved);
    modified_ = false;
    Q_EMIT modifiedChanged();
    Q_EMIT changed();
    return true;
}
