#include "recoverysheet.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QPageSize>
#include <QPdfWriter>
#include <QTextDocument>

using namespace Qt::StringLiterals;

namespace {
QString tr(const char* text) { return QCoreApplication::translate("RecoverySheet", text); }
}

QString RecoverySheet::text() const
{
    return tr("Password Manager recovery sheet\n\nVault: %1\nVault ID: %2\nSecret key: %3\n\n"
              "You need this secret key and your master password to open the vault on a new device.\n"
              "Keep it somewhere safe, away from the vault itself. Don't write the master password on it.\n")
        .arg(vault, id, key);
}

std::unique_ptr<QTextDocument> RecoverySheet::document() const
{
    const auto row = [](const QString& label, const QString& value) {
        return u"<p><b>%1</b><br/>%2</p>"_s.arg(label, value);
    };
    auto doc = std::make_unique<QTextDocument>();
    QString html = u"<html><body style=\"color:black; font-family:sans-serif; font-size:11pt\">"_s;
    html += u"<h1>%1</h1>"_s.arg(tr("Password Manager recovery sheet"));
    html += row(tr("Vault"), vault.toHtmlEscaped());
    // In two lines, so that it is large enough to read and type.
    const auto groups = key.split(u'-');
    const qsizetype half = (groups.size() + 1) / 2;
    const QString lines = groups.size() < 4 ? key.toHtmlEscaped()
                                            : (groups.first(half).join(u'-') + u'-').toHtmlEscaped() + u"<br/>"_s
            + groups.sliced(half).join(u'-').toHtmlEscaped();
    html += row(tr("Secret key"), u"<span style=\"font-family:monospace; font-size:15pt\">%1</span>"_s.arg(lines));
    html += row(tr("Vault ID"), u"<span style=\"font-family:monospace\">%1</span>"_s.arg(id.toHtmlEscaped()));
    html += u"<p>%1</p><p>%2</p></body></html>"_s.arg(
        tr("You need this secret key and your master password to open the vault on a new device. The key is all one line, "
           "with the dashes."),
        tr("Keep it somewhere safe, away from the vault itself. Don't write the master password on it."));
    doc->setHtml(html);
    return doc;
}

QByteArray RecoverySheet::pdf() const
{
    QBuffer out;
    out.open(QIODevice::WriteOnly);
    {
        QPdfWriter writer(&out);
        writer.setPageSize(QPageSize(QPageSize::A4));
        writer.setTitle(tr("Recovery sheet"));
        document()->print(&writer);
    }
    return out.data();
}
