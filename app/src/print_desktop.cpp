#include "recoverysheet.h"

#include <QApplication>
#include <QPrintDialog>
#include <QPrinter>
#include <QTextDocument>
#include <QWindow>

using namespace Qt::StringLiterals;

void printRecoverySheet(const RecoverySheet& sheet, std::function<void(QString)> done)
{
    const auto tr = [](const char* text) { return QCoreApplication::translate("RecoverySheet", text); };
    if (!qobject_cast<QApplication*>(qApp)) // the print window needs it
        return done(tr("Printing isn't available."));
    auto printer = std::make_shared<QPrinter>(QPrinter::HighResolution);
    printer->setDocName(tr("Recovery sheet"));
    auto* dialog = new QPrintDialog(printer.get());
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setOptions(QAbstractPrintDialog::PrintToFile); // it has one page, so there are no pages to choose
    dialog->setWindowTitle(tr("Print recovery sheet"));
    dialog->setWindowModality(Qt::ApplicationModal);
    dialog->winId(); // creates the window, so that it can belong to ours
    dialog->windowHandle()->setTransientParent(QGuiApplication::focusWindow());
    QObject::connect(dialog, &QDialog::accepted, dialog, [=] {
        sheet.document()->print(printer.get());
        done(printer->printerState() == QPrinter::Error ? tr("The recovery sheet couldn't be printed.") : QString());
    });
    dialog->open();
}
