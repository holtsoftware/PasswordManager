#include "browserbridge.h"
#include "vaultcontroller.h"

#if defined(Q_OS_ANDROID) || defined(Q_OS_IOS)
#include <QGuiApplication>
using Application = QGuiApplication;
#else
#include <QApplication>
using Application = QApplication; // the print window needs it
#endif
#include <QIcon>
#include <QQmlApplicationEngine>

using namespace Qt::StringLiterals;

int main(int argc, char* argv[])
{
    Application app(argc, argv);
    const uint32_t v = pm_version();
    QCoreApplication::setOrganizationName(u"holtsoftware"_s);
    QCoreApplication::setApplicationName(u"passwordmanager"_s);
    QCoreApplication::setApplicationVersion(u"%1.%2.%3"_s.arg(v >> 16).arg((v >> 8) & 0xff).arg(v & 0xff));
    QGuiApplication::setApplicationDisplayName(u"Password Manager"_s);
    QGuiApplication::setDesktopFileName(u"io.github.holtsoftware.passwordmanager"_s);
    QGuiApplication::setWindowIcon(QIcon(u":/io.github.holtsoftware.passwordmanager.svg"_s));

    setUpStyle();

    VaultController controller(createSecretStore(), createSystemAuth());
    VaultController::setInstance(&controller);
    setUpAutofill(&controller);
    BrowserBridge bridge(&controller);
    BrowserBridge::setInstance(&bridge);
#if !defined(Q_OS_ANDROID) && !defined(Q_OS_IOS)
    if (!bridge.listen(BrowserBridge::defaultSocketPath()))
        qWarning("Browsers can't connect: is Password Manager already running?");
#endif
    QQmlApplicationEngine engine;
    QObject::connect(&engine, &QQmlApplicationEngine::objectCreationFailed, &app,
                     [] { QCoreApplication::exit(1); }, Qt::QueuedConnection);
    engine.loadFromModule("io.github.holtsoftware.passwordmanager", "Main");
    return Application::exec();
}
