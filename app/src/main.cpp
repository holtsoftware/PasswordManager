#include "browserbridge.h"
#include "vaultcontroller.h"

#include <QGuiApplication>
#include <QIcon>
#include <QQmlApplicationEngine>
#include <QQuickStyle>

using namespace Qt::StringLiterals;

int main(int argc, char* argv[])
{
    QGuiApplication app(argc, argv);
    const uint32_t v = pm_version();
    QCoreApplication::setOrganizationName(u"holtsoftware"_s);
    QCoreApplication::setApplicationName(u"passwordmanager"_s);
    QCoreApplication::setApplicationVersion(u"%1.%2.%3"_s.arg(v >> 16).arg((v >> 8) & 0xff).arg(v & 0xff));
    QGuiApplication::setApplicationDisplayName(u"Password Manager"_s);
    QGuiApplication::setDesktopFileName(u"io.github.holtsoftware.passwordmanager"_s);
    QGuiApplication::setWindowIcon(QIcon::fromTheme(u"lock"_s));

#ifdef Q_OS_LINUX
    // Follow the Plasma theme unless the user picked another style.
    if (qEnvironmentVariableIsEmpty("QT_QUICK_CONTROLS_STYLE"))
        QQuickStyle::setStyle(u"org.kde.desktop"_s);
#else
    if (qEnvironmentVariableIsEmpty("QT_QUICK_CONTROLS_STYLE"))
        QQuickStyle::setStyle(u"Fusion"_s);
#endif

    VaultController controller(createSecretStore(), createSystemAuth());
    VaultController::setInstance(&controller);
    BrowserBridge bridge(&controller);
    BrowserBridge::setInstance(&bridge);
    if (!bridge.listen(BrowserBridge::defaultSocketPath()))
        qWarning("Browsers can't connect: is Password Manager already running?");
    QQmlApplicationEngine engine;
    QObject::connect(&engine, &QQmlApplicationEngine::objectCreationFailed, &app,
                     [] { QCoreApplication::exit(1); }, Qt::QueuedConnection);
    engine.loadFromModule("io.github.holtsoftware.passwordmanager", "Main");
    return QGuiApplication::exec();
}
