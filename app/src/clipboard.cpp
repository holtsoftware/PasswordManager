#include "clipboard.h"

#include <QClipboard>
#include <QCryptographicHash>
#include <QGuiApplication>
#include <QMimeData>
#include <chrono>

using namespace Qt::StringLiterals;
using namespace std::chrono_literals;

#ifdef Q_OS_ANDROID
#include <QJniObject>
static void copySecretOnAndroid(const QString& text)
{
    const QJniObject context(QNativeInterface::QAndroidApplication::context());
    QJniObject::callStaticMethod<void>("io/github/holtsoftware/passwordmanager/Device", "copySecret",
                                       "(Landroid/content/Context;Ljava/lang/String;)V", context.object(),
                                       QJniObject::fromString(text).object<jstring>());
}
static void clearClipboardOnAndroid()
{
    const QJniObject context(QNativeInterface::QAndroidApplication::context());
    QJniObject::callStaticMethod<void>("io/github/holtsoftware/passwordmanager/Device", "clearClipboard",
                                       "(Landroid/content/Context;)V", context.object());
}
#endif

#ifdef Q_OS_IOS
void copySecretOnIos(const QString& text); // in platform_ios.mm
#endif

static QByteArray hash(const QString& s) { return QCryptographicHash::hash(s.toUtf8(), QCryptographicHash::Sha256); }

Clipboard::Clipboard(QObject* parent) : QObject(parent)
{
    timer_.setSingleShot(true);
    timer_.setInterval(30s);
    connect(&timer_, &QTimer::timeout, this, &Clipboard::clearSecret);
}

Clipboard::~Clipboard() { clearSecret(); }

void Clipboard::copySecret(const QString& text)
{
    copied_ = hash(text);
    timer_.start();
#ifdef Q_OS_ANDROID
    copySecretOnAndroid(text);
#elif defined(Q_OS_IOS)
    copySecretOnIos(text);
#else
    auto* data = new QMimeData;
    data->setText(text);
    data->setData(u"x-kde-passwordManagerHint"_s, "secret"); // Klipper then leaves it out of its history
#ifdef Q_OS_WIN
    // The same for Windows' clipboard history, its cloud clipboard, and other clipboard programs.
    const QByteArray no(4, '\0');
    data->setData(u"application/x-qt-windows-mime;value=\"CanIncludeInClipboardHistory\""_s, no);
    data->setData(u"application/x-qt-windows-mime;value=\"CanUploadToCloudClipboard\""_s, no);
    data->setData(u"application/x-qt-windows-mime;value=\"ExcludeClipboardContentFromMonitorProcessing\""_s, no);
#endif
    QGuiApplication::clipboard()->setMimeData(data);
#endif
}

void Clipboard::copy(const QString& text)
{
    timer_.stop();
    copied_.clear();
    QGuiApplication::clipboard()->setText(text);
}

void Clipboard::clearSecret()
{
    timer_.stop();
#ifdef Q_OS_ANDROID
    // Android only lets the app in front read the clipboard. From behind, clear it without checking.
    if (!copied_.isEmpty() && qGuiApp && QGuiApplication::applicationState() != Qt::ApplicationActive) {
        copied_.clear();
        return clearClipboardOnAndroid();
    }
#endif
    if (!copied_.isEmpty() && qGuiApp && hash(QGuiApplication::clipboard()->text()) == copied_)
        QGuiApplication::clipboard()->clear();
    copied_.clear();
}
