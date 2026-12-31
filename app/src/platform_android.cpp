#include "platform.h"

#include <BreezeIcons>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QHash>
#include <QIcon>
#include <QJniEnvironment>
#include <QJniObject>
#include <QPointer>
#include <QQuickStyle>
#include <QSaveFile>
#include <QStandardPaths>
#include <QTimer>

using namespace Qt::StringLiterals;

namespace {

constexpr const char* device = "io/github/holtsoftware/passwordmanager/Device";

QJniObject context() { return QJniObject(QNativeInterface::QAndroidApplication::context()); }

QJniObject toJava(const QByteArray& b)
{
    QJniEnvironment env;
    const auto size = static_cast<jsize>(b.size());
    jbyteArray array = env->NewByteArray(size);
    env->SetByteArrayRegion(array, 0, size, reinterpret_cast<const jbyte*>(b.constData()));
    return QJniObject::fromLocalRef(array);
}

QByteArray fromJava(jbyteArray array)
{
    if (!array)
        return {};
    QJniEnvironment env;
    QByteArray b(env->GetArrayLength(array), '\0');
    env->GetByteArrayRegion(array, 0, static_cast<jsize>(b.size()), reinterpret_cast<jbyte*>(b.data()));
    return b;
}

QByteArray crypt(const char* method, const QByteArray& value, const QString& name)
{
    const QJniObject in = toJava(value), extra = toJava(name.toUtf8());
    const QJniObject out = QJniObject::callStaticObjectMethod(device, method, "([B[B)[B", in.object<jbyteArray>(), extra.object<jbyteArray>());
    return fromJava(out.object<jbyteArray>());
}

// Files encrypted with a key in the Keystore.
class KeystoreStore : public SecretStore {
public:
    void write(const QString& name, const QByteArray& value, std::function<void(QString)> done) override
    {
        QString error;
        const QByteArray sealed = crypt("encrypt", value, name);
        QDir().mkpath(QFileInfo(path(name)).path());
        QSaveFile file(path(name));
        if (sealed.isEmpty())
            error = QCoreApplication::translate("Platform", "Android's Keystore couldn't encrypt it.");
        else if (!file.open(QIODevice::WriteOnly) || file.write(sealed) != sealed.size() || !file.commit())
            error = file.errorString();
        QTimer::singleShot(0, [done, error] { done(error); });
    }
    void read(const QString& name, std::function<void(QByteArray, QString)> done) override
    {
        QString error;
        QByteArray value;
        QFile file(path(name));
        if (!file.open(QIODevice::ReadOnly))
            error = file.errorString();
        else if (value = crypt("decrypt", file.readAll(), name); value.isEmpty())
            error = QCoreApplication::translate("Platform", "Android's Keystore couldn't decrypt it.");
        QTimer::singleShot(0, [done, value, error] { done(value, error); });
    }
    void remove(const QString& name) override { QFile::remove(path(name)); }

private:
    static QString path(const QString& name)
    {
        return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + u"/secrets/"_s + name;
    }
};

using Signed = std::function<void(QByteArray)>;
// Requests that Android hasn't answered yet. Only used on the app's own thread.
QHash<jlong, Signed> requests;
jlong lastRequest = 0;

class BiometricAuth : public SystemAuth {
public:
    bool available() override
    {
        return QJniObject::callStaticMethod<jboolean>(device, "canSign", "(Landroid/content/Context;)Z", context().object());
    }
    bool canSign() override { return available(); }
    void authenticate(std::function<void(bool)> done) override
    {
        signature("confirm", true, [done](const QByteArray& s) { done(!s.isEmpty()); });
    }
    void signature(const QByteArray& challenge, bool create, Signed done) override
    {
        const jlong request = ++lastRequest;
        requests.insert(request, std::move(done));
        const QJniObject data = toJava(challenge);
        const QJniObject title = QJniObject::fromString(QCoreApplication::translate("Platform", "Unlock your vault"));
        const QJniObject cancel = QJniObject::fromString(QCoreApplication::translate("Platform", "Cancel"));
        QJniObject::callStaticMethod<void>(device, "sign", "(Landroid/app/Activity;J[BZLjava/lang/String;Ljava/lang/String;)V",
                                           context().object(), request,
                                           data.object<jbyteArray>(), static_cast<jboolean>(create), title.object<jstring>(),
                                           cancel.object<jstring>());
    }
};

QPointer<QObject> lockContext;
std::function<void()> lockNow;

// Called by Device.java, on Android's main thread.
void JNICALL onSigned(JNIEnv*, jclass, jlong request, jbyteArray signature)
{
    QMetaObject::invokeMethod(qApp, [request, s = fromJava(signature)] {
        if (const Signed done = requests.take(request)) // empty if it was already answered
            done(s);
    }, Qt::QueuedConnection);
}

void JNICALL onScreenOff(JNIEnv*, jclass)
{
    QMetaObject::invokeMethod(qApp, [] {
        if (lockContext)
            lockNow();
    }, Qt::QueuedConnection);
}

}

std::unique_ptr<SecretStore> createSecretStore() { return std::make_unique<KeystoreStore>(); }
std::unique_ptr<SystemAuth> createSystemAuth() { return std::make_unique<BiometricAuth>(); }
QString systemAuthName() { return QCoreApplication::translate("Platform", "fingerprint or face"); }

void setUpStyle()
{
    BreezeIcons::initIcons();
    QIcon::setThemeName(u"breeze"_s);
    QQuickStyle::setStyle(u"Material"_s);
    qputenv("QT_QUICK_CONTROLS_MATERIAL_ACCENT", "#1d6fb8"); // the icon's blue
}

void watchScreenLock(QObject* context_, std::function<void()> locked)
{
    lockContext = context_;
    lockNow = std::move(locked);
    static const bool once = [] {
        QJniEnvironment env;
        env.registerNativeMethods(device, {
            {const_cast<char*>("signed"), const_cast<char*>("(J[B)V"), reinterpret_cast<void*>(onSigned)},
            {const_cast<char*>("screenOff"), const_cast<char*>("()V"), reinterpret_cast<void*>(onScreenOff)},
        });
#ifdef PM_ALLOW_SCREENSHOTS
        const jboolean allow = JNI_TRUE;
#else
        const jboolean allow = JNI_FALSE;
#endif
        QJniObject::callStaticMethod<void>(device, "watch", "(Landroid/app/Activity;Z)V", context().object(), allow);
        return true;
    }();
    Q_UNUSED(once)
}
