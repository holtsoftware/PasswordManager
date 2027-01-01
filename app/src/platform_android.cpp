#include "documentstorage.h"
#include "platform.h"
#include "recoverysheet.h"
#include "systempasskeys.h"
#include "vaultcontroller.h"

#include <BreezeIcons>
#include <QCoreApplication>
#include <QGuiApplication>
#include <QDir>
#include <QFile>
#include <QHash>
#include <QIcon>
#include <QJniEnvironment>
#include <QJniObject>
#include <QNetworkAccessManager>
#include <QPointer>
#include <QQuickStyle>
#include <QSaveFile>
#include <QSslSocket>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>
#include <algorithm>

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

namespace {

constexpr const char* fillActivity = "io/github/holtsoftware/passwordmanager/FillActivity";
QPointer<VaultController> fillFrom;

QJniObject toJava(const QStringList& list)
{
    QJniEnvironment env;
    const jclass string = env->FindClass("java/lang/String");
    const jobjectArray array = env->NewObjectArray(static_cast<jsize>(list.size()), string, nullptr);
    for (qsizetype i = 0; i < list.size(); ++i)
        env->SetObjectArrayElement(array, static_cast<jsize>(i), QJniObject::fromString(list[i]).object());
    env->DeleteLocalRef(string);
    return QJniObject::fromLocalRef(array);
}

QString toQt(jstring s) { return QJniObject(static_cast<jobject>(s)).toString(); }

// Called by FillActivity.java, on Android's main thread. The vault belongs to the app's own thread.
void JNICALL onFind(JNIEnv*, jclass, jint request, jstring origin, jstring text)
{
    QMetaObject::invokeMethod(qApp, [request, origin = toQt(origin), text = toQt(text)] {
        const bool unlocked = fillFrom && fillFrom->status() == VaultController::Unlocked;
        QStringList ids, titles;
        if (unlocked) {
            const QVariantList found = origin.isEmpty() ? fillFrom->searchLogins(text) : fillFrom->loginsFor(origin).value_or(QVariantList());
            for (const auto& f : found) {
                const QVariantMap m = f.toMap();
                const QString title = m[u"title"_s].toString(), user = m[u"username"_s].toString();
                ids << m[u"entry"_s].toString();
                titles << (user.isEmpty() ? title : title + u"\n"_s + user);
            }
        }
        const QJniObject a = unlocked ? toJava(ids) : QJniObject(), b = unlocked ? toJava(titles) : QJniObject();
        QJniObject::callStaticMethod<void>(fillActivity, "logins", "(I[Ljava/lang/String;[Ljava/lang/String;)V", request,
                                           a.object<jobjectArray>(), b.object<jobjectArray>());
    }, Qt::QueuedConnection);
}

void JNICALL onGet(JNIEnv*, jclass, jint request, jstring entry, jstring origin)
{
    QMetaObject::invokeMethod(qApp, [request, entry = toQt(entry), origin = toQt(origin)] {
        if (!fillFrom)
            return;
        if (!origin.isEmpty()) { // only what belongs to that website
            const QVariantList found = fillFrom->loginsFor(origin).value_or(QVariantList());
            if (std::ranges::none_of(found, [&](const QVariant& f) { return f.toMap().value(u"entry"_s) == entry; }))
                return;
        }
        const QVariantMap values = fillFrom->loginValues(entry);
        if (values.isEmpty())
            return;
        QJniObject::callStaticMethod<void>(fillActivity, "login", "(ILjava/lang/String;Ljava/lang/String;)V", request,
                                           QJniObject::fromString(values[u"username"_s].toString()).object<jstring>(),
                                           QJniObject::fromString(values[u"password"_s].toString()).object<jstring>());
    }, Qt::QueuedConnection);
}

constexpr const char* savingClass = "io/github/holtsoftware/passwordmanager/Saving";

void JNICALL onCompare(JNIEnv*, jclass, jint request, jstring origin, jstring name, jstring username, jstring password)
{
    QMetaObject::invokeMethod(qApp, [request, origin = toQt(origin), name = toQt(name), username = toQt(username), password = toQt(password)] {
        const bool unlocked = fillFrom && fillFrom->status() == VaultController::Unlocked;
        const QVariantMap found = unlocked ? fillFrom->compareLogin(origin, name, username, password) : QVariantMap{{u"state"_s, u"locked"_s}};
        QJniObject::callStaticMethod<void>(savingClass, "compared", "(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;)V", request,
                                           QJniObject::fromString(found[u"state"_s].toString()).object<jstring>(),
                                           QJniObject::fromString(found[u"entry"_s].toString()).object<jstring>(),
                                           QJniObject::fromString(found[u"title"_s].toString()).object<jstring>());
    }, Qt::QueuedConnection);
}

void JNICALL onSave(JNIEnv*, jclass, jint request, jstring origin, jstring name, jstring username, jstring password, jstring entry)
{
    QMetaObject::invokeMethod(qApp, [request, origin = toQt(origin), name = toQt(name), username = toQt(username), password = toQt(password),
                                     entry = toQt(entry)] {
        const jboolean ok = fillFrom && fillFrom->saveLogin(origin, name, username, password, entry);
        QJniObject::callStaticMethod<void>(savingClass, "saved", "(IZ)V", request, ok);
    }, Qt::QueuedConnection);
}

}

namespace {

constexpr const char* passkeysClass = "io/github/holtsoftware/passwordmanager/Passkeys";

// Requests for a passkey that were checked and wait for the user's answer. Only used on the app's own thread.
struct PasskeyRequestFromAndroid {
    bool creating;
    QByteArray json;
    PasskeyCaller caller;
};
QHash<jint, PasskeyRequestFromAndroid> passkeyRequests;

void sendQuestion(jint request, const PasskeyQuestion& q, bool refused = false)
{
    QStringList entries, titles, usernames;
    for (const auto& e : q.entries) {
        const QVariantMap m = e.toMap();
        entries << m[u"entry"_s].toString();
        titles << m[u"title"_s].toString();
        usernames << m[u"username"_s].toString();
    }
    const QJniObject site = QJniObject::fromString(q.site), user = QJniObject::fromString(q.user);
    const QJniObject a = toJava(entries), b = toJava(titles), c = toJava(usernames);
    QJniObject::callStaticMethod<void>(passkeysClass, "found",
        "(IILjava/lang/String;Ljava/lang/String;Z[Ljava/lang/String;[Ljava/lang/String;[Ljava/lang/String;)V", request,
        static_cast<jint>(refused ? PasskeyQuestion::NotFound + 1 : q.problem), site.object<jstring>(), user.object<jstring>(),
        static_cast<jboolean>(q.mustVerify), a.object<jobjectArray>(), b.object<jobjectArray>(), c.object<jobjectArray>());
}

// These are called by Passkeys.java, on Android's main thread.
void JNICALL onPasskeyFind(JNIEnv* env, jclass, jint request, jboolean creating, jstring json, jstring origin, jbyteArray hash, jstring app,
                           jobjectArray certificates)
{
    QList<QByteArray> keys;
    for (jsize i = 0; certificates && i < env->GetArrayLength(certificates); ++i) {
        const auto key = static_cast<jbyteArray>(env->GetObjectArrayElement(certificates, i));
        keys << fromJava(key);
        env->DeleteLocalRef(key);
    }
    PasskeyRequestFromAndroid r{creating == JNI_TRUE, toQt(json).toUtf8(), {origin ? toQt(origin) : QString(), false, fromJava(hash)}};
    QMetaObject::invokeMethod(qApp, [request, r, keys, app = app ? toQt(app) : QString()]() mutable {
        const QString site = passkeySite(r.creating, r.json);
        const auto check = [request](const PasskeyRequestFromAndroid& checked) {
            const PasskeyQuestion q = askPasskey(fillFrom, checked.creating, checked.json, checked.caller);
            if (q.problem == PasskeyQuestion::None)
                passkeyRequests.insert(request, checked);
            sendQuestion(request, q);
        };
        if (!r.caller.origin.isEmpty())
            return check(r);
        if (app.isEmpty()) { // only what there is, for Android's own list. Not kept, so it can't be answered.
            r.caller.origin = u"https://"_s + site;
            return sendQuestion(request, askPasskey(fillFrom, r.creating, r.json, r.caller));
        }
        // Before the website is asked, so that nobody learns about requests that come to nothing anyway.
        r.caller = {keys.size() == 1 ? appOrigin(keys.first()) : QString(), true, {}};
        const PasskeyQuestion q = askPasskey(fillFrom, r.creating, r.json, r.caller);
        const QUrl list = assetLinksAddress(site);
        if (q.problem != PasskeyQuestion::None || list.isEmpty())
            return sendQuestion(request, q, q.problem == PasskeyQuestion::None);
        static QPointer<QNetworkAccessManager> network;
        if (!network)
            network = new QNetworkAccessManager(qApp);
        appMayGetLogins(network, list, app, keys, [request, r, q, check](bool allowed) {
            if (allowed)
                check(r);
            else
                sendQuestion(request, q, true);
        });
    }, Qt::QueuedConnection);
}

void JNICALL onPasskeyAnswer(JNIEnv*, jclass, jint request, jstring entry, jboolean verified)
{
    QMetaObject::invokeMethod(qApp, [request, entry = toQt(entry), verified = verified == JNI_TRUE] {
        QByteArray answer;
        if (const auto r = passkeyRequests.constFind(request); r != passkeyRequests.constEnd())
            answer = answerPasskey(fillFrom, r->creating, r->json, r->caller, entry, verified);
        passkeyRequests.remove(request);
        QJniObject::callStaticMethod<void>(passkeysClass, "made", "(ILjava/lang/String;)V", request,
                                           QJniObject::fromString(QString::fromUtf8(answer)).object<jstring>());
    }, Qt::QueuedConnection);
}

void JNICALL onPasskeyForget(JNIEnv*, jclass, jint request)
{
    QMetaObject::invokeMethod(qApp, [request] { passkeyRequests.remove(request); }, Qt::QueuedConnection);
}

}

namespace {

constexpr const char* folderClass = "io/github/holtsoftware/passwordmanager/Folder";

// Used in the background, where the calls may take as long as they need.
class AndroidFolder : public DocumentTree {
public:
    explicit AndroidFolder(const QString& address) : address_(QJniObject::fromString(address)) {}

    std::optional<QList<Item>> list(const QString& folder) override
    {
        const QJniObject id = QJniObject::fromString(folder);
        const QJniObject found = QJniObject::callStaticObjectMethod(folderClass, "list",
            "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)[Ljava/lang/String;",
            context().object(), address_.object<jstring>(), id.object<jstring>());
        if (!found.isValid())
            return {};
        QJniEnvironment env;
        const auto array = found.object<jobjectArray>();
        const auto at = [&](jsize i) { return QJniObject::fromLocalRef(env->GetObjectArrayElement(array, i)).toString(); };
        QList<Item> out;
        for (jsize i = 0; i + 4 < env->GetArrayLength(array); i += 5)
            out << Item{at(i), at(i + 1), !at(i + 2).isEmpty(), at(i + 3).toLongLong(), at(i + 4).toLongLong()};
        return out;
    }
    std::optional<QByteArray> read(const QString& id) override
    {
        const QJniObject file = QJniObject::fromString(id);
        const QJniObject data = QJniObject::callStaticObjectMethod(folderClass, "read",
            "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)[B", context().object(), address_.object<jstring>(),
            file.object<jstring>());
        if (!data.isValid())
            return {};
        return fromJava(data.object<jbyteArray>());
    }
    bool write(const QString& id, const QByteArray& data) override
    {
        const QJniObject file = QJniObject::fromString(id), bytes = toJava(data);
        return QJniObject::callStaticMethod<jboolean>(folderClass, "write",
            "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;[B)Z", context().object(), address_.object<jstring>(),
            file.object<jstring>(), bytes.object<jbyteArray>());
    }
    QString create(const QString& folder, const QString& name, bool isFolder) override
    {
        const QJniObject parent = QJniObject::fromString(folder), wanted = QJniObject::fromString(name);
        const QJniObject id = QJniObject::callStaticObjectMethod(folderClass, "create",
            "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z)Ljava/lang/String;",
            context().object(), address_.object<jstring>(), parent.object<jstring>(), wanted.object<jstring>(),
            static_cast<jboolean>(isFolder));
        return id.isValid() ? id.toString() : QString();
    }
    bool remove(const QString& id) override
    {
        const QJniObject file = QJniObject::fromString(id);
        return QJniObject::callStaticMethod<jboolean>(folderClass, "remove",
            "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z", context().object(), address_.object<jstring>(),
            file.object<jstring>());
    }

private:
    const QJniObject address_;
};

}

std::shared_ptr<DocumentTree> openFolderOnAndroid(const QString& address) { return std::make_shared<AndroidFolder>(address); }

QString keepFolderOnAndroid(const QString& address)
{
    const QJniObject given = QJniObject::fromString(address);
    const QJniObject kept = QJniObject::callStaticObjectMethod(folderClass, "keep",
        "(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;", context().object(), given.object<jstring>());
    return kept.isValid() ? kept.toString() : QString();
}

void setUpAutofill(VaultController* vault)
{
    fillFrom = vault;
    QJniEnvironment env;
    env.registerNativeMethods(fillActivity, {
        {const_cast<char*>("find"), const_cast<char*>("(ILjava/lang/String;Ljava/lang/String;)V"), reinterpret_cast<void*>(onFind)},
        {const_cast<char*>("get"), const_cast<char*>("(ILjava/lang/String;Ljava/lang/String;)V"), reinterpret_cast<void*>(onGet)},
    });
    env.registerNativeMethods(savingClass, {
        {const_cast<char*>("compare"), const_cast<char*>("(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"), reinterpret_cast<void*>(onCompare)},
        {const_cast<char*>("save"), const_cast<char*>("(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"), reinterpret_cast<void*>(onSave)},
    });
    env.registerNativeMethods(passkeysClass, {
        {const_cast<char*>("find"), const_cast<char*>("(IZLjava/lang/String;Ljava/lang/String;[BLjava/lang/String;[[B)V"), reinterpret_cast<void*>(onPasskeyFind)},
        {const_cast<char*>("answer"), const_cast<char*>("(ILjava/lang/String;Z)V"), reinterpret_cast<void*>(onPasskeyAnswer)},
        {const_cast<char*>("forget"), const_cast<char*>("(I)V"), reinterpret_cast<void*>(onPasskeyForget)},
    });
    QJniObject::setStaticField<jboolean>(device, "ready", JNI_TRUE);
    // A login that was typed in another app may wait for this.
    const auto ready = [vault] {
        if (vault->status() == VaultController::Unlocked && qGuiApp->applicationState() == Qt::ApplicationActive)
            QJniObject::callStaticMethod<void>(savingClass, "appReady", "(Landroid/content/Context;)V", context().object());
    };
    QObject::connect(vault, &VaultController::statusChanged, vault, ready);
    QObject::connect(qGuiApp, &QGuiApplication::applicationStateChanged, vault, ready);
}

std::function<void()> fillSettings()
{
    return [] { QJniObject::callStaticMethod<void>(device, "openFillSettings", "(Landroid/app/Activity;)V", context().object()); };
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
    qputenv("QT_QUICK_CONTROLS_MATERIAL_PRIMARY", "#d3e4f5"); // for bars: pale, as Qt puts dark text on it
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
        // For the emulator test, to notice if secure connections stop working.
        qInfo("TLS: %d %s", QSslSocket::supportsSsl(), qPrintable(QSslSocket::sslLibraryVersionString()));
#else
        const jboolean allow = JNI_FALSE;
#endif
        QJniObject::callStaticMethod<void>(device, "watch", "(Landroid/app/Activity;Z)V", context().object(), allow);
        return true;
    }();
    Q_UNUSED(once)
}

// Android's print screen shows by itself how it went, so `done` isn't called.
void printRecoverySheet(const RecoverySheet& sheet, std::function<void(QString)>)
{
    const QJniObject pdf = toJava(sheet.pdf());
    const QJniObject name = QJniObject::fromString(QCoreApplication::translate("RecoverySheet", "Recovery sheet"));
    QJniObject::callStaticMethod<void>("io/github/holtsoftware/passwordmanager/Printing", "print", "(Landroid/app/Activity;[BLjava/lang/String;)V",
                                       context().object(), pdf.object<jbyteArray>(), name.object<jstring>());
}
