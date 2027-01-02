#include "platform.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QQuickStyle>
#include <qt6keychain/keychain.h>
#include <polkitqt1-authority.h>
#include <polkitqt1-subject.h>

using namespace Qt::StringLiterals;

namespace {

const QString appId = u"io.github.holtsoftware.passwordmanager"_s;

class KeychainStore : public SecretStore {
public:
    void write(const QString& name, const QByteArray& value, std::function<void(QString)> done) override
    {
        auto* job = new QKeychain::WritePasswordJob(appId);
        job->setInsecureFallback(false); // never fall back to a plain file
        job->setKey(name);
        job->setBinaryData(value);
        QObject::connect(job, &QKeychain::Job::finished, [done](QKeychain::Job* j) {
            done(j->error() ? j->errorString() : QString());
        });
        job->start();
    }
    void read(const QString& name, std::function<void(QByteArray, QString)> done) override
    {
        auto* job = new QKeychain::ReadPasswordJob(appId);
        job->setInsecureFallback(false);
        job->setKey(name);
        QObject::connect(job, &QKeychain::Job::finished, [done, job](QKeychain::Job* j) {
            done(j->error() ? QByteArray() : job->binaryData(), j->error() ? j->errorString() : QString());
        });
        job->start();
    }
    void remove(const QString& name) override
    {
        auto* job = new QKeychain::DeletePasswordJob(appId);
        job->setInsecureFallback(false);
        job->setKey(name);
        job->start();
    }
};

class PolkitAuth : public SystemAuth {
public:
    bool available() override
    {
        // Only once our policy file is installed. Checked once, as it asks the polkit service.
        if (!checked_) {
            checked_ = true;
            auto* authority = PolkitQt1::Authority::instance();
            for (const auto& action : authority->enumerateActionsSync())
                available_ = available_ || action.actionId() == actionId_;
            authority->clearError();
        }
        return available_;
    }
    void authenticate(std::function<void(bool)> done) override
    {
        auto* authority = PolkitQt1::Authority::instance();
        QObject::connect(authority, &PolkitQt1::Authority::checkAuthorizationFinished, authority,
                         [done, authority](PolkitQt1::Authority::Result result) {
                             const bool failed = authority->hasError();
                             authority->clearError();
                             done(!failed && result == PolkitQt1::Authority::Yes);
                         },
                         Qt::SingleShotConnection);
        // Our own bus name rather than a process ID, which could be reused by another program.
        authority->checkAuthorization(actionId_, PolkitQt1::SystemBusNameSubject(QDBusConnection::systemBus().baseService()),
                                      PolkitQt1::Authority::AllowUserInteraction);
    }

private:
    const QString actionId_ = appId + u".unlock"_s;
    bool checked_ = false;
    bool available_ = false;
};

class ScreenLockWatcher : public QObject {
    Q_OBJECT
public:
    ScreenLockWatcher(QObject* parent, std::function<void()> locked) : QObject(parent), locked_(std::move(locked))
    {
        QDBusConnection::sessionBus().connect(u"org.freedesktop.ScreenSaver"_s, u"/org/freedesktop/ScreenSaver"_s,
                                              u"org.freedesktop.ScreenSaver"_s, u"ActiveChanged"_s, this,
                                              SLOT(onActiveChanged(bool)));
    }
private Q_SLOTS:
    void onActiveChanged(bool active)
    {
        if (active)
            locked_();
    }

private:
    std::function<void()> locked_;
};

}

std::unique_ptr<SecretStore> createSecretStore() { return std::make_unique<KeychainStore>(); }
void setUpAutofill(VaultController*) {}
std::function<void()> fillSettings() { return {}; }
std::unique_ptr<SystemAuth> createSystemAuth() { return std::make_unique<PolkitAuth>(); }
QString systemAuthName() { return QCoreApplication::translate("Platform", "fingerprint"); }
void setUpStyle()
{
    // Follow the Plasma theme unless the user picked another style.
    if (qEnvironmentVariableIsEmpty("QT_QUICK_CONTROLS_STYLE"))
        QQuickStyle::setStyle(u"org.kde.desktop"_s);
}
void watchScreenLock(QObject* context, std::function<void()> locked) { new ScreenLockWatcher(context, std::move(locked)); }

#include "platform_linux.moc"
